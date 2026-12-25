"""Esecutore dei controlli di Checkmk per Janus Pulse (analisi di janus-pulse §9.3).

Riceve una richiesta JSON sullo standard input e scrive una risposta JSON sullo
standard output. Non apre connessioni, non legge credenziali, non conosce
l'azienda: lavora solo sui dati grezzi che la sonda gli passa.

Operazioni:

- ``elenco``: i controlli disponibili e quelli abilitati;
- ``piano``: dati i valori SNMP già letti, quali OID servono ancora per
  riconoscere l'apparato (``valori``) e quali colonne leggere per i controlli
  riconosciuti (``colonne``);
- ``esegui``: dati l'uscita dell'agent Checkmk e/o i valori SNMP, trova i
  servizi e li controlla; restituisce stati, testi, metriche e la memoria da
  ripassare la volta dopo (servono ai controlli che calcolano velocità).
"""

from __future__ import annotations

import inspect
import json
import os
import re
import sys
import time
from collections.abc import Iterable, Mapping
from typing import Any

from . import caricatore, isolamento, pacchetti

FORMATO = 1
MAX_SERVIZI = 2000
MAX_TESTO = 2000
MAX_METRICHE = 50
MAX_MEMORIA = 256 << 10
ABILITATI = os.path.join(os.path.dirname(__file__), "abilitati.json")


class RichiestaNonValida(Exception):
    pass


# ---------------------------------------------------------------- agent


_INTESTAZIONE = re.compile(r"^<<<([^<>:]+)(?::([^<>]*))?>>>$")
_OSPITE = re.compile(r"^<<<<(.*)>>>>$")


def sezioni_agent(testo: str) -> dict[str, list[list[str]]]:
    """Divide l'uscita dell'agent Checkmk in sezioni, come fa Checkmk.

    Le sezioni di altri host (``<<<<host>>>>``) si scartano: qui si controlla
    solo l'host chiesto.
    """
    sezioni: dict[str, list[list[str]]] = {}
    corrente: list[list[str]] | None = None
    separatore: str | None = None
    ospite = False
    for riga in testo.splitlines():
        m = _OSPITE.match(riga.strip())
        if m:
            ospite = m.group(1) not in ("", "<")
            corrente = None
            continue
        if ospite:
            continue
        m = _INTESTAZIONE.match(riga.strip())
        if m:
            nome, opzioni = m.group(1), m.group(2) or ""
            separatore = None
            for o in opzioni.split(":"):
                if o.startswith("sep(") and o.endswith(")"):
                    try:
                        separatore = chr(int(o[4:-1]))
                    except ValueError:
                        separatore = None
            corrente = sezioni.setdefault(nome, [])
            continue
        if corrente is None or not riga.strip():
            continue
        corrente.append(riga.split(separatore) if separatore else riga.split())
    return sezioni


# ---------------------------------------------------------------- SNMP


def _oid(o: str) -> str:
    return o.strip().lstrip(".")


def _chiave(o: str) -> tuple[int, ...]:
    return tuple(int(p) for p in o.split(".") if p)


class ValoriSNMP:
    """Valori letti dalla sonda: ``[{"o": oid, "t": testo} | {"o": oid, "n": numero}]``.

    I testi binari arrivano come ``0x`` seguito dall'esadecimale. I valori che
    sono identificativi (``"i": true``, per esempio sysObjectID) prendono il
    punto iniziale, come li riporta Checkmk.
    """

    def __init__(self, valori: Iterable[Mapping[str, Any]]):
        self.v: dict[str, bytes] = {}
        for x in valori:
            o = _oid(str(x.get("o", "")))
            if not o:
                continue
            if "n" in x and x["n"] is not None:
                self.v[o] = str(int(x["n"])).encode()
            else:
                t = str(x.get("t", ""))
                if x.get("i") is True:
                    self.v[o] = ("." + t.lstrip(".")).encode()
                    continue
                if t.startswith("0x"):
                    try:
                        self.v[o] = bytes.fromhex(t[2:])
                        continue
                    except ValueError:
                        pass
                self.v[o] = t.encode()
        self.ordinati = sorted(self.v, key=_chiave)

    def leggi(self, oid: str) -> str | None:
        oid = _oid(oid)
        if oid.endswith(".*"):  # il primo valore sotto il prefisso
            prefisso = oid[:-1]
            for o in self.ordinati:
                if o.startswith(prefisso):
                    return _testo(self.v[o])
            return None
        b = self.v.get(oid)
        return None if b is None else _testo(b)

    def colonna(self, oid: str) -> list[tuple[str, bytes]]:
        """Come un walk: il valore stesso, se l'OID è una foglia, o quelli sotto."""
        oid = _oid(oid)
        if oid in self.v:
            return [(oid, self.v[oid])]
        prefisso = oid + "."
        return [(o, self.v[o]) for o in self.ordinati if o.startswith(prefisso)]


def _testo(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def rilevato(spec: Iterable[Iterable[tuple[str, str, bool]]], valori: ValoriSNMP) -> bool:
    """Una specifica è un «o» di «e»: come in Checkmk, maiuscole indifferenti."""
    for gruppo in spec:
        if all(_atomo(a, valori) for a in gruppo):
            return True
    return False


def _atomo(a: tuple[str, str, bool], valori: ValoriSNMP) -> bool:
    oid, schema, atteso = a
    v = valori.leggi(oid)
    if v is None:
        return schema == ".*" and not atteso
    return bool(re.compile(schema, re.IGNORECASE | re.DOTALL).fullmatch(v)) is atteso


def oid_di_rilevamento(spec: Iterable[Iterable[tuple[str, str, bool]]]) -> set[str]:
    return {_oid(a[0]) for g in spec for a in g}


def tabella(albero: Any, valori: ValoriSNMP) -> list[list[Any]]:
    """Ricostruisce una tabella come snmplib di Checkmk: righe per indice, buchi vuoti."""
    base = _oid(albero.base)
    colonne: list[tuple[str, list[tuple[str, bytes]], str, bool]] = []
    for spec in albero.oids:
        colonna, codifica = spec.column, spec.encoding
        speciale = isinstance(colonna, int) and colonna == 0
        righe = [] if speciale else valori.colonna(f"{base}.{colonna}")
        colonne.append((f"{base}.{colonna}", righe, codifica, speciale))
    finali: list[str] = []
    visti: set[str] = set()
    for pref, righe, _, speciale in colonne:
        for o, _ in righe:
            f = o[len(pref) + 1 :]  # vuoto per una foglia
            if f not in visti:
                visti.add(f)
                finali.append(f)
    finali.sort(key=_chiave)
    tab: list[list[Any]] = [[] for _ in finali]
    for pref, righe, codifica, speciale in colonne:
        per_finale = {o[len(pref) + 1 :]: v for o, v in righe}
        for i, f in enumerate(finali):
            if speciale:
                tab[i].append(f)
                continue
            b = per_finale.get(f, b"")
            tab[i].append(list(b) if codifica == "binary" else _testo(b))
    return tab


def colonne_da_leggere(sezione: Any) -> list[str]:
    v = []
    for albero in sezione.fetch:
        for spec in albero.oids:
            if not (isinstance(spec.column, int) and spec.column == 0):
                v.append(f"{_oid(albero.base)}.{spec.column}")
    return v


# ---------------------------------------------------------------- memoria


class Memoria:
    """Memoria dei controlli fra un giro e l'altro, per servizio.

    La tiene la sonda: l'esecutore non scrive mai su disco.
    """

    def __init__(self, dati: Mapping[str, Any] | None):
        self.dati: dict[str, dict[str, Any]] = {k: dict(v) for k, v in (dati or {}).items() if isinstance(v, dict)}
        self.attiva: dict[str, Any] | None = None

    @property
    def active_service_interface(self) -> dict[str, Any] | None:
        return self.attiva

    def save(self) -> None:  # la salva chi chiama
        pass

    def servizio(self, chiave: str) -> None:
        self.attiva = self.dati.setdefault(chiave, {})

    def esporta(self, chiavi: set[str]) -> dict[str, Any]:
        v = {k: d for k, d in self.dati.items() if k in chiavi and d}
        try:
            testo = json.dumps(v, default=_serializzabile)
        except (TypeError, ValueError):
            return {}
        return json.loads(testo) if len(testo) <= MAX_MEMORIA else {}


def _serializzabile(o: Any) -> Any:
    if isinstance(o, (tuple, set)):
        return list(o)
    raise TypeError(type(o).__name__)


# ---------------------------------------------------------------- esecuzione


def _accetta(f: Any) -> set[str]:
    return set(inspect.signature(f).parameters)


def _parametri(predefiniti: Mapping[str, Any] | None, propri: Mapping[str, Any] | None, tipo: Any) -> Any:
    p = dict(predefiniti or {})
    p.update(propri or {})
    if getattr(tipo, "name", "") == "ALL":
        return [p]
    return p


def _argomenti_sezioni(controllo: Any, analizzate: Mapping[str, Any]) -> dict[str, Any] | None:
    nomi = list(controllo.sections or [controllo.name])
    if len(nomi) == 1:
        s = analizzate.get(nomi[0])
        return None if s is None else {"section": s}
    if all(analizzate.get(n) is None for n in nomi):
        return None
    return {f"section_{n}": analizzate.get(n) for n in nomi}


def _riga_risultato(r: Any) -> dict[str, Any]:
    return {"stato": int(r.state.value), "testo": (r.summary or "")[:MAX_TESTO], "dettaglio": (r.details or "")[:MAX_TESTO]}


def _metrica(m: Any) -> dict[str, Any]:
    v: dict[str, Any] = {"nome": m.name, "valore": float(m.value)}
    if m.levels:
        v["attenzione"], v["critico"] = m.levels
    if m.boundaries:
        v["minimo"], v["massimo"] = m.boundaries
    return v


def _nome_servizio(modello: str, item: str | None) -> str:
    return modello.replace("%s", item) if item is not None and "%s" in modello else modello


def _peggiore(stati: list[int]) -> int:
    # Checkmk: CRIT > UNKNOWN > WARN > OK
    ordine = {0: 0, 1: 1, 3: 2, 2: 3}
    return max(stati, key=lambda s: ordine.get(s, 2)) if stati else 0


def analizza(registro: caricatore.Registro, grezze: Mapping[str, Any], errori: list[dict[str, str]]) -> dict[str, Any]:
    """Sezioni grezze -> sezioni analizzate, rispettando «supersedes».

    Una sezione che non si analizza resta fuori, con l'errore: le altre vanno avanti.
    """
    sostituite = set()
    for nome in grezze:
        s = registro.sezioni.get(nome)
        sostituite.update(getattr(s, "supersedes", None) or [])
    analizzate: dict[str, Any] = {}
    for nome, dati in grezze.items():
        s = registro.sezioni.get(nome)
        if s is None or nome in sostituite:
            continue
        try:
            risultato = s.parse_function(dati)
        except Exception as e:
            errori.append({"sezione": nome, "fase": "analisi", "errore": _errore(e)})
            continue
        if risultato is not None:
            analizzate[s.parsed_section_name or s.name] = risultato
    return analizzate


def esegui_controlli(
    registro: caricatore.Registro,
    analizzate: Mapping[str, Any],
    parametri: Mapping[str, Mapping[str, Any]],
    memoria: Memoria,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], set[str]]:
    from cmk.agent_based.v1 import value_store
    from cmk.agent_based.v2 import IgnoreResults, IgnoreResultsError, Metric, Result, Service

    servizi: list[dict[str, Any]] = []
    errori: list[dict[str, str]] = []
    usate: set[str] = set()
    with value_store.set_value_store_manager(memoria, store_changes=False):
        for nome, c in sorted(registro.controlli.items()):
            sezioni = _argomenti_sezioni(c, analizzate)
            if sezioni is None:
                continue
            propri = parametri.get(nome) or {}
            try:
                arg = dict(sezioni)
                if "params" in _accetta(c.discovery_function):
                    arg["params"] = _parametri(c.discovery_default_parameters, propri.get("ricerca"), c.discovery_ruleset_type)
                trovati = [s for s in c.discovery_function(**arg) if isinstance(s, Service)]
            except Exception as e:
                errori.append({"controllo": nome, "fase": "ricerca", "errore": _errore(e)})
                continue
            for s in trovati:
                if len(servizi) >= MAX_SERVIZI:
                    break
                chiave = f"{nome}\x1f{s.item or ''}"
                usate.add(chiave)
                memoria.servizio(chiave)
                arg = dict(sezioni)
                accetta = _accetta(c.check_function)
                if "item" in accetta:
                    arg["item"] = s.item
                if "params" in accetta:
                    p = dict(c.check_default_parameters or {})
                    p.update(s.parameters or {})
                    p.update(propri.get("controllo") or {})
                    arg["params"] = p
                risultati: list[dict[str, Any]] = []
                metriche: list[dict[str, Any]] = []
                in_attesa = False
                try:
                    for r in c.check_function(**arg):
                        if isinstance(r, Result):
                            risultati.append(_riga_risultato(r))
                        elif isinstance(r, Metric) and len(metriche) < MAX_METRICHE:
                            metriche.append(_metrica(r))
                        elif isinstance(r, IgnoreResults):
                            in_attesa = True
                except IgnoreResultsError as e:
                    in_attesa, risultati = True, risultati + [{"stato": 0, "testo": str(e)[:MAX_TESTO], "dettaglio": ""}]
                except Exception as e:
                    risultati = [{"stato": 3, "testo": "", "dettaglio": ""}]
                    errori.append({"controllo": nome, "item": s.item or "", "fase": "controllo", "errore": _errore(e)})
                stati = [r["stato"] for r in risultati]
                servizi.append(
                    {
                        "controllo": nome,
                        "item": s.item,
                        "servizio": _nome_servizio(c.service_name, s.item),
                        "stato": _peggiore(stati),
                        # Prima riga: i testi non vuoti, come il riassunto di Checkmk.
                        "testo": ", ".join(r["testo"] for r in risultati if r["testo"])[:MAX_TESTO],
                        "dettagli": [r for r in risultati if r["dettaglio"] or r["testo"]],
                        "metriche": metriche,
                        "inAttesa": in_attesa,
                    }
                )
    return servizi, errori, usate


def _errore(e: BaseException) -> str:
    # Solo il tipo e il messaggio: mai le variabili locali, che possono
    # contenere dati dell'host.
    return f"{type(e).__name__}: {e}"[:300]


# ---------------------------------------------------------------- richieste


def abilitati() -> list[str]:
    with open(ABILITATI, encoding="utf-8") as f:
        return list(json.load(f)["controlli"])


def _scelti(richiesta: Mapping[str, Any], indice: Mapping[str, Any], estesi: list[str] | None = None) -> list[str]:
    # I controlli dei pacchetti approvati valgono come abilitati: li ha verificati
    # e approvati l'amministratore della piattaforma.
    ammessi = abilitati() + (estesi or [])
    chiesti = richiesta.get("controlli")
    if chiesti is None:
        return ammessi
    if not isinstance(chiesti, list) or not all(isinstance(c, str) for c in chiesti):
        raise RichiestaNonValida("controlli")
    # «prova»: l'amministratore della piattaforma accende un controllo non
    # ancora provato. Le esclusioni restano esclusioni.
    if richiesta.get("prova") is True:
        return list(chiesti)  # i nomi sconosciuti li riporta il registro
    return [c for c in chiesti if c in ammessi]


def gestisci(richiesta: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(richiesta, Mapping):
        raise RichiestaNonValida("richiesta")
    indice = caricatore.leggi_indice()
    operazione = richiesta.get("operazione")
    versione = _versione()
    try:
        scelti = pacchetti.approvati(richiesta.get("pacchetti"))
    except ValueError:
        raise RichiestaNonValida("pacchetti") from None
    indice, estesi = pacchetti.unisci(indice, scelti)
    if operazione == "elenco":
        return {
            "formato": FORMATO,
            "checkmk": versione,
            "abilitati": abilitati() + estesi,
            "disponibili": sorted(indice["controlli"]),
            "pacchetti": [{k: x[k] for k in ("nome", "versione", "impronta", "controlli")} for x in pacchetti.installati()],
        }
    nomi = _scelti(richiesta, indice, estesi)
    registro = caricatore.Registro(indice)
    sconosciuti = registro.carica(nomi)
    valori = ValoriSNMP(richiesta.get("snmp") or [])
    if operazione == "piano":
        mancano: set[str] = set()
        successivi: set[str] = set()
        colonne: list[str] = []
        sezioni = []
        for nome, s in sorted(registro.sezioni.items()):
            if not hasattr(s, "detect"):
                continue
            serve = {o for o in oid_di_rilevamento(s.detect) if valori.leggi(o) is None and not o.endswith(".*")}
            # «prefisso.*»: basta il primo valore sotto il prefisso (GetNext).
            # Chi l'ha già chiesto e non ha avuto nulla lo dice con «vuoti».
            vuoti = set(map(_oid, richiesta.get("vuoti") or []))
            serve |= {o for o in oid_di_rilevamento(s.detect) if o.endswith(".*") and valori.leggi(o) is None and o not in vuoti}
            if serve:
                mancano |= {o for o in serve if not o.endswith(".*")}
                successivi |= {o[:-2] for o in serve if o.endswith(".*")}
                continue
            if rilevato(s.detect, valori):
                sezioni.append(nome)
                colonne += [c for c in colonne_da_leggere(s) if c not in colonne]
        return {"formato": FORMATO, "checkmk": versione, "valori": sorted(mancano, key=_chiave), "successivi": sorted(successivi, key=_chiave), "colonne": colonne, "sezioni": sezioni}
    if operazione != "esegui":
        raise RichiestaNonValida("operazione")

    grezze: dict[str, Any] = {}
    testo = richiesta.get("agent")
    if testo is not None:
        if not isinstance(testo, str):
            raise RichiestaNonValida("agent")
        grezze.update(sezioni_agent(testo))
    if valori.v:
        for nome, s in registro.sezioni.items():
            if not hasattr(s, "detect") or not rilevato(s.detect, valori):
                continue
            tabelle = [tabella(a, valori) for a in s.fetch]
            if not any(tabelle):
                continue
            # Come in Checkmk: sempre una lista di tabelle; le sezioni
            # semplici prendono da sole la prima.
            grezze[nome] = tabelle
    errori: list[dict[str, str]] = []
    analizzate = analizza(registro, grezze, errori)
    parametri = richiesta.get("parametri") or {}
    if not isinstance(parametri, Mapping):
        raise RichiestaNonValida("parametri")
    memoria = Memoria(richiesta.get("memoria"))
    servizi, e2, usate = esegui_controlli(registro, analizzate, parametri, memoria)
    return {
        "formato": FORMATO,
        "checkmk": versione,
        "servizi": servizi,
        "memoria": memoria.esporta(usate),
        "errori": errori + e2,
        "sconosciuti": sconosciuti,
        "sezioni": sorted(grezze),
    }


def _versione() -> str:
    try:
        with open(os.path.join(caricatore.SORGENTI, "VERSIONE"), encoding="utf-8") as f:
            return f.read().split()[0]
    except OSError:
        return ""


def principale() -> int:
    isolamento.applica()
    inizio = time.monotonic()
    try:
        dati = sys.stdin.buffer.read(isolamento.MAX_INGRESSO + 1)
        if len(dati) > isolamento.MAX_INGRESSO:
            raise RichiestaNonValida("troppi dati")
        caricatore.prepara_percorso()
        risposta = gestisci(json.loads(dati))
        codice = 0
    except (RichiestaNonValida, json.JSONDecodeError, UnicodeDecodeError) as e:
        risposta, codice = {"formato": FORMATO, "errore": "non_valido", "campo": str(e)[:100]}, 2
    risposta["durataMs"] = int((time.monotonic() - inizio) * 1000)
    sys.stdout.write(json.dumps(risposta, ensure_ascii=False, separators=(",", ":")))
    sys.stdout.flush()
    return codice


if __name__ == "__main__":
    sys.exit(principale())
