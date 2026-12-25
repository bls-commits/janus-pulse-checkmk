"""Pacchetti di estensione (MKP) di terzi (analisi di janus-pulse §9.3).

Un pacchetto gira solo con due chiavi:

1. l'amministratore della piattaforma lo **installa sulla sonda** con
   ``janus-pulse-checkmk installa pacchetto.mkp``, dopo averlo verificato
   (``verifica``): formato, file ammessi e un controllo statico del codice;
2. la sua **impronta** SHA-256 è approvata nel portale, con la licenza, e arriva
   nella configurazione firmata della sonda (``pacchettiCheckmk``): la sonda la
   passa all'esecutore a ogni chiamata (``pacchetti``).

Un pacchetto installato ma non approvato non si importa; uno approvato ma non
installato non c'è. Del pacchetto si tengono solo i controlli (API
``cmk.agent_based.v2``): niente agent da distribuire sugli host, niente agenti
speciali, niente interfaccia, niente programmi. Il controllo statico non
sostituisce la lettura del codice: la aiuta e ferma gli errori più gravi.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import sys
import tarfile
import tempfile
import time
from typing import Any

from . import caricatore

ESTENSIONI = os.environ.get("JANUS_CMK_ESTENSIONI", "/var/lib/janus-pulse-checkmk/estensioni")

MAX_PACCHETTO = 10 << 20  # byte del file .mkp
MAX_ESTRATTO = 20 << 20  # byte di tutti i file estratti
MAX_FILE = 500
MAX_PACCHETTI = 50

_IMPRONTA = re.compile(r"^[0-9a-f]{64}$")
_NOME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FAMIGLIA = re.compile(r"^[a-z0-9_]{1,64}$")
_MODULO = re.compile(r"^[a-z0-9_]{1,64}\.py$")

# Parti di un MKP che si usano: i controlli nella cartella delle estensioni
# (Checkmk 2.3 e successivi). Le altre si ignorano o si rifiutano.
PARTE_CONTROLLI = "cmk_addons_plugins"
# Solo descrizioni, interfaccia e grafici: non servono a Pulse e non girano.
PARTI_IGNORATE = {"checkman", "doc", "locales", "mibs", "pnp-templates", "web", "gui"}
# Sottocartelle delle famiglie che non servono (interfaccia, grafici, manuale).
CARTELLE_IGNORATE = {"rulesets", "graphing", "checkman"}
# Codice che girerebbe altrove (host, sonda, programmi esterni): si rifiuta.
CARTELLE_RIFIUTATE = {"server_side_calls", "special_agents", "libexec", "agent", "bakery", "inventory_ui", "active_checks"}

# Importazioni ammesse nel codice di un controllo.
STDLIB = {
    "abc", "bisect", "collections", "collections.abc", "contextlib", "dataclasses", "datetime", "decimal", "enum", "fractions",
    "functools", "heapq", "ipaddress", "itertools", "json", "math", "operator", "re", "statistics", "string", "time", "typing",
    "typing_extensions", "__future__",
}
API = ("cmk.agent_based.v2", "cmk.plugins.lib")
VIETATI = {"eval", "exec", "compile", "__import__", "open", "input", "breakpoint", "globals", "locals", "vars", "memoryview", "help"}


class PacchettoNonValido(Exception):
    pass


# ---------------------------------------------------------------- verifica


def impronta(dati: bytes) -> str:
    return hashlib.sha256(dati).hexdigest()


def _membri(t: tarfile.TarFile) -> list[tarfile.TarInfo]:
    out = []
    for m in t.getmembers():
        if m.isdir():
            continue
        if not m.isfile():
            raise PacchettoNonValido(f"{m.name}: solo file normali, niente collegamenti o dispositivi")
        p = pathlib.PurePosixPath(m.name)
        if p.is_absolute() or ".." in p.parts or m.name.startswith("./"):
            p = pathlib.PurePosixPath(*[x for x in p.parts if x not in (".", "/")])
            if p.is_absolute() or ".." in p.parts:
                raise PacchettoNonValido(f"{m.name}: percorso fuori dal pacchetto")
        out.append(m)
    if len(out) > MAX_FILE:
        raise PacchettoNonValido("troppi file")
    return out


def _leggi_tar(dati: bytes, modo: str) -> dict[str, bytes]:
    try:
        with tarfile.open(fileobj=io.BytesIO(dati), mode=modo) as t:
            file: dict[str, bytes] = {}
            totale = 0
            for m in _membri(t):
                totale += m.size
                if totale > MAX_ESTRATTO:
                    raise PacchettoNonValido("pacchetto troppo grande una volta estratto")
                f = t.extractfile(m)
                if f is None:
                    raise PacchettoNonValido(f"{m.name}: illeggibile")
                file[str(pathlib.PurePosixPath(*pathlib.PurePosixPath(m.name).parts)).removeprefix("./")] = f.read()
            return file
    except (tarfile.TarError, EOFError, OSError) as e:
        raise PacchettoNonValido(f"archivio non valido: {e}") from None


def _controlla_codice(nome: str, sorgente: bytes, famiglia: str) -> list[str]:
    """Controllo statico: importazioni, funzioni pericolose, attributi nascosti."""
    try:
        albero = ast.parse(sorgente.decode("utf-8"), filename=nome)
    except (SyntaxError, UnicodeDecodeError, ValueError) as e:
        return [f"{nome}: non si legge come Python ({type(e).__name__})"]
    problemi = []
    proprio = f"cmk_addons.plugins.{famiglia}"

    def ammesso(modulo: str) -> bool:
        return modulo in STDLIB or any(modulo == a or modulo.startswith(a + ".") for a in API) or modulo == proprio or modulo.startswith(proprio + ".")

    for n in ast.walk(albero):
        riga = getattr(n, "lineno", 0)
        if isinstance(n, ast.Import):
            for a in n.names:
                if not ammesso(a.name):
                    problemi.append(f"{nome}:{riga}: importazione non ammessa «{a.name}»")
        elif isinstance(n, ast.ImportFrom):
            if n.level:
                continue  # relativa: resta nella famiglia
            if not n.module or not ammesso(n.module):
                problemi.append(f"{nome}:{riga}: importazione non ammessa «{n.module}»")
            if any(a.name == "*" for a in n.names):
                problemi.append(f"{nome}:{riga}: importazione con *")
        elif isinstance(n, ast.Name) and n.id in VIETATI:
            problemi.append(f"{nome}:{riga}: «{n.id}» non è ammesso")
        elif isinstance(n, ast.Attribute) and n.attr.startswith("__") and n.attr != "__name__":
            problemi.append(f"{nome}:{riga}: attributo nascosto «{n.attr}»")
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"getattr", "setattr", "delattr", "hasattr"}:
            a = n.args[1] if len(n.args) > 1 else None
            if not (isinstance(a, ast.Constant) and isinstance(a.value, str) and not a.value.startswith("_")):
                problemi.append(f"{nome}:{riga}: «{n.func.id}» solo con un nome scritto e non nascosto")
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            problemi.append(f"{nome}:{riga}: «{type(n).__name__.lower()}» non è ammesso")
    return problemi


def verifica(dati: bytes) -> dict[str, Any]:
    """Legge un MKP e dice che cosa contiene e che cosa non va. Non scrive nulla."""
    if len(dati) > MAX_PACCHETTO:
        raise PacchettoNonValido("file troppo grande")
    esterno = _leggi_tar(dati, "r:gz")
    try:
        info = json.loads(esterno["info.json"])
    except KeyError:
        raise PacchettoNonValido("manca info.json: non è un pacchetto di Checkmk 2.x") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise PacchettoNonValido("info.json non valido") from None
    if not isinstance(info, dict):
        raise PacchettoNonValido("info.json non valido")
    nome, versione = info.get("name"), info.get("version")
    if not isinstance(nome, str) or not _NOME.match(nome) or not isinstance(versione, str) or not _NOME.match(versione):
        raise PacchettoNonValido("nome o versione del pacchetto non validi")

    problemi: list[str] = []
    ignorati: list[str] = []
    moduli: dict[str, bytes] = {}
    for parte in sorted(k for k in esterno if k not in ("info", "info.json")):
        if not parte.endswith(".tar"):
            problemi.append(f"{parte}: file inatteso nel pacchetto")
            continue
        base = parte[:-4]
        if base in PARTI_IGNORATE:
            ignorati.append(parte)
            continue
        if base != PARTE_CONTROLLI:
            problemi.append(f"{parte}: parte non ammessa (solo controlli con l'API agent_based v2)")
            continue
        for percorso, contenuto in sorted(_leggi_tar(esterno[parte], "r:").items()):
            p = pathlib.PurePosixPath(percorso).parts
            if len(p) >= 2 and p[1] in CARTELLE_IGNORATE:
                ignorati.append(f"{base}/{percorso}")
            elif len(p) >= 2 and p[1] in CARTELLE_RIFIUTATE:
                problemi.append(f"{base}/{percorso}: codice che girerebbe fuori dall'esecutore")
            elif len(p) == 3 and _FAMIGLIA.match(p[0]) and p[1] == "agent_based" and _MODULO.match(p[2]) and p[2] != "__init__.py":
                moduli[percorso] = contenuto
            elif len(p) >= 2 and p[-1] == "__init__.py" and not contenuto.strip():
                continue  # vuoto: non serve, i pacchetti sono namespace
            else:
                problemi.append(f"{base}/{percorso}: file non ammesso")
    if not moduli:
        problemi.append("nessun controllo nella cartella cmk_addons/plugins/<famiglia>/agent_based")
    famiglie = sorted({pathlib.PurePosixPath(p).parts[0] for p in moduli})
    for percorso, sorgente in moduli.items():
        problemi += _controlla_codice(percorso, sorgente, pathlib.PurePosixPath(percorso).parts[0])
    return {
        "nome": nome,
        "versione": versione,
        "titolo": str(info.get("title", ""))[:200],
        "autore": str(info.get("author", ""))[:200],
        "impronta": impronta(dati),
        "richiede": str(info.get("version.min_required", ""))[:40],
        "famiglie": famiglie,
        "moduli": sorted(moduli),
        "ignorati": ignorati,
        "problemi": problemi,
        "valido": not problemi,
        "_sorgenti": moduli,
    }


# ---------------------------------------------------------------- installazione


def _cartella(base: str | None, imp: str) -> pathlib.Path:
    return pathlib.Path(base or ESTENSIONI, imp)


def installati(base: str | None = None) -> list[dict[str, Any]]:
    out = []
    p = pathlib.Path(base or ESTENSIONI)
    if not p.is_dir():
        return out
    for d in sorted(p.iterdir()):
        if not _IMPRONTA.match(d.name):
            continue
        try:
            with open(d / "pacchetto.json", encoding="utf-8") as f:
                out.append(json.load(f))
        except (OSError, json.JSONDecodeError):
            continue
    return out


def installa(dati: bytes, base: str | None = None, indice_base: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verifica, estrae i soli controlli e costruisce l'indice del pacchetto.

    L'indice si costruisce importando i moduli, cioè eseguendo il codice: lo fa
    un processo figlio con i limiti dell'esecutore (memoria, processore, niente
    rete), non questo processo.
    """
    r = verifica(dati)
    if not r["valido"]:
        raise PacchettoNonValido("il pacchetto non passa la verifica: " + "; ".join(r["problemi"][:5]))
    gia = installati(base)
    if len(gia) >= MAX_PACCHETTI:
        raise PacchettoNonValido("troppi pacchetti installati")
    for x in gia:
        if x["impronta"] != r["impronta"] and set(x["famiglie"]) & set(r["famiglie"]):
            raise PacchettoNonValido(f"famiglia già usata dal pacchetto {x['nome']} {x['versione']}: toglilo prima")
    base = base or ESTENSIONI
    pathlib.Path(base).mkdir(parents=True, exist_ok=True)
    finale = _cartella(base, r["impronta"])
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=".nuovo-", dir=base))
    try:
        for percorso, sorgente in r["_sorgenti"].items():
            dest = tmp.joinpath("cmk_addons", "plugins", *pathlib.PurePosixPath(percorso).parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(sorgente)
        indice = _indice_isolato(tmp)
        base_controlli = (indice_base or caricatore.leggi_indice())["controlli"]
        doppi = sorted(set(indice["controlli"]) & set(base_controlli))
        if doppi:
            raise PacchettoNonValido("controlli con lo stesso nome di quelli di Checkmk: " + ", ".join(doppi[:10]))
        if indice["errori"]:
            raise PacchettoNonValido("moduli che non si caricano: " + "; ".join(f"{k}: {v}" for k, v in list(indice["errori"].items())[:5]))
        if not indice["controlli"]:
            raise PacchettoNonValido("il pacchetto non definisce controlli")
        voce = {k: v for k, v in r.items() if not k.startswith("_")}
        voce.update(controlli=sorted(indice["controlli"]), installato=int(time.time()))
        (tmp / "indice.json").write_text(json.dumps(indice, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        (tmp / "pacchetto.json").write_text(json.dumps(voce, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
        for f in tmp.rglob("*"):
            f.chmod(0o755 if f.is_dir() else 0o644)
        tmp.chmod(0o755)
        if finale.exists():
            shutil.rmtree(finale)
        tmp.rename(finale)
        return voce
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)


def togli(chi: str, base: str | None = None) -> list[str]:
    tolti = []
    for x in installati(base):
        if chi in (x["impronta"], x["nome"]):
            shutil.rmtree(_cartella(base, x["impronta"]))
            tolti.append(x["impronta"])
    return tolti


def _indice_isolato(cartella: pathlib.Path) -> dict[str, Any]:
    import subprocess

    # Il figlio vede le stesse librerie di questo processo (nel pacchetto: lib/ con pydantic).
    codice = (
        "import json,sys;sys.path[:0]=json.loads(sys.argv[1]);"
        "from janus_cmk import isolamento,pacchetti;isolamento.applica();"
        "print(json.dumps(pacchetti.indice_estensione(sys.argv[2])))"
    )
    radice = str(pathlib.Path(__file__).resolve().parent.parent)
    percorso = [radice, caricatore.SORGENTI, *[x for x in sys.path if x and os.path.isdir(x)]]
    amb = {"JANUS_CMK_SORGENTI": caricatore.SORGENTI, "PATH": "/usr/bin:/bin"}
    p = subprocess.run([sys.executable, "-I", "-c", codice, json.dumps(percorso), str(cartella)], capture_output=True, timeout=120, check=False, env=amb)
    if p.returncode != 0:
        raise PacchettoNonValido("i controlli non si caricano: " + p.stderr.decode(errors="replace")[-300:])
    return json.loads(p.stdout)


def indice_estensione(cartella: str) -> dict[str, Any]:
    """Come caricatore.costruisci_indice, ma sui moduli di un pacchetto."""
    caricatore.prepara_percorso()
    if cartella not in sys.path:
        sys.path.insert(0, cartella)
    import importlib

    from cmk.agent_based.v2 import AgentSection, CheckPlugin, SimpleSNMPSection, SNMPSection

    sezioni: dict[str, Any] = {}
    controlli: dict[str, Any] = {}
    errori: dict[str, str] = {}
    for f in sorted(pathlib.Path(cartella, "cmk_addons", "plugins").glob("*/agent_based/*.py")):
        nome = ".".join(f.relative_to(cartella).with_suffix("").parts)
        try:
            m = importlib.import_module(nome)
        except Exception as e:  # noqa: BLE001 - il motivo va nel rapporto
            errori[nome] = f"{type(e).__name__}: {e}"[:300]
            continue
        for var, o in vars(m).items():
            if not var.startswith(caricatore.PREFISSI):
                continue
            if isinstance(o, AgentSection):
                sezioni[o.name] = {"modulo": nome, "var": var, "tipo": "agent", "analizzata": o.parsed_section_name or o.name}
            elif isinstance(o, (SNMPSection, SimpleSNMPSection)):
                sezioni[o.name] = {"modulo": nome, "var": var, "tipo": "snmp", "analizzata": o.parsed_section_name or o.name}
            elif isinstance(o, CheckPlugin):
                controlli[o.name] = {"modulo": nome, "var": var, "sezioni": list(o.sections or [o.name]), "servizio": o.service_name}
    return {"sezioni": sezioni, "controlli": controlli, "errori": errori}


# ---------------------------------------------------------------- esecuzione


def approvati(impronte: Any, base: str | None = None) -> list[dict[str, Any]]:
    """I pacchetti installati la cui impronta è nella richiesta della sonda."""
    if impronte is None:
        return []
    if not isinstance(impronte, list) or len(impronte) > MAX_PACCHETTI or not all(isinstance(x, str) and _IMPRONTA.match(x) for x in impronte):
        raise ValueError("pacchetti")
    voluti = set(impronte)
    return [x for x in installati(base) if x["impronta"] in voluti]


def unisci(indice: dict[str, Any], pacchetti: list[dict[str, Any]], base: str | None = None) -> tuple[dict[str, Any], list[str]]:
    """Aggiunge all'indice di Checkmk quelli dei pacchetti approvati; restituisce anche i loro controlli.

    Un nome già presente non si sovrascrive: vince Checkmk, poi il pacchetto installato prima.
    """
    out = {"sezioni": dict(indice["sezioni"]), "controlli": dict(indice["controlli"]), "errori": indice.get("errori", {})}
    nuovi: list[str] = []
    for x in pacchetti:
        cartella = str(_cartella(base, x["impronta"]))
        try:
            with open(os.path.join(cartella, "indice.json"), encoding="utf-8") as f:
                ind = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        if cartella not in sys.path:
            sys.path.append(cartella)
        for k, v in ind["sezioni"].items():
            out["sezioni"].setdefault(k, v)
        for k, v in ind["controlli"].items():
            if k not in out["controlli"]:
                out["controlli"][k] = v
                nuovi.append(k)
    return out, nuovi


# ---------------------------------------------------------------- riga di comando


def principale(argomenti: list[str]) -> int:
    """janus-pulse-checkmk verifica|installa FILE.mkp, togli NOME|IMPRONTA, pacchetti."""
    uso = "uso: janus-pulse-checkmk verifica|installa FILE.mkp | togli NOME|IMPRONTA | pacchetti"
    if not argomenti:
        print(uso, file=sys.stderr)
        return 2
    comando, resto = argomenti[0], argomenti[1:]
    try:
        if comando in ("verifica", "installa") and len(resto) == 1:
            dati = pathlib.Path(resto[0]).read_bytes()
            if comando == "verifica":
                r = {k: v for k, v in verifica(dati).items() if not k.startswith("_")}
                print(json.dumps(r, ensure_ascii=False, indent=1))
                if r["valido"]:
                    print("\nVerifica automatica superata. Prima di approvare l'impronta nel portale leggi il codice dei moduli e controlla la licenza.", file=sys.stderr)
                return 0 if r["valido"] else 1
            r = installa(dati)
            print(json.dumps(r, ensure_ascii=False, indent=1))
            print(f"\nInstallato. Gira solo dopo l'approvazione dell'impronta {r['impronta']} nel portale.", file=sys.stderr)
            return 0
        if comando == "togli" and len(resto) == 1:
            tolti = togli(resto[0])
            print(json.dumps({"tolti": tolti}))
            return 0 if tolti else 1
        if comando == "pacchetti" and not resto:
            print(json.dumps(installati(), ensure_ascii=False, indent=1))
            return 0
    except PacchettoNonValido as e:
        print(f"pacchetto non valido: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"errore: {e}", file=sys.stderr)
        return 1
    print(uso, file=sys.stderr)
    return 2
