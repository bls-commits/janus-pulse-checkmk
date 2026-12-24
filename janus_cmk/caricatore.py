"""Caricamento dei controlli di Checkmk (API agent_based v2).

L'indice si costruisce una volta, quando si prepara il pacchetto: importa tutti i
moduli dei controlli e annota dove stanno sezioni e controlli. A ogni esecuzione
si importano solo i moduli che servono ai controlli richiesti, così l'avvio
resta rapido.
"""

from __future__ import annotations

import importlib
import json
import os
import pathlib
import sys
from dataclasses import dataclass, field
from typing import Any

SORGENTI = os.environ.get("JANUS_CMK_SORGENTI", "/usr/lib/janus-pulse-checkmk/checkmk")
PREFISSI = ("agent_section_", "snmp_section_", "check_plugin_")


def prepara_percorso(sorgenti: str = SORGENTI) -> None:
    if sorgenti not in sys.path:
        sys.path.insert(0, sorgenti)


def moduli_dei_controlli(sorgenti: str = SORGENTI) -> list[str]:
    base = pathlib.Path(sorgenti, "cmk", "plugins")
    nomi = []
    for f in sorted(base.glob("*/agent_based/**/*.py")):
        if f.name == "__init__.py":
            continue
        parti = f.relative_to(sorgenti).with_suffix("").parts
        nomi.append(".".join(parti))
    return nomi


def _oggetti(modulo: Any) -> dict[str, Any]:
    return {k: v for k, v in vars(modulo).items() if k.startswith(PREFISSI)}


def costruisci_indice(sorgenti: str = SORGENTI) -> dict[str, Any]:
    """Indice: sezioni grezze e controlli, con il modulo e il nome della variabile."""
    prepara_percorso(sorgenti)
    from cmk.agent_based.v2 import AgentSection, CheckPlugin, SimpleSNMPSection, SNMPSection

    sezioni: dict[str, Any] = {}
    controlli: dict[str, Any] = {}
    errori: dict[str, str] = {}
    for nome in moduli_dei_controlli(sorgenti):
        try:
            m = importlib.import_module(nome)
        except Exception as e:  # un modulo che non si carica resta fuori, con il motivo
            errori[nome] = f"{type(e).__name__}: {e}"[:300]
            continue
        for var, o in _oggetti(m).items():
            if isinstance(o, AgentSection):
                sezioni[o.name] = {"modulo": nome, "var": var, "tipo": "agent", "analizzata": o.parsed_section_name or o.name}
            elif isinstance(o, (SNMPSection, SimpleSNMPSection)):
                sezioni[o.name] = {"modulo": nome, "var": var, "tipo": "snmp", "analizzata": o.parsed_section_name or o.name}
            elif isinstance(o, CheckPlugin):
                controlli[o.name] = {"modulo": nome, "var": var, "sezioni": list(o.sections or [o.name]), "servizio": o.service_name}
    return {"sezioni": sezioni, "controlli": controlli, "errori": errori}


@dataclass
class Registro:
    """Sezioni e controlli caricati per una esecuzione."""

    indice: dict[str, Any]
    sezioni: dict[str, Any] = field(default_factory=dict)  # nome grezzo -> oggetto sezione
    controlli: dict[str, Any] = field(default_factory=dict)  # nome -> CheckPlugin

    def carica(self, nomi_controlli: list[str]) -> list[str]:
        """Importa i controlli chiesti e le sezioni che li alimentano; restituisce i nomi sconosciuti."""
        sconosciuti = []
        analizzate: set[str] = set()
        for n in nomi_controlli:
            voce = self.indice["controlli"].get(n)
            if voce is None:
                sconosciuti.append(n)
                continue
            self.controlli[n] = getattr(importlib.import_module(voce["modulo"]), voce["var"])
            analizzate.update(voce["sezioni"])
        for grezza, voce in self.indice["sezioni"].items():
            if voce["analizzata"] in analizzate:
                self.sezioni[grezza] = getattr(importlib.import_module(voce["modulo"]), voce["var"])
        return sconosciuti


def leggi_indice(percorso: str | None = None) -> dict[str, Any]:
    percorso = percorso or os.path.join(SORGENTI, "indice.json")
    with open(percorso, encoding="utf-8") as f:
        return json.load(f)


if __name__ == "__main__":
    dest = sys.argv[1] if len(sys.argv) > 1 else SORGENTI
    indice = costruisci_indice(dest)
    with open(os.path.join(dest, "indice.json"), "w", encoding="utf-8") as f:
        json.dump(indice, f, ensure_ascii=False, indent=1, sort_keys=True)
    print(f"{len(indice['controlli'])} controlli, {len(indice['sezioni'])} sezioni, {len(indice['errori'])} moduli non caricati")
