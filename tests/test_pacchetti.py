"""Prove dei pacchetti di estensione (MKP). Servono i sorgenti di Checkmk, come per test_esegui."""

from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest

RADICE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RADICE))

from janus_cmk import caricatore, esegui, pacchetti  # noqa: E402

# Un controllo scritto per queste prove: temperatura di sonde con nome e valore.
CONTROLLO = b'''
from cmk.agent_based.v2 import AgentSection, CheckPlugin, CheckResult, DiscoveryResult, Metric, Result, Service, State


def parse_janus_temperatura(string_table):
    return {riga[0]: float(riga[1]) for riga in string_table if len(riga) == 2}


agent_section_janus_temperatura = AgentSection(name="janus_temperatura", parse_function=parse_janus_temperatura)


def discover_janus_temperatura(section) -> DiscoveryResult:
    for nome in section:
        yield Service(item=nome)


def check_janus_temperatura(item, params, section) -> CheckResult:
    if item not in section:
        return
    v = section[item]
    stato = State.CRIT if v >= params["critico"] else State.WARN if v >= params["attenzione"] else State.OK
    yield Result(state=stato, summary=f"{v:.1f} C")
    yield Metric("temperatura", v)


check_plugin_janus_temperatura = CheckPlugin(
    name="janus_temperatura",
    service_name="Temperatura %s",
    discovery_function=discover_janus_temperatura,
    check_function=check_janus_temperatura,
    check_default_parameters={"attenzione": 40.0, "critico": 50.0},
    check_ruleset_name="janus_temperatura",
)
'''

AGENT = "<<<janus_temperatura>>>\ningresso 21.5\nsala 45\n<<<uptime>>>\n12345 678\n"


def _tar(file: dict[str, bytes], gz: bool = False, collegamento: str | None = None) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz" if gz else "w") as t:
        for nome, dati in file.items():
            i = tarfile.TarInfo(nome)
            i.size = len(dati)
            t.addfile(i, io.BytesIO(dati))
        if collegamento:
            i = tarfile.TarInfo(collegamento)
            i.type = tarfile.SYMTYPE
            i.linkname = "/etc/passwd"
            t.addfile(i)
    return b.getvalue()


def mkp(controlli: dict[str, bytes] | None = None, altre: dict[str, bytes] | None = None, nome: str = "janus_prova", collegamento: str | None = None) -> bytes:
    controlli = {"janus_prova/agent_based/temperatura.py": CONTROLLO} if controlli is None else controlli
    info = {"name": nome, "version": "1.0.0", "title": "Prova", "author": "Prove di Janus Pulse", "version.min_required": "2.3.0",
            "files": {"cmk_addons_plugins": sorted(controlli)}}
    parti = {"info.json": json.dumps(info).encode(), "info": repr(info).encode(), "cmk_addons_plugins.tar": _tar(controlli, collegamento=collegamento)}
    parti.update(altre or {})
    return _tar(parti, gz=True)


def setUpModule() -> None:
    if not pathlib.Path(caricatore.SORGENTI, "cmk").is_dir():
        raise unittest.SkipTest(f"sorgenti di Checkmk assenti in {caricatore.SORGENTI}")
    caricatore.prepara_percorso()
    if not pathlib.Path(caricatore.SORGENTI, "indice.json").exists():
        pathlib.Path(caricatore.SORGENTI, "indice.json").write_text(json.dumps(caricatore.costruisci_indice()))


class Verifica(unittest.TestCase):
    def test_buono(self) -> None:
        dati = mkp(altre={"checkman.tar": _tar({"janus_temperatura": b"title: x"})})
        r = pacchetti.verifica(dati)
        self.assertTrue(r["valido"], r["problemi"])
        self.assertEqual(r["famiglie"], ["janus_prova"])
        self.assertEqual(r["impronta"], pacchetti.impronta(dati))
        self.assertIn("checkman.tar", r["ignorati"])

    def test_cattivi(self) -> None:
        casi = {
            "importazione": mkp({"janus_prova/agent_based/t.py": b"import os\n"}),
            "subprocess": mkp({"janus_prova/agent_based/t.py": b"from subprocess import run\n"}),
            "eval": mkp({"janus_prova/agent_based/t.py": b"x = eval('1')\n"}),
            "open": mkp({"janus_prova/agent_based/t.py": b"open('/etc/passwd')\n"}),
            "dunder": mkp({"janus_prova/agent_based/t.py": b"x = ().__class__.__bases__\n"}),
            "getattr": mkp({"janus_prova/agent_based/t.py": b"n = 'x'\ngetattr(object, n)\n"}),
            "agenti speciali": mkp({"janus_prova/agent_based/t.py": CONTROLLO, "janus_prova/server_side_calls/x.py": b"pass\n"}),
            "agent sugli host": mkp(altre={"agents.tar": _tar({"plugins/x.sh": b"#!/bin/sh\n"})}),
            "vecchia API": mkp(altre={"checks.tar": _tar({"x": b"pass\n"})}),
            "fuori posto": mkp({"janus_prova/lib/x.py": b"pass\n"}),
            "vuoto": mkp({}),
        }
        for motivo, dati in casi.items():
            with self.subTest(motivo):
                self.assertFalse(pacchetti.verifica(dati)["valido"])
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.verifica(mkp(collegamento="janus_prova/agent_based/x.py"))
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.verifica(b"non un archivio")
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.verifica(mkp(nome="../fuori"))
        senza_info = _tar({"cmk_addons_plugins.tar": _tar({})}, gz=True)
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.verifica(senza_info)


class Installazione(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="estensioni-")
        self.vecchia = pacchetti.ESTENSIONI
        pacchetti.ESTENSIONI = self.base
        self.addCleanup(setattr, pacchetti, "ESTENSIONI", self.vecchia)

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.base, ignore_errors=True)

    def test_due_chiavi(self) -> None:
        dati = mkp()
        voce = pacchetti.installa(dati, self.base)
        self.assertEqual(voce["controlli"], ["janus_temperatura"])
        self.assertEqual([x["impronta"] for x in pacchetti.installati(self.base)], [voce["impronta"]])
        # Senza l'impronta approvata il controllo non esiste per l'esecutore.
        indice = caricatore.leggi_indice()
        _, estesi = pacchetti.unisci(indice, pacchetti.approvati(None, self.base), self.base)
        self.assertEqual(estesi, [])
        _, estesi = pacchetti.unisci(indice, pacchetti.approvati(["0" * 64], self.base), self.base)
        self.assertEqual(estesi, [])
        # Approvato: gira con l'uscita dell'agent, insieme a quelli di Checkmk.
        r = self._esegui({"operazione": "esegui", "agent": AGENT, "pacchetti": [voce["impronta"]]})
        servizi = {s["servizio"]: s for s in r["servizi"]}
        self.assertEqual(servizi["Temperatura ingresso"]["stato"], 0, r)
        self.assertEqual(servizi["Temperatura sala"]["stato"], 1)
        self.assertEqual(servizi["Temperatura sala"]["metriche"][0]["valore"], 45)
        self.assertIn("Uptime", servizi)
        # Non approvato: solo Checkmk.
        r = self._esegui({"operazione": "esegui", "agent": AGENT})
        self.assertNotIn("Temperatura sala", {s["servizio"] for s in r["servizi"]})
        # Impronte non valide: richiesta rifiutata.
        with self.assertRaises(esegui.RichiestaNonValida):
            self._esegui({"operazione": "esegui", "agent": AGENT, "pacchetti": ["../x"]})
        e = self._esegui({"operazione": "elenco", "pacchetti": [voce["impronta"]]})
        self.assertIn("janus_temperatura", e["abilitati"])
        self.assertEqual(e["pacchetti"][0]["nome"], "janus_prova")
        self.assertEqual(pacchetti.togli("janus_prova", self.base), [voce["impronta"]])
        self.assertEqual(pacchetti.installati(self.base), [])

    def test_rifiuti(self) -> None:
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.installa(mkp({"janus_prova/agent_based/t.py": b"import socket\n"}), self.base)
        # Stesso nome di un controllo di Checkmk.
        doppio = CONTROLLO.replace(b'name="janus_temperatura",\n    service_name', b'name="uptime",\n    service_name')
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.installa(mkp({"janus_prova/agent_based/t.py": doppio}), self.base)
        # Un modulo che fallisce all'importazione.
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.installa(mkp({"janus_prova/agent_based/t.py": b"x = 1 / 0\n"}), self.base)
        # Un modulo che si ferma con un errore mentre si carica (nel processo figlio, con i limiti).
        rete = b"from cmk.agent_based.v2 import AgentSection\nimport json\nraise RuntimeError(json.dumps(1))\n"
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.installa(mkp({"janus_prova/agent_based/t.py": rete}), self.base)
        # Famiglia già di un altro pacchetto.
        pacchetti.installa(mkp(), self.base)
        with self.assertRaises(pacchetti.PacchettoNonValido):
            pacchetti.installa(mkp(nome="altro"), self.base)
        self.assertEqual(len(pacchetti.installati(self.base)), 1)

    def test_riga_di_comando(self) -> None:
        f = pathlib.Path(self.base, "p.mkp")
        f.write_bytes(mkp())
        amb = {**os.environ, "JANUS_CMK_ESTENSIONI": self.base, "JANUS_CMK_SORGENTI": caricatore.SORGENTI}
        cmd = [sys.executable, "-c", "import sys;sys.path.insert(0,sys.argv[1]);from janus_cmk import pacchetti;sys.exit(pacchetti.principale(sys.argv[2:]))", str(RADICE)]
        p = subprocess.run([*cmd, "verifica", str(f)], capture_output=True, env=amb, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["valido"])
        p = subprocess.run([*cmd, "installa", str(f)], capture_output=True, env=amb, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(b"approvazione", p.stderr)
        f.write_bytes(mkp({"janus_prova/agent_based/t.py": b"import os\n"}))
        p = subprocess.run([*cmd, "verifica", str(f)], capture_output=True, env=amb, check=False)
        self.assertEqual(p.returncode, 1)

    def _esegui(self, richiesta: dict) -> dict:
        return esegui.gestisci(richiesta)

if __name__ == "__main__":
    unittest.main()
