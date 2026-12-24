"""Prove dell'esecutore. Servono i sorgenti di Checkmk scaricati con
script/scarica-checkmk.sh, nella cartella indicata da JANUS_CMK_SORGENTI."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest

RADICE = pathlib.Path(__file__).resolve().parent.parent
CAMPIONI = RADICE / "tests" / "campioni"
sys.path.insert(0, str(RADICE))

from janus_cmk import caricatore, esegui  # noqa: E402


def setUpModule() -> None:
    if not pathlib.Path(caricatore.SORGENTI, "cmk").is_dir():
        raise unittest.SkipTest(f"sorgenti di Checkmk assenti in {caricatore.SORGENTI}")
    caricatore.prepara_percorso()
    if not pathlib.Path(caricatore.SORGENTI, "indice.json").exists():
        indice = caricatore.costruisci_indice()
        pathlib.Path(caricatore.SORGENTI, "indice.json").write_text(json.dumps(indice))


def agent(nome: str, **altro: object) -> dict:
    return esegui.gestisci({"operazione": "esegui", "agent": (CAMPIONI / nome).read_text(), **altro})


def snmp(nome: str, **altro: object) -> dict:
    return esegui.gestisci({"operazione": "esegui", "snmp": json.loads((CAMPIONI / nome).read_text()), **altro})


def per_servizio(r: dict) -> dict[str, dict]:
    return {s["servizio"]: s for s in r["servizi"]}


class Sezioni(unittest.TestCase):
    def test_separatore_e_altri_host(self) -> None:
        s = esegui.sezioni_agent("<<<a>>>\nx  y\n<<<b:sep(9)>>>\nuno due\ttre\n<<<<altro>>>>\n<<<a>>>\nnon mio\n<<<<>>>>\n<<<a>>>\nz\n")
        self.assertEqual(s["a"], [["x", "y"], ["z"]])
        self.assertEqual(s["b"], [["uno due", "tre"]])

    def test_tabella_con_buchi_fine_oid_e_byte(self) -> None:
        from cmk.agent_based.v2 import OIDBytes, OIDEnd, SNMPTree

        v = esegui.ValoriSNMP([
            {"o": "1.2.3.1.1", "t": "a"}, {"o": "1.2.3.1.2", "t": "b"},
            {"o": "1.2.3.2.2", "n": 7}, {"o": "1.2.3.3.1", "t": "0x0aff"},
        ])
        t = esegui.tabella(SNMPTree(base=".1.2.3", oids=[OIDEnd(), "1", "2", OIDBytes("3")]), v)
        self.assertEqual(t, [["1", "a", "", [10, 255]], ["2", "b", "7", []]])

    def test_rilevamento(self) -> None:
        v = esegui.ValoriSNMP([{"o": "1.3.6.1.2.1.1.2.0", "t": "1.3.6.1.4.1.935", "i": True}])
        self.assertTrue(esegui.rilevato([[(".1.3.6.1.2.1.1.2.0", r"\.1\.3\.6\.1\.4\.1\.935", True)]], v))
        self.assertTrue(esegui.rilevato([[(".1.3.6.1.2.1.25.1.1.0", ".*", False)]], v))  # not_exists
        self.assertFalse(esegui.rilevato([[(".1.3.6.1.2.1.25.1.1.0", ".*", True)]], v))  # exists


class Campioni(unittest.TestCase):
    def test_linux(self) -> None:
        r = agent("linux.txt")
        s = per_servizio(r)
        self.assertEqual(r["errori"], [])
        for nome in ("CPU load", "Number of threads", "Filesystem /", "CPU utilization", "Uptime", "TCP Connections", "NTP Time"):
            self.assertIn(nome, s)
        self.assertEqual(s["Filesystem /"]["stato"], 0)
        self.assertIn("65.38%", s["Filesystem /"]["testo"])
        self.assertTrue(any(m["nome"] == "fs_used" for m in s["Filesystem /"]["metriche"]))
        self.assertNotIn("Filesystem /run", s)  # tmpfs: non si cerca, come in Checkmk

    def test_windows(self) -> None:
        r = agent("windows.txt")
        s = per_servizio(r)
        self.assertEqual(r["errori"], [])
        self.assertEqual(s["Memory"]["stato"], 0)
        self.assertEqual(s["System Updates"]["stato"], 2)  # due aggiornamenti importanti
        self.assertIn("Stopped services: 1", s["Service Summary"]["testo"])
        self.assertIn("Filesystem C:/", s)

    def test_apparato_di_rete(self) -> None:
        s = per_servizio(snmp("rete.json"))
        self.assertIn("[uplink], (up)", s["Interface 1"]["testo"])
        self.assertNotIn("Interface 2", s)  # porta giù: non si cerca, come in Checkmk
        self.assertIn("sw-01", s["SNMP Info"]["testo"])

    def test_stampante_e_ups(self) -> None:
        s = per_servizio(snmp("stampante.json"))
        self.assertEqual(s["Supply Black Cartridge HP CF410A"]["stato"], 2)
        self.assertEqual(s["Supply Cyan Cartridge HP CF411A"]["stato"], 0)
        s = per_servizio(snmp("ups.json"))
        self.assertIn("100.00%", s["Battery capacity"]["testo"])
        self.assertEqual(s["OUT load phase 1"]["stato"], 0)

    def test_ogni_abilitato_ha_un_campione(self) -> None:
        provati = set()
        for f in sorted(CAMPIONI.iterdir()):
            r = agent(f.name) if f.suffix == ".txt" else snmp(f.name)
            provati |= {s["controllo"] for s in r["servizi"]}
        self.assertEqual(sorted(set(esegui.abilitati()) - provati), [])


class Comportamento(unittest.TestCase):
    def test_memoria_fra_un_giro_e_l_altro(self) -> None:
        testo = (CAMPIONI / "linux.txt").read_text()
        primo = esegui.gestisci({"operazione": "esegui", "agent": testo, "controlli": ["kernel_util"]})
        self.assertIn("kernel_util\x1f", primo["memoria"])
        dopo = testo.replace("1700000000", "1700000060").replace("cpu  1000 0 500 100000", "cpu  1600 0 800 100900")
        secondo = esegui.gestisci({"operazione": "esegui", "agent": dopo, "controlli": ["kernel_util"], "memoria": primo["memoria"]})
        self.assertIn("Total CPU: 50.00%", secondo["servizi"][0]["testo"])

    def test_solo_abilitati_senza_prova(self) -> None:
        r = agent("linux.txt", controlli=["uptime", "ps"])
        self.assertEqual({s["controllo"] for s in r["servizi"]}, {"uptime"})
        r = agent("linux.txt", controlli=["uptime", "nessuno"], prova=True)
        self.assertEqual(r["sconosciuti"], ["nessuno"])

    def test_parametri(self) -> None:
        r = agent("linux.txt", controlli=["df"], parametri={"df": {"controllo": {"levels": (50.0, 60.0)}}})
        self.assertEqual(per_servizio(r)["Filesystem /"]["stato"], 2)

    def test_piano(self) -> None:
        v = json.loads((CAMPIONI / "ups.json").read_text())
        p = esegui.gestisci({"operazione": "piano", "snmp": []})
        self.assertIn("1.3.6.1.2.1.1.2.0", p["valori"])
        p = esegui.gestisci({"operazione": "piano", "snmp": v[:3], "vuoti": ["1.3.6.1.2.1.31.1.1.1.6"]})
        self.assertIn("ups_battery_capacity", p["sezioni"])
        self.assertIn("1.3.6.1.2.1.33.1.2.4.0", p["colonne"])

    def test_richiesta_non_valida(self) -> None:
        with self.assertRaises(esegui.RichiestaNonValida):
            esegui.gestisci({"operazione": "cancella"})
        with self.assertRaises(esegui.RichiestaNonValida):
            esegui.gestisci({"operazione": "esegui", "agent": 3})

    def test_elenco(self) -> None:
        r = esegui.gestisci({"operazione": "elenco"})
        self.assertTrue(r["checkmk"].startswith("v2."))
        self.assertGreater(len(r["disponibili"]), 1000)
        self.assertLessEqual(set(r["abilitati"]), set(r["disponibili"]))


class Processo(unittest.TestCase):
    """L'esecutore come lo avvia la sonda: JSON dentro, JSON fuori, senza rete."""

    def avvia(self, dati: bytes) -> tuple[int, dict]:
        avvio = str(RADICE / "bin" / "janus-pulse-checkmk")
        p = subprocess.run([sys.executable, "-I", avvio], input=dati, capture_output=True, cwd="/", env={"JANUS_CMK_SORGENTI": caricatore.SORGENTI}, timeout=60)
        return p.returncode, json.loads(p.stdout)

    def test_esegue(self) -> None:
        codice, r = self.avvia(json.dumps({"operazione": "esegui", "agent": (CAMPIONI / "linux.txt").read_text()}).encode())
        self.assertEqual(codice, 0)
        self.assertIn("Uptime", per_servizio(r))

    def test_ingresso_rotto(self) -> None:
        codice, r = self.avvia(b"{rotto")
        self.assertEqual((codice, r["errore"]), (2, "non_valido"))

    def test_niente_rete(self) -> None:
        from janus_cmk import isolamento

        codice = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from janus_cmk import isolamento; isolamento.applica(); import socket; socket.create_connection(('127.0.0.1', 9))", str(RADICE)], capture_output=True, timeout=30)
        self.assertNotEqual(codice.returncode, 0)
        self.assertIn(b"ReteVietata", codice.stderr)
        self.assertTrue(issubclass(isolamento.ReteVietata, OSError))


if __name__ == "__main__":
    unittest.main()
