# janus-pulse-checkmk

Versione: 0.1.0

Esecutore dei controlli di **Checkmk Community** per Janus Pulse. Licenza **GPLv2**, come i controlli che contiene;
per questo vive fuori da `janus-pulse` (analisi di Janus Pulse §9.3, D-PLS-06).

## Che cosa fa

La sonda di Janus Pulse legge i dati (uscita dell'agent Checkmk già installato sugli host, valori SNMP degli apparati)
e li passa a questo programma come JSON sullo standard input. Il programma fa girare i controlli originali di Checkmk
(API `cmk.agent_based.v2`) e restituisce i servizi trovati con stato, testo, metriche e la memoria da ripassare la volta
dopo. Non apre connessioni, non riceve credenziali, non conosce l'azienda: ogni chiamata è un processo nuovo, con
limiti di memoria e di tempo.

| Operazione | Ingresso | Uscita |
|---|---|---|
| `elenco` | — | versione di Checkmk, controlli abilitati e disponibili |
| `piano` | valori SNMP già letti, `vuoti` | OID da leggere (`valori`, `successivi` con GetNext, `colonne`) e sezioni riconosciute |
| `esegui` | `agent` e/o `snmp`, `parametri`, `memoria`, `controlli`, `prova`, `pacchetti` | `servizi`, `memoria`, `errori`, `sconosciuti` |

I valori SNMP hanno la forma della sonda: `{"o": oid, "t": testo}` o `{"o": oid, "n": numero}`; `"i": true` per gli
identificativi (sysObjectID), i testi binari come `0x…`.

## Versione di Checkmk e controlli abilitati

- Checkmk **v2.5.0p24**, commit fissato in `script/scarica-checkmk.sh`. Si scaricano solo i controlli (cartelle
  `agent_based` e librerie), mai il codice delle edizioni commerciali.
- Sono abilitati solo i controlli provati con i campioni di `tests/campioni` (`janus_cmk/abilitati.json`). Gli altri
  girano solo con `"prova": true`, che il portale manda quando l'amministratore della piattaforma li accende.
- I controlli propri di Janus Pulse vincono sempre su quelli di Checkmk: lo decide il Centro.

## Pacchetti di estensione (MKP)

Un pacchetto di terzi gira solo con **due chiavi**:

1. l'amministratore della piattaforma lo verifica e lo installa sulla sonda:

   ```bash
   janus-pulse-checkmk verifica pacchetto.mkp   # rapporto JSON; esce con 1 se qualcosa non va
   janus-pulse-checkmk installa pacchetto.mkp   # in /var/lib/janus-pulse-checkmk/estensioni/<impronta>
   janus-pulse-checkmk pacchetti                # quelli installati
   janus-pulse-checkmk togli NOME|IMPRONTA
   ```

2. nel portale approva l'**impronta SHA-256** stampata dalla verifica, con la licenza del pacchetto: il portale la mette
   nella configurazione firmata della sonda e la sonda la passa all'esecutore (`"pacchetti": [impronta…]`).

Si tengono solo i moduli `cmk_addons/plugins/<famiglia>/agent_based/*.py` (API `cmk.agent_based.v2`); manuale,
interfaccia e grafici si ignorano; agent per gli host, agenti speciali, vecchia API, librerie e programmi si rifiutano. Il
codice passa un controllo statico (importazioni solo dall'API, da `cmk.plugins.lib`, dalla famiglia stessa e da una parte
della libreria standard; niente `eval`, `exec`, `open`, `__import__`, attributi nascosti) e l'indice si costruisce in un
processo figlio con i limiti dell'esecutore. Il controllo statico **non sostituisce** la lettura del codice e la verifica
della licenza, che restano all'amministratore. Un controllo con lo stesso nome di uno di Checkmk, o una famiglia già usata da
un altro pacchetto, si rifiuta. L'installazione è l'unica cosa che scrive su disco; l'esecutore legge e basta.

## Sviluppo

```bash
sh script/scarica-checkmk.sh checkmk
python3 -m pip install --require-hashes --only-binary=:all: -r requisiti.txt
JANUS_CMK_SORGENTI=$PWD/checkmk python3 -I tests/test_esegui.py
JANUS_CMK_SORGENTI=$PWD/checkmk python3 -I tests/test_pacchetti.py
```

Pacchetto: `bash script/costruisci.sh VERSIONE amd64|arm64` (serve nfpm). Installa in `/usr/lib/janus-pulse-checkmk`
un Python 3.13 autonomo (python-build-standalone), pydantic, i controlli e l'indice.
