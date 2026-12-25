# Changelog

## [Non rilasciato]

## [0.2.0] — 2026-12-25

Per Janus Pulse 0.13.0 (pacchetti di estensione approvati dal portale).

- **Pacchetti di estensione (MKP) di terzi**, con due chiavi: l'amministratore della piattaforma li verifica e li installa
  sulla sonda (`janus-pulse-checkmk verifica|installa|togli|pacchetti`) e il portale ne approva l'impronta SHA-256, che la
  sonda passa a ogni chiamata (`pacchetti`). Si tengono solo i controlli con l'API `agent_based` v2 nella cartella delle
  estensioni; agent per gli host, agenti speciali, vecchia API e programmi si rifiutano. Il controllo statico del codice
  ferma importazioni fuori dall'API e dalla libreria standard ammessa, `eval`, `exec`, `open`, attributi nascosti; l'indice
  si costruisce in un processo figlio con i limiti dell'esecutore. Un controllo con lo stesso nome di uno di Checkmk si
  rifiuta.

## [0.1.0] — 2026-12-24

Prima versione, per Janus Pulse 0.10.0 (controlli `cmk.agent` e `cmk.snmp`).

- Esecutore dei controlli di Checkmk Community 2.5.0p24: JSON in ingresso e in uscita, operazioni `elenco`, `piano`
  ed `esegui`; sezioni dell'agent Checkmk e tabelle SNMP ricostruite come in Checkmk; memoria fra un giro e l'altro
  tenuta dalla sonda; nessuna rete, limiti di memoria, processore e file.
- Controlli abilitati e provati con campioni: Linux e Windows (tempo acceso, file system, CPU, connessioni TCP, ora,
  memoria e servizi di Windows, aggiornamenti), interfacce e informazioni SNMP, consumabili delle stampanti, UPS.
- Pacchetto .deb per amd64 e arm64 con Python 3.13 autonomo; CI con prove e pacchetti.
