# Changelog

## [Non rilasciato]

## [0.1.0] — 2026-12-24

Prima versione, per Janus Pulse 0.10.0 (controlli `cmk.agent` e `cmk.snmp`).

- Esecutore dei controlli di Checkmk Community 2.5.0p24: JSON in ingresso e in uscita, operazioni `elenco`, `piano`
  ed `esegui`; sezioni dell'agent Checkmk e tabelle SNMP ricostruite come in Checkmk; memoria fra un giro e l'altro
  tenuta dalla sonda; nessuna rete, limiti di memoria, processore e file.
- Controlli abilitati e provati con campioni: Linux e Windows (tempo acceso, file system, CPU, connessioni TCP, ora,
  memoria e servizi di Windows, aggiornamenti), interfacce e informazioni SNMP, consumabili delle stampanti, UPS.
- Pacchetto .deb per amd64 e arm64 con Python 3.13 autonomo; CI con prove e pacchetti.
