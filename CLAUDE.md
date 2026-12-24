# Regole di sviluppo di janus-pulse-checkmk

- Licenza **GPLv2**: qui sta tutto ciò che usa codice di Checkmk; in `janus-pulse` non ne entra mai.
- Solo **Checkmk Community**, alla versione fissata in `script/scarica-checkmk.sh`; mai codice delle edizioni
  commerciali. Cambiare versione è una richiesta del titolare, con le prove rifatte.
- L'esecutore **non apre connessioni**, non riceve credenziali né l'identità dell'azienda, non scrive su disco.
- Un controllo entra in `janus_cmk/abilitati.json` solo con un campione in `tests/campioni` e una prova che lo copre.
- Messaggi e codici: l'esecutore restituisce dati e codici; i testi di Checkmk restano in inglese come li scrive
  Checkmk e il portale li mostra come «testo del controllo».
- Prima della PR: `JANUS_CMK_SORGENTI=… python3 -I tests/test_esegui.py`. Versione SemVer, cambiata solo su richiesta
  (README e CHANGELOG); il lavoro non rilasciato sta in «Non rilasciato».
