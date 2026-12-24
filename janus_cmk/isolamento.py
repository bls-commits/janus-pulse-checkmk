"""Limiti che l'esecutore si dà da solo, oltre a quelli della sonda.

La sonda lo avvia senza rete, senza privilegi e con un tempo massimo; qui si
aggiungono limiti di memoria e di processore e si tolgono le connessioni, così
un controllo di Checkmk difettoso non può aprire la rete né crescere senza fine.
"""

from __future__ import annotations

import os
import resource
import socket

MAX_INGRESSO = 16 << 20  # byte della richiesta
MAX_MEMORIA = int(os.environ.get("JANUS_CMK_MEMORIA_MB", "512")) << 20
MAX_CPU_S = int(os.environ.get("JANUS_CMK_CPU_S", "30"))


class ReteVietata(OSError):
    pass


def _vietata(*_a: object, **_k: object) -> None:
    raise ReteVietata("rete non permessa all'esecutore Checkmk")


def applica() -> None:
    for limite, valore in ((resource.RLIMIT_AS, MAX_MEMORIA), (resource.RLIMIT_CPU, MAX_CPU_S), (resource.RLIMIT_NOFILE, 64)):
        try:
            morbido, duro = resource.getrlimit(limite)
            nuovo = valore if duro == resource.RLIM_INFINITY else min(valore, duro)
            resource.setrlimit(limite, (nuovo, nuovo))
        except (ValueError, OSError):
            pass
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))  # nessun processo figlio
    except (ValueError, OSError):
        pass
    # Nessuna connessione: i controlli di Checkmk lavorano su dati già letti.
    socket.socket = _vietata  # type: ignore[assignment,misc]
    socket.create_connection = _vietata  # type: ignore[assignment]
    socket.getaddrinfo = _vietata  # type: ignore[assignment]
