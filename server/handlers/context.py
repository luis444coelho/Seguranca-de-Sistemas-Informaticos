from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path

from common.config import MAILBOX_TTL_SEGUNDOS
from common.secure_channel.session import SecureSession
from server.historico import HistoricoEventos
from server.auth import Auth
from server.ca import CA
from server.directory import Directory
from server.grupos import Grupos
from server.mailbox import Mailbox
from server.sessions import Sessions


@dataclass
class ServerContext:
    ca: CA
    auth: Auth
    historico: HistoricoEventos
    directory: Directory
    mailbox: Mailbox
    sessions: Sessions
    grupos: Grupos
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    session_lock: threading.Lock = field(default_factory=threading.Lock)
    socket_sessions: dict[int, SecureSession] = field(default_factory=dict)


def create_server_context(base_dir: str) -> ServerContext:
    """Cria e inicializa todos os componentes do servidor (CA, auth, mailbox, etc.)."""
    ca = CA(base_dir)
    historico = HistoricoEventos(str(Path(base_dir) / "historico.log"))
    return ServerContext(
        ca=ca,
        auth=Auth(base_dir, ca=ca, historico=historico),
        historico=historico,
        directory=Directory(base_dir),
        mailbox=Mailbox(str(Path(base_dir) / "mailbox.json"), ttl_seconds=MAILBOX_TTL_SEGUNDOS),
        sessions=Sessions(),
        grupos=Grupos(str(Path(base_dir) / "grupos.json")),
    )
