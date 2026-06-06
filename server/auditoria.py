"""Logging de auditoria de eventos de segurança.

Regista eventos relevantes para análise forense e detecção de anomalias:
- Login falhado / bem-sucedido
- Registo de utilizador
- Alteração de membros de grupo
- Erros de PKI / handshake
"""

from __future__ import annotations

import logging
from pathlib import Path

from common.config import DIR_SERVIDOR

_LOG_FILE = Path(DIR_SERVIDOR) / "auditoria.log"


def _get_logger() -> logging.Logger:
    logger = logging.getLogger("ssi.auditoria")
    if not logger.handlers:
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(str(_LOG_FILE), encoding="utf-8")
        handler.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


def login_falhado(user_id: str, origem: str | None = None) -> None:
    """Regista tentativa de login falhada no log de auditoria."""
    _get_logger().warning("LOGIN_FALHADO user=%s origem=%s", user_id, origem or "?")


def login_sucesso(user_id: str, origem: str | None = None) -> None:
    """Regista login bem-sucedido no log de auditoria."""
    _get_logger().info("LOGIN_OK user=%s origem=%s", user_id, origem or "?")


def registo(user_id: str) -> None:
    """Regista criação de conta no log de auditoria."""
    _get_logger().info("REGISTO user=%s", user_id)


def grupo_criado(group_id: str, admin: str) -> None:
    """Regista criação de grupo no log de auditoria."""
    _get_logger().info("GRUPO_CRIADO group=%s admin=%s", group_id, admin)


def membro_adicionado(group_id: str, membro: str, por: str) -> None:
    """Regista adição de membro a grupo no log de auditoria."""
    _get_logger().info("MEMBRO_ADICIONADO group=%s membro=%s por=%s", group_id, membro, por)


def membro_removido(group_id: str, membro: str, por: str) -> None:
    """Regista remoção de membro de grupo no log de auditoria."""
    _get_logger().info("MEMBRO_REMOVIDO group=%s membro=%s por=%s", group_id, membro, por)


def erro_handshake(endereco: str, motivo: str) -> None:
    """Regista falha de handshake no log de auditoria."""
    _get_logger().warning("HANDSHAKE_FALHOU endereco=%s motivo=%s", endereco, motivo)
