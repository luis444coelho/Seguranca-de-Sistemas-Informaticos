from __future__ import annotations

import socket
from typing import Any

from common.erros import ERRO_PEDIDO_INVALIDO
from common.mensagens import erro

from .context import ServerContext
from .direct import handle_direct
from .groups import handle_groups


def _with_seq(req: dict[str, Any], rsp: dict[str, Any]) -> dict[str, Any]:
    seq = req.get("seq")
    if seq is not None:
        rsp = dict(rsp)
        rsp["seq"] = seq
    return rsp


def dispatch_message(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any] | None:
    """Encaminha uma mensagem para o handler correcto (directo ou grupo)."""
    tipo = mensagem.get("tipo")

    handled, resposta = handle_direct(ctx, ligacao, mensagem, tipo)
    if handled:
        if resposta is None:
            return None
        return _with_seq(mensagem, resposta)

    handled, resposta = handle_groups(ctx, ligacao, mensagem, tipo)
    if handled:
        if resposta is None:
            return None
        return _with_seq(mensagem, resposta)

    return _with_seq(mensagem, erro(ERRO_PEDIDO_INVALIDO))
