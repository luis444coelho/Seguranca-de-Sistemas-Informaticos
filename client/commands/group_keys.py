"""Validação local de chaves de grupo recebidas por E2EE."""

from __future__ import annotations

from client.stub import StubServidor

from .state import EstadoCliente


def validar_group_key_recebida(
    estado: EstadoCliente,
    stub: StubServidor,
    *,
    group_id: str,
    epoch: int,
    remetente: str,
) -> None:
    """Confirma que a group key recebida corresponde ao estado actual do grupo."""
    info = stub.info_grupo(group_id)
    if info.get("tipo") != "ok":
        raise ValueError("Grupo desconhecido ou inacessivel")
    membros = [m for m in info.get("membros", []) if isinstance(m, str)]
    if estado.user_id not in membros:
        raise ValueError("Utilizador nao pertence ao grupo")
    if info.get("admin") != remetente:
        raise ValueError("Group key rejeitada: remetente nao e admin actual")
    if int(info.get("key_epoch", 1)) != epoch:
        raise ValueError("Group key rejeitada: epoch desactualizada ou inesperada")
