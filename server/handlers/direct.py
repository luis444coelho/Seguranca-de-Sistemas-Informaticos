"""
Handlers RPC directos (autenticação, mensagens, directório).

Cada tipo de mensagem tem a sua função privada (_handle_*).
handle_direct é apenas um dispatcher de tabela.
"""

from __future__ import annotations

import socket
import uuid
from typing import Any

from common.erros import (
    ERRO_AUTENTICACAO_NECESSARIA,
    ERRO_CREDENCIAIS_INVALIDAS,
    ERRO_MENSAGEM_INVALIDA,
    ERRO_PEDIDO_INVALIDO,
    ERRO_RECURSO_INDISPONIVEL,
    ERRO_REGISTO_REJEITADO,
)
from common.limites import validar_envelope_direto, validar_password_basica, validar_user_id
from common.mensagens import (
    ACK_ENTREGA,
    BUSCAR_OFFLINE,
    ENVIAR,
    ENTREGAR,
    LISTAR_UTILIZADORES,
    LOGIN,
    OBTER_CHAVES,
    ROTACIONAR_CHAVES,
    REGISTAR,
    erro,
    sucesso,
)

from server import auditoria
from .context import ServerContext
from .transport import queue_and_try_deliver


# ── Dispatcher ────────────────────────────────────────────────────────────────


def handle_direct(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
    tipo: str | None,
) -> tuple[bool, dict[str, Any] | None]:
    handler = _HANDLERS.get(tipo)
    if handler is None:
        return False, None
    return True, handler(ctx, ligacao, mensagem)


# ── Handlers por tipo ─────────────────────────────────────────────────────────


def _handle_registar(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    user_id  = mensagem.get("utilizador")
    password = mensagem.get("password")
    sign_pub = mensagem.get("chave_assinatura")
    dh_pub   = mensagem.get("chave_dh")
    if not all(isinstance(v, str) and v for v in (user_id, password, sign_pub, dh_pub)):
        return erro(ERRO_PEDIDO_INVALIDO)

    motivo_user = validar_user_id(user_id)
    if motivo_user is not None:
        return erro(ERRO_REGISTO_REJEITADO)

    motivo_pw = validar_password_basica(password)
    if motivo_pw is not None:
        return erro(ERRO_REGISTO_REJEITADO)

    ok, cert = ctx.auth.register(user_id, password, sign_pub, dh_pub)
    if not ok:
        return erro(ERRO_REGISTO_REJEITADO)

    auditoria.registo(user_id)

    campos: dict[str, Any] = {}
    if cert is not None:
        campos["certificado"] = cert.to_dict()
        campos["ca_pub"] = ctx.ca.pub_b64
        campos["crl"] = ctx.ca.crl_dict()
    return sucesso(campos)


def _handle_login(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    user_id  = mensagem.get("utilizador")
    password = mensagem.get("password")
    if not isinstance(user_id, str) or not isinstance(password, str):
        return erro(ERRO_PEDIDO_INVALIDO)

    if validar_user_id(user_id) is not None:
        return erro(ERRO_PEDIDO_INVALIDO)
    if validar_password_basica(password) is not None:
        return erro(ERRO_CREDENCIAIS_INVALIDAS)

    origem = _peer_ip(ligacao)
    if not ctx.auth.login(user_id, password, origem=origem):
        auditoria.login_falhado(user_id, origem)
        return erro(ERRO_CREDENCIAIS_INVALIDAS)

    auditoria.login_sucesso(user_id, origem)
    ctx.sessions.bind(user_id, ligacao)
    return sucesso()


def _handle_obter_chaves(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    if ctx.sessions.user_of_socket(ligacao) is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    user_id = mensagem.get("utilizador")
    if not isinstance(user_id, str):
        return erro(ERRO_PEDIDO_INVALIDO)
    keys = ctx.directory.get(user_id)
    if keys is None:
        return erro(ERRO_RECURSO_INDISPONIVEL)

    campos: dict[str, Any] = {"chave_assinatura": keys.sign_pub, "chave_dh": keys.dh_pub}
    if keys.certificado is not None:
        campos["certificado"] = keys.certificado.to_dict()
        campos["ca_pub"] = ctx.ca.pub_b64
        campos["crl"] = ctx.ca.crl_dict()
    return sucesso(campos)


def _handle_enviar(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    sender = ctx.sessions.user_of_socket(ligacao)
    if sender is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    destinatario = mensagem.get("destinatario")
    envelope     = mensagem.get("envelope")
    if not isinstance(destinatario, str) or not isinstance(envelope, dict):
        return erro(ERRO_PEDIDO_INVALIDO)
    try:
        validar_envelope_direto(envelope)
    except ValueError:
        return erro(ERRO_MENSAGEM_INVALIDA)

    msg_id = uuid.uuid4().hex
    payload = {
        "tipo": ENTREGAR,
        "msg_id": msg_id,
        "remetente": sender,
        "envelope": envelope,
    }
    entregue = queue_and_try_deliver(ctx, destinatario, payload)
    return sucesso({"entregue": entregue, "msg_id": msg_id})


def _handle_ack_entrega(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> None:  # type: ignore[return]
    """ACK não tem resposta — devolve None para que o dispatcher omita o envio."""
    user_id = ctx.sessions.user_of_socket(ligacao)
    msg_id  = mensagem.get("msg_id")
    if user_id and isinstance(msg_id, str):
        ctx.mailbox.ack(user_id, msg_id)
    return None


def _handle_buscar_offline(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    user_id = ctx.sessions.user_of_socket(ligacao)
    if user_id is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    envelopes = ctx.mailbox.list_all(user_id)
    return sucesso({"envelopes": envelopes})


def _handle_listar_utilizadores(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    if ctx.sessions.user_of_socket(ligacao) is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    return sucesso({"utilizadores": ctx.sessions.list_users()})


def _handle_rotacionar_chaves(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    user_id = ctx.sessions.user_of_socket(ligacao)
    if user_id is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)

    sign_pub = mensagem.get("chave_assinatura")
    dh_pub = mensagem.get("chave_dh")
    if not all(isinstance(v, str) and v for v in (sign_pub, dh_pub)):
        return erro(ERRO_PEDIDO_INVALIDO)

    entrada = ctx.directory.get(user_id)
    if entrada is None:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)
    cert_obj = entrada.certificado
    if cert_obj is not None:
        try:
            ctx.ca.revogar(
                user_id,
                motivo="rotacao_chaves",
                issued_at=cert_obj.issued_at,
                sign_pub=cert_obj.sign_pub,
                dh_pub=cert_obj.dh_pub,
            )
        except Exception:
            pass

    cert_novo = ctx.ca.emitir(user_id, sign_pub, dh_pub)
    ok = ctx.auth.atualizar_chaves(
        user_id,
        sign_pub,
        dh_pub,
        certificado=cert_novo.to_dict(),
    )
    if not ok:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    campos = {
        "certificado": cert_novo.to_dict(),
        "ca_pub": ctx.ca.pub_b64,
        "crl": ctx.ca.crl_dict(),
    }
    return sucesso(campos)


# ── Tabela de dispatch ────────────────────────────────────────────────────────

_HANDLERS = {
    REGISTAR:           _handle_registar,
    LOGIN:              _handle_login,
    OBTER_CHAVES:       _handle_obter_chaves,
    ENVIAR:             _handle_enviar,
    ACK_ENTREGA:        _handle_ack_entrega,
    BUSCAR_OFFLINE:     _handle_buscar_offline,
    LISTAR_UTILIZADORES: _handle_listar_utilizadores,
    ROTACIONAR_CHAVES:  _handle_rotacionar_chaves,
}


# ── Helpers privados ──────────────────────────────────────────────────────────


def _peer_ip(ligacao: socket.socket) -> str | None:
    try:
        peer = ligacao.getpeername()
        if isinstance(peer, tuple) and peer:
            return str(peer[0])
    except OSError:
        pass
    return None
