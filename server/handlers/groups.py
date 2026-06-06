"""
Handlers RPC de grupos.

Cada tipo de mensagem tem a sua função privada (_handle_*).
handle_groups é apenas um dispatcher de tabela.
"""

from __future__ import annotations

import socket
import uuid
from typing import Any

from common.erros import (
    ERRO_AUTENTICACAO_NECESSARIA,
    ERRO_MENSAGEM_INVALIDA,
    ERRO_OPERACAO_NAO_PERMITIDA,
    ERRO_PEDIDO_INVALIDO,
    ERRO_RECURSO_INDISPONIVEL,
)
from common.limites import validar_msg_grupo
from common.mensagens import (
    ADICIONAR_MEMBRO,
    CRIAR_GRUPO,
    ENVIAR_GRUPO,
    ENTREGAR,
    ENTREGAR_GRUPO,
    INFO_GRUPO,
    LISTAR_GRUPOS,
    PEDIR_SAIDA_GRUPO,
    REMOVER_MEMBRO,
    ROTACIONAR_GRUPO,
    erro,
    sucesso,
)

from server import auditoria
from .context import ServerContext
from .transport import deliver_or_store, queue_and_try_deliver


def _registar_historico_grupo(
    ctx: ServerContext,
    evento: str,
    *,
    utilizador: str | None,
    sucesso: bool,
    detalhes: dict[str, Any] | None = None,
) -> None:
    ctx.historico.registar(evento, utilizador=utilizador, sucesso=sucesso, detalhes=detalhes)


# ── Dispatcher ────────────────────────────────────────────────────────────────


def handle_groups(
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


def _handle_criar_grupo(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    admin = ctx.sessions.user_of_socket(ligacao)
    if admin is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    nome = str(mensagem.get("nome", "")).strip()
    if not nome:
        return erro(ERRO_PEDIDO_INVALIDO)
    gid = ctx.grupos.criar(nome, admin)
    auditoria.grupo_criado(gid, admin)
    _registar_historico_grupo(
        ctx,
        "grupo_criado",
        utilizador=admin,
        sucesso=True,
        detalhes={"group_id": gid, "nome": nome},
    )
    return sucesso({"group_id": gid, "nome": nome, "admin": admin})


def _handle_adicionar_membro(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    solicitante = ctx.sessions.user_of_socket(ligacao)
    if solicitante is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    group_id = mensagem.get("group_id")
    novo_membro = mensagem.get("membro")
    if not isinstance(group_id, str) or not isinstance(novo_membro, str):
        return erro(ERRO_PEDIDO_INVALIDO)
    if ctx.directory.get(novo_membro) is None:
        return erro(ERRO_RECURSO_INDISPONIVEL)

    key_envelope = mensagem.get("key_envelope")
    motivo = _validar_key_envelope_adicao(
        key_envelope,
        solicitante=solicitante,
        novo_membro=novo_membro,
    )
    if motivo is not None:
        return erro(ERRO_PEDIDO_INVALIDO)

    ok = ctx.grupos.adicionar_membro(group_id, novo_membro, solicitante)
    if not ok:
        _registar_historico_grupo(
            ctx,
            "grupo_adicao_negada",
            utilizador=solicitante,
            sucesso=False,
            detalhes={"group_id": group_id, "membro": novo_membro},
        )
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    auditoria.membro_adicionado(group_id, novo_membro, solicitante)


    notif = {
        "tipo": "grupo_adicionado",
        "group_id": group_id,
        "nome": (ctx.grupos.get(group_id) or {}).get("nome", ""),
        "adicionado_por": solicitante,
    }
    deliver_or_store(ctx, novo_membro, notif)

    assert isinstance(key_envelope, dict)
    key_payload = {
        "tipo": ENTREGAR,
        "msg_id": uuid.uuid4().hex,
        "remetente": solicitante,
        "envelope": key_envelope,
    }
    chave_online = queue_and_try_deliver(ctx, novo_membro, key_payload)
    _registar_historico_grupo(
        ctx,
        "grupo_membro_adicionado",
        utilizador=solicitante,
        sucesso=True,
        detalhes={"group_id": group_id, "membro": novo_membro, "key_online": chave_online},
    )
    return sucesso({"group_id": group_id, "membro": novo_membro, "key_online": chave_online})


def _handle_remover_membro(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    solicitante = ctx.sessions.user_of_socket(ligacao)
    if solicitante is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    group_id = mensagem.get("group_id")
    membro = mensagem.get("membro")
    if not isinstance(group_id, str) or not isinstance(membro, str):
        return erro(ERRO_PEDIDO_INVALIDO)

    grupo = ctx.grupos.get(group_id)
    if grupo is None:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)
    if grupo.get("admin") != solicitante:
        _registar_historico_grupo(
            ctx,
            "grupo_remocao_negada",
            utilizador=solicitante,
            sucesso=False,
            detalhes={"group_id": group_id, "membro": membro, "motivo": "sem_permissao"},
        )
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    membros_atuais = [m for m in grupo.get("membros", []) if isinstance(m, str)]
    if membro not in membros_atuais:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)
    if membro == solicitante:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    restantes = [m for m in membros_atuais if m != membro]
    destinatarios_rekey = [m for m in restantes if m != solicitante]
    rekey_envelopes = mensagem.get("rekey_envelopes")
    nova_epoch = _nova_epoch_pedida(mensagem, grupo)
    if nova_epoch is None:
        return erro(ERRO_PEDIDO_INVALIDO)

    motivo = _validar_rekey_envelopes(
        rekey_envelopes,
        solicitante=solicitante,
        destinatarios=destinatarios_rekey,
    )
    if motivo is not None:
        return erro(ERRO_PEDIDO_INVALIDO)

    ok = ctx.grupos.remover_membro(group_id, membro, solicitante, nova_epoch=nova_epoch)
    if not ok:
        _registar_historico_grupo(
            ctx,
            "grupo_remocao_negada",
            utilizador=solicitante,
            sucesso=False,
            detalhes={"group_id": group_id, "membro": membro, "motivo": "estado_invalido"},
        )
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    auditoria.membro_removido(group_id, membro, solicitante)

    assert isinstance(rekey_envelopes, dict)
    entregues = _distribuir_rekey(ctx, solicitante, destinatarios_rekey, rekey_envelopes)
    _registar_historico_grupo(
        ctx,
        "grupo_membro_removido",
        utilizador=solicitante,
        sucesso=True,
        detalhes={
            "group_id": group_id,
            "membro": membro,
            "key_epoch": nova_epoch,
            "rekey_destinatarios": len(destinatarios_rekey),
            "rekey_destinatarios_ids": destinatarios_rekey,
            "rekey_online": entregues,
        },
    )
    return sucesso(
        {
            "rekey_destinatarios": len(destinatarios_rekey),
            "rekey_online": entregues,
            "key_epoch": nova_epoch,
        }
    )


def _handle_rotacionar_grupo(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    solicitante = ctx.sessions.user_of_socket(ligacao)
    if solicitante is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    group_id = mensagem.get("group_id")
    if not isinstance(group_id, str):
        return erro(ERRO_PEDIDO_INVALIDO)

    grupo = ctx.grupos.get(group_id)
    if grupo is None:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)
    if grupo.get("admin") != solicitante:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    destinatarios_rekey = [
        m for m in grupo.get("membros", []) if isinstance(m, str) and m != solicitante
    ]
    rekey_envelopes = mensagem.get("rekey_envelopes")
    nova_epoch = _nova_epoch_pedida(mensagem, grupo)
    if nova_epoch is None:
        return erro(ERRO_PEDIDO_INVALIDO)

    motivo = _validar_rekey_envelopes(
        rekey_envelopes,
        solicitante=solicitante,
        destinatarios=destinatarios_rekey,
    )
    if motivo is not None:
        return erro(ERRO_PEDIDO_INVALIDO)

    epoch_real = ctx.grupos.rotacionar_chave(group_id, solicitante, nova_epoch=nova_epoch)
    if epoch_real != nova_epoch:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    assert isinstance(rekey_envelopes, dict)
    entregues = _distribuir_rekey(ctx, solicitante, destinatarios_rekey, rekey_envelopes)
    _registar_historico_grupo(
        ctx,
        "grupo_chave_rotacionada",
        utilizador=solicitante,
        sucesso=True,
        detalhes={
            "group_id": group_id,
            "key_epoch": nova_epoch,
            "rekey_destinatarios": len(destinatarios_rekey),
            "rekey_destinatarios_ids": destinatarios_rekey,
            "rekey_online": entregues,
        },
    )
    return sucesso(
        {
            "key_epoch": nova_epoch,
            "rekey_destinatarios": len(destinatarios_rekey),
            "rekey_online": entregues,
        }
    )


def _handle_pedir_saida_grupo(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    solicitante = ctx.sessions.user_of_socket(ligacao)
    if solicitante is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    group_id = mensagem.get("group_id")
    if not isinstance(group_id, str):
        return erro(ERRO_PEDIDO_INVALIDO)

    grupo = ctx.grupos.get(group_id)
    if grupo is None:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    membros = [m for m in grupo.get("membros", []) if isinstance(m, str)]
    if solicitante not in membros:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    admin_atual = grupo.get("admin")
    if solicitante == admin_atual:
        restantes = [m for m in membros if m != solicitante]
        if not restantes:
            return erro(ERRO_OPERACAO_NAO_PERMITIDA)
        novo_admin = restantes[0]
        if not ctx.grupos.transferir_admin(group_id, solicitante, novo_admin):
            return erro(ERRO_OPERACAO_NAO_PERMITIDA)
        destinatario = novo_admin
        admin_transferido = True
    else:
        destinatario = admin_atual
        novo_admin = admin_atual
        admin_transferido = False

    if not isinstance(destinatario, str):
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    notif = {
        "tipo": "grupo_saida_pedida",
        "group_id": group_id,
        "nome": grupo.get("nome", ""),
        "membro": solicitante,
        "admin_transferido": admin_transferido,
        "novo_admin": novo_admin,
    }
    entregue = deliver_or_store(ctx, destinatario, notif)
    _registar_historico_grupo(
        ctx,
        "grupo_saida_pedida",
        utilizador=solicitante,
        sucesso=True,
        detalhes={
            "group_id": group_id,
            "destinatario": destinatario,
            "admin_transferido": admin_transferido,
            "novo_admin": novo_admin,
            "notificacao_online": entregue,
        },
    )
    return sucesso(
        {
            "group_id": group_id,
            "admin_transferido": admin_transferido,
            "novo_admin": novo_admin,
            "notificacao_online": entregue,
        }
    )


def _handle_listar_grupos(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    user_id = ctx.sessions.user_of_socket(ligacao)
    if user_id is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    grupos = ctx.grupos.listar_por_membro(user_id)
    return sucesso({"grupos": grupos})


def _handle_info_grupo(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    user_id = ctx.sessions.user_of_socket(ligacao)
    group_id = mensagem.get("group_id")
    if not user_id or not isinstance(group_id, str):
        return erro(ERRO_PEDIDO_INVALIDO)
    if not ctx.grupos.e_membro(group_id, user_id):
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    g = ctx.grupos.get(group_id)
    if g is None:
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)

    chaves_membros: dict[str, Any] = {}
    for membro in g["membros"]:
        keys = ctx.directory.get(membro)
        if keys:
            chaves_membros[membro] = {
                "chave_assinatura": keys.sign_pub,
                "chave_dh": keys.dh_pub,
            }
            if keys.certificado:
                chaves_membros[membro]["certificado"] = keys.certificado.to_dict()
                chaves_membros[membro]["ca_pub"] = ctx.ca.pub_b64

    return sucesso(
        {
            "group_id": group_id,
            "nome": g["nome"],
            "admin": g["admin"],
            "membros": g["membros"],
            "key_epoch": g.get("key_epoch", 1),
            "chaves_membros": chaves_membros,
        }
    )


def _handle_enviar_grupo(
    ctx: ServerContext,
    ligacao: socket.socket,
    mensagem: dict[str, Any],
) -> dict[str, Any]:
    sender = ctx.sessions.user_of_socket(ligacao)
    if sender is None:
        return erro(ERRO_AUTENTICACAO_NECESSARIA)
    group_id = mensagem.get("group_id")
    msg_cifrada = mensagem.get("msg_cifrada")
    if not isinstance(group_id, str) or not isinstance(msg_cifrada, dict):
        return erro(ERRO_PEDIDO_INVALIDO)
    try:
        validar_msg_grupo(msg_cifrada)
    except ValueError:
        return erro(ERRO_MENSAGEM_INVALIDA)
    grupo = ctx.grupos.get(group_id)
    if grupo is None or sender not in grupo.get("membros", []):
        return erro(ERRO_OPERACAO_NAO_PERMITIDA)
    if msg_cifrada.get("grupo_id") != group_id or msg_cifrada.get("sender") != sender:
        return erro(ERRO_MENSAGEM_INVALIDA)
    if msg_cifrada.get("epoch") != grupo.get("key_epoch", 1):
        return erro(ERRO_MENSAGEM_INVALIDA)

    membros = list(grupo.get("membros", []))
    msg_id = uuid.uuid4().hex
    entregues = 0

    for membro in membros:
        if membro == sender:
            continue
        payload = {
            "tipo": ENTREGAR_GRUPO,
            "msg_id": msg_id,
            "group_id": group_id,
            "remetente": sender,
            "msg_cifrada": msg_cifrada,
        }
        if queue_and_try_deliver(ctx, membro, payload):
            entregues += 1

    return sucesso(
        {
            "msg_id": msg_id,
            "membros_total": len(membros) - 1,
            "entregues_online": entregues,
        }
    )


# ── Tabela de dispatch ────────────────────────────────────────────────────────

_HANDLERS = {
    CRIAR_GRUPO:     _handle_criar_grupo,
    ADICIONAR_MEMBRO: _handle_adicionar_membro,
    REMOVER_MEMBRO:  _handle_remover_membro,
    ROTACIONAR_GRUPO: _handle_rotacionar_grupo,
    PEDIR_SAIDA_GRUPO: _handle_pedir_saida_grupo,
    LISTAR_GRUPOS:   _handle_listar_grupos,
    INFO_GRUPO:      _handle_info_grupo,
    ENVIAR_GRUPO:    _handle_enviar_grupo,
}


# ── Helpers privados ──────────────────────────────────────────────────────────


def _distribuir_rekey(
    ctx: ServerContext,
    solicitante: str,
    destinatarios: list[str],
    rekey_envelopes: dict[str, Any],
) -> int:
    """Envia os envelopes de rekey aos membros restantes. Devolve nº entregues online."""
    entregues = 0
    for dest in destinatarios:
        envelope_chave = rekey_envelopes[dest]
        payload = {
            "tipo": ENTREGAR,
            "msg_id": uuid.uuid4().hex,
            "remetente": solicitante,
            "envelope": envelope_chave,
        }
        if queue_and_try_deliver(ctx, dest, payload):
            entregues += 1
    return entregues


def _validar_rekey_envelopes(
    rekey_envelopes: Any,
    *,
    solicitante: str,
    destinatarios: list[str],
) -> str | None:
    """Valida que rekey_envelopes cobre exactamente os membros esperados.

    Devolve uma mensagem de erro ou None se válido.
    """
    if not isinstance(rekey_envelopes, dict):
        return "Remocao exige rekey_envelopes para todos os membros restantes"

    esperados = set(destinatarios)
    recebidos = set(rekey_envelopes.keys())
    if recebidos != esperados:
        return "rekey_envelopes nao cobre exatamente os membros restantes"

    for dest in destinatarios:
        envelope = rekey_envelopes.get(dest)
        if not isinstance(envelope, dict):
            return f"Envelope de rekey invalido para '{dest}'"
        if envelope.get("sender") != solicitante or envelope.get("receiver") != dest:
            return f"Envelope de rekey para '{dest}' nao corresponde ao sender/receiver esperado"

    return None


def _nova_epoch_pedida(mensagem: dict[str, Any], grupo: dict[str, Any]) -> int | None:
    atual = int(grupo.get("key_epoch", 1))
    nova_epoch = mensagem.get("key_epoch")
    if not isinstance(nova_epoch, int):
        return None
    if nova_epoch != atual + 1:
        return None
    return nova_epoch


def _validar_key_envelope_adicao(
    key_envelope: Any,
    *,
    solicitante: str,
    novo_membro: str,
) -> str | None:
    """Valida que a adicao inclui a group key cifrada para o novo membro."""
    if not isinstance(key_envelope, dict):
        return "Adicao exige key_envelope com a chave de grupo cifrada para o novo membro"
    if key_envelope.get("sender") != solicitante or key_envelope.get("receiver") != novo_membro:
        return "key_envelope nao corresponde ao sender/receiver esperado"
    return None
