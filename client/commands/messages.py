"""
Comandos de mensagens: /msg, /inbox, /historico.

Responsabilidade:
- Enviar mensagem E2EE rápida sem abrir modo chat.
- Buscar e processar mensagens offline da mailbox do servidor.
- Mostrar histórico local de uma conversa.
"""

from __future__ import annotations

import time

from client import ui
from client.contactos import carregar_historico, marcar_conversa_lida
from client.grupos_cliente import (
    MensagemGrupo,
    carregar_chave_grupo,
    guardar_chave_grupo,
    guardar_msg_grupo,
)
from client.stub import StubServidor
from common.e2ee import abrir_envelope
from common.erros import ERRO_IDENTIDADE_INVALIDA, ERRO_PROCESSAMENTO_MENSAGEM, ERRO_MENSAGEM_INVALIDA, ERRO_COMUNICACAO
from common.grupo import abrir_mensagem_grupo, decifrar_chave_de_envelope
from common.mensagens import ENTREGAR_GRUPO

from .group_keys import validar_group_key_recebida
from .replay import token_replay_direta, token_replay_grupo
from .shared import (
    _enviar_mensagem_e2ee,
    _obter_chaves_utilizador,
    _password_do_estado,
    _verificar_autenticado,
)
from .state import EstadoCliente


def cmd_msg(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) < 2:
        ui.erro_ui("Uso: /msg <destinatario> <texto...>")
        return True
    _verificar_autenticado(estado)

    destinatario = args[0]
    texto = " ".join(args[1:])

    try:
        entregue = _enviar_mensagem_e2ee(estado, stub, destinatario, texto, comando="/msg")
        estado_entrega = "entregue" if entregue else "guardado (offline)"
        ui.ok(f"Mensagem {estado_entrega} para {ui.negrito(destinatario)}.")
    except ValueError as exc:
        ui.erro_publico(str(exc), ERRO_MENSAGEM_INVALIDA)
    except ConnectionError as exc:
        ui.erro_publico(str(exc), ERRO_COMUNICACAO)
    return True


def cmd_inbox(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    _verificar_autenticado(estado)

    resposta = stub.buscar_offline()
    if resposta.get("tipo") != "ok":
        ui.erro_publico(resposta.get("msg"), "Erro ao buscar inbox")
        return True

    envelopes = resposta.get("envelopes") or []
    if not isinstance(envelopes, list) or not envelopes:
        ui.info("Inbox vazio.")
        return True

    ui.cabecalho_secao(f"Inbox ({len(envelopes)} mensagem(ns))")
    for item in envelopes:
        if not isinstance(item, dict):
            continue
        _processar_item_inbox(estado, stub, item)

    print()
    return True


def cmd_historico(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) != 1:
        ui.erro_ui("Uso: /historico <utilizador>")
        return True
    _verificar_autenticado(estado)

    outro = args[0]
    historico = carregar_historico(estado.user_id, outro, password=_password_do_estado(estado))

    if not historico:
        ui.info(f"Sem historico com '{outro}'.")
        return True

    ui.cabecalho_secao(f"Historico com {outro} ({len(historico)} mensagens)")
    for msg in historico[-30:]:
        import datetime
        hora = datetime.datetime.fromtimestamp(msg.timestamp).strftime("%d/%m %H:%M")
        if msg.direcao == "enviada":
            print(f"  {ui.cinzento(hora)}  {ui.negrito('Eu')}: {msg.texto}")
        else:
            print(f"  {ui.cinzento(hora)}  {ui.negrito_ciano(outro)}: {msg.texto}")
    marcar_conversa_lida(estado.user_id, outro)
    print()
    return True


# ── Helpers privados de inbox ─────────────────────────────────────────────────


def _processar_item_inbox(
    estado: EstadoCliente,
    stub: StubServidor,
    item: dict,
) -> None:
    tipo_item = item.get("tipo")

    if tipo_item == "grupo_adicionado":
        _inbox_grupo_adicionado(estado, stub, item)
    elif tipo_item == ENTREGAR_GRUPO:
        _inbox_mensagem_grupo(estado, stub, item)
    else:
        _inbox_mensagem_direta(estado, stub, item)


def _inbox_grupo_adicionado(
    estado: EstadoCliente,
    stub: StubServidor,
    item: dict,
) -> None:
    group_id = item.get("group_id", "?")
    nome = item.get("nome") or group_id
    adicionado_por = item.get("adicionado_por", "?")
    msg_id = item.get("msg_id") if isinstance(item.get("msg_id"), str) else None
    print(
        f" Foste adicionado ao grupo {ui.negrito(nome)} "
        f"({group_id}) por {ui.magenta(str(adicionado_por))}."
    )
    if msg_id:
        stub.ack_entrega(msg_id)


def _inbox_mensagem_grupo(
    estado: EstadoCliente,
    stub: StubServidor,
    item: dict,
) -> None:
    remetente = item.get("remetente", "?")
    group_id = item.get("group_id", "?")
    msg_cifrada = item.get("msg_cifrada")
    msg_id = item.get("msg_id") if isinstance(item.get("msg_id"), str) else None

    if not isinstance(msg_cifrada, dict):
        ui.erro_ui(f"[{group_id}] {ERRO_PROCESSAMENTO_MENSAGEM}")
        return

    token = token_replay_grupo(str(remetente), str(group_id), msg_cifrada, msg_id)
    if estado.replay_detectado(token):
        ui.aviso(f"[{group_id}] replay detectado de {remetente} (ignorado)")
        if msg_id:
            stub.ack_entrega(msg_id)
        return

    try:
        sign_pub, _ = _obter_chaves_utilizador(estado, stub, str(remetente))
        pw = _password_do_estado(estado)
        chave_local = carregar_chave_grupo(estado.user_id, group_id, pw)
        if chave_local is None:
            ui.aviso(f"[{group_id}] mensagem de {remetente} recebida, mas nao tens a chave local.")
            return
        chave, chave_epoch = chave_local
        msg_epoch = msg_cifrada.get("epoch")
        if msg_epoch != chave_epoch:
            ui.aviso(
                f"[{group_id}] mensagem epoch {msg_epoch} recebida, "
                f"mas a chave local esta na epoch {chave_epoch}."
            )
            return

        texto = abrir_mensagem_grupo(
            msg=msg_cifrada,
            chave_grupo=chave,
            sender_sign_pub=sign_pub,
            expected_group_id=str(group_id),
            expected_sender=str(remetente),
        )
        msg = MensagemGrupo(
            group_id=group_id,
            remetente=remetente,
            texto=texto,
            timestamp=time.time(),
        )
        guardar_msg_grupo(estado.user_id, msg, password=pw)
        print(f"  [{ui.negrito(group_id)}] {ui.magenta(str(remetente))}: {texto}")
        if msg_id:
            stub.ack_entrega(msg_id)
    except ValueError:
        ui.erro_ui(f"[{group_id}] {ERRO_IDENTIDADE_INVALIDA}")
    except Exception:
        ui.erro_ui(f"[{group_id}] {ERRO_PROCESSAMENTO_MENSAGEM}")


def _inbox_mensagem_direta(
    estado: EstadoCliente,
    stub: StubServidor,
    item: dict,
) -> None:
    from client.contactos import registar_mensagem_recebida

    remetente = item.get("remetente", "?")
    envelope = item.get("envelope")
    msg_id = item.get("msg_id") if isinstance(item.get("msg_id"), str) else None
    if not isinstance(envelope, dict):
        envelope = item

    try:
        if not isinstance(envelope, dict):
            raise ValueError("Payload de mensagem directa invalido")

        token = token_replay_direta(str(remetente), envelope, msg_id)
        if estado.replay_detectado(token):
            ui.aviso(f"[{remetente}] replay detectado (ignorado)")
            if msg_id:
                stub.ack_entrega(msg_id)
            return

        sign_pub, _ = _obter_chaves_utilizador(estado, stub, str(remetente))
        plaintext = abrir_envelope(
            envelope=envelope,
            receiver_dh_priv=estado.priv["dh_priv"],
            sender_sign_pub=sign_pub,
            expected_sender=str(remetente),
            expected_receiver=str(estado.user_id),
        )

        if plaintext.get("tipo") == "group_key":
            _inbox_receber_chave_grupo(estado, stub, envelope, sign_pub, remetente, msg_id)
            return

        texto = plaintext.get("texto", str(plaintext))
        registar_mensagem_recebida(
            estado.user_id,
            remetente,
            texto,
            password=_password_do_estado(estado),
        )
        print(f"  {ui.negrito_ciano(remetente)}: {texto}")
        marcar_conversa_lida(estado.user_id, str(remetente))
        if msg_id:
            stub.ack_entrega(msg_id)

    except ValueError:
        ui.erro_ui(f"[{remetente}] {ERRO_IDENTIDADE_INVALIDA}")
    except Exception:
        ui.erro_ui(f"[{remetente}] {ERRO_PROCESSAMENTO_MENSAGEM}")


def _inbox_receber_chave_grupo(
    estado: EstadoCliente,
    stub: StubServidor,
    envelope: dict,
    sign_pub: object,
    remetente: str,
    msg_id: str | None,
) -> None:
    pw = _password_do_estado(estado)
    group_id, epoch, chave = decifrar_chave_de_envelope(
        envelope=envelope,
        receiver_dh_priv=estado.priv["dh_priv"],
        sender_sign_pub=sign_pub,
        expected_sender=str(remetente),
        expected_receiver=str(estado.user_id),
    )
    try:
        validar_group_key_recebida(
            estado,
            stub,
            group_id=group_id,
            epoch=epoch,
            remetente=str(remetente),
        )
    except ValueError as exc:
        ui.aviso(f"chave de grupo {group_id} rejeitada: {exc}")
        if msg_id:
            stub.ack_entrega(msg_id)
        return
    guardar_chave_grupo(estado.user_id, group_id, chave, pw, epoch=epoch)
    print(
        f"chave de grupo {ui.negrito(group_id)} epoch {epoch} "
        f"recebida de {ui.magenta(str(remetente))}."
    )
    if msg_id:
        stub.ack_entrega(msg_id)
