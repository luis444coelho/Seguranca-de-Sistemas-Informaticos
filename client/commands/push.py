"""
Handlers de mensagens push (servidor e P2P).

Responsabilidade:
- Processar envelopes E2EE recebidos em background (push do servidor).
- Processar push P2P síncronos (ACK só após processamento real).
- Despachar para buffer de chat activo ou mostrar notificação.

Nota: tratar_push_bk lança uma thread; processar_push_direto é síncrono
(usado pelo handler P2P para que o ACK reflicta processamento real).
"""

from __future__ import annotations

import threading
from typing import Any, Callable

from client import ui
from client.contactos import registar_mensagem_recebida
from client.contactos import marcar_conversa_lida
from client.grupos_cliente import (
    MensagemGrupo,
    carregar_chave_grupo,
    guardar_chave_grupo,
    guardar_msg_grupo,
)
from client.stub import StubServidor
from common.erros import ERRO_IDENTIDADE_INVALIDA, ERRO_PROCESSAMENTO_MENSAGEM
from common.crypto import b64_para_pub_ed25519, b64_para_pub_x25519
from common.e2ee import abrir_envelope
from common.grupo import abrir_mensagem_grupo, decifrar_chave_de_envelope

from .group_keys import validar_group_key_recebida
from .replay import token_replay_direta, token_replay_grupo
from .shared import _obter_chaves_utilizador
from .state import EstadoCliente

import time


def tratar_push_bk(
    *,
    estado: EstadoCliente,
    stub: StubServidor,
    mensagem: dict[str, Any],
    imprimir_prompt: Callable[[], None],
) -> None:
    """Trata push do servidor sem bloquear a thread de leitura do demux."""
    def _trabalho() -> None:
        processar_push_direto(
            estado=estado,
            stub=stub,
            mensagem=mensagem,
            imprimir_prompt=imprimir_prompt,
        )
    threading.Thread(target=_trabalho, daemon=True, name="push").start()


def processar_push_direto(
    *,
    estado: EstadoCliente,
    stub: StubServidor,
    mensagem: dict[str, Any],
    imprimir_prompt: Callable[[], None],
) -> bool:
    """Processa push directamente. Devolve True apenas se tratado com sucesso.

    Usado pelo handler P2P para garantir que o ACK reflicte processamento real.
    """
    tipo = mensagem.get("tipo")

    if tipo == "grupo_adicionado":
        return _push_grupo_adicionado(estado, stub, mensagem, imprimir_prompt)
    if tipo == "grupo_saida_pedida":
        return _push_grupo_saida_pedida(estado, stub, mensagem, imprimir_prompt)

    remetente = mensagem.get("remetente", "?")
    envelope = mensagem.get("envelope")
    msg_id = mensagem.get("msg_id") if isinstance(mensagem.get("msg_id"), str) else None

    if not isinstance(envelope, dict):
        if estado.chat_activo != remetente:
            print(f"\n  [{remetente}]: (push invalido)")
            imprimir_prompt()
        return False

    if not estado.user_id or not estado.priv:
        return False

    try:
        token = token_replay_direta(str(remetente), envelope, msg_id)
        if estado.replay_detectado(token):
            if estado.chat_activo != remetente:
                print(f"\n  [{remetente}]: (replay detectado - ignorado)")
                imprimir_prompt()
            if msg_id:
                stub.ack_entrega(msg_id)
            return True

        sign_pub, _ = _obter_chaves_remetente_push(estado, stub, str(remetente))
        plaintext = abrir_envelope(
            envelope=envelope,
            receiver_dh_priv=estado.priv["dh_priv"],
            sender_sign_pub=sign_pub,
            expected_sender=str(remetente),
            expected_receiver=str(estado.user_id),
        )

        if plaintext.get("tipo") == "group_key":
            return _push_receber_chave_grupo(
                estado, stub, envelope, sign_pub, remetente, msg_id, imprimir_prompt
            )

        texto = plaintext.get("texto", str(plaintext))
        registar_mensagem_recebida(
            estado.user_id,
            remetente,
            texto,
            password=getattr(estado, "_password_cache", None),
        )
        if msg_id:
            stub.ack_entrega(msg_id)

        if estado.chat_activo == remetente:
            estado.buffer_push(remetente, texto)
            marcar_conversa_lida(str(estado.user_id), str(remetente))
        else:
            ui.notificar_push(remetente, texto)
        return True

    except ConnectionError:
        if estado.chat_activo != remetente:
            print(
                f"\n  [{remetente}]: (chaves do peer desconhecidas; "
                "usa /p2pimportar para importar o cartao)"
            )
            imprimir_prompt()
    except ValueError:
        if estado.chat_activo != remetente:
            print(f"\n  [{remetente}]: ({ERRO_IDENTIDADE_INVALIDA.lower()})")
            imprimir_prompt()
    except Exception:
        if estado.chat_activo != remetente:
            print(f"\n  [{remetente}]: ({ERRO_PROCESSAMENTO_MENSAGEM.lower()})")
            imprimir_prompt()
    return False


def tratar_push_grupo_bk(
    *,
    estado: EstadoCliente,
    stub: StubServidor,
    mensagem: dict[str, Any],
    imprimir_prompt: Callable[[], None],
) -> None:
    """Trata push de mensagem de grupo fora do modo gchat (em background)."""
    def _trabalho() -> None:
        group_id = mensagem.get("group_id", "?")
        remetente = mensagem.get("remetente", "?")
        msg_cifrada = mensagem.get("msg_cifrada", {})
        msg_id = mensagem.get("msg_id") if isinstance(mensagem.get("msg_id"), str) else None

        if not estado.user_id or not estado.priv:
            return

        pw = getattr(estado, "_password_cache", None)
        if pw is None:
            print(f"\n  [Grupo {group_id}] {remetente}: (nova mensagem - usa /gchat para ver)")
            imprimir_prompt()
            return

        chave_local = carregar_chave_grupo(estado.user_id, group_id, pw)
        if chave_local is None:
            print(f"\n  [Grupo {group_id}] {remetente}: (sem chave local)")
            imprimir_prompt()
            return
        chave, chave_epoch = chave_local

        try:
            from .replay import token_replay_grupo
            token = token_replay_grupo(str(remetente), str(group_id), msg_cifrada, msg_id)
            if estado.replay_detectado(token):
                print(f"\n  [Grupo {group_id}] {remetente}: (replay detectado - ignorado)")
                if msg_id:
                    stub.ack_entrega(msg_id)
                return

            sign_pub, _ = _obter_chaves_utilizador(estado, stub, str(remetente))
            msg_epoch = msg_cifrada.get("epoch") if isinstance(msg_cifrada, dict) else None
            if msg_epoch != chave_epoch:
                print(
                    f"\n  [Grupo {group_id}] {remetente}: "
                    f"(epoch {msg_epoch} recebida; chave local na epoch {chave_epoch})"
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
            print(f"\n  [ {ui.negrito(group_id)}] {ui.magenta(remetente)}: {texto}")
            if msg_id:
                stub.ack_entrega(msg_id)
        except Exception:
            print(f"\n  [Grupo {group_id}] {remetente}: ({ERRO_PROCESSAMENTO_MENSAGEM.lower()})")
        finally:
            imprimir_prompt()

    threading.Thread(target=_trabalho, daemon=True, name="push-grupo").start()


# ── Helpers privados ──────────────────────────────────────────────────────────


def _obter_chaves_remetente_push(
    estado: EstadoCliente,
    stub: StubServidor,
    remetente: str,
) -> tuple[Any, Any]:
    """Resolve chaves de remetente para push, suportando modo offline/P2P."""
    if remetente in estado.pub_sign and remetente in estado.pub_dh:
        return estado.pub_sign[remetente], estado.pub_dh[remetente]

    from client.p2p.p2p_keyring import carregar_chave_peer
    entrada = carregar_chave_peer(
        estado.user_id,
        remetente,
        password=getattr(estado, "_password_cache", None),
    )
    if entrada:
        try:
            sp = b64_para_pub_ed25519(entrada["sign_pub"])
            dp = b64_para_pub_x25519(entrada["dh_pub"])
            estado.pub_sign[remetente] = sp
            estado.pub_dh[remetente] = dp
            return sp, dp
        except Exception:
            pass

    return _obter_chaves_utilizador(estado, stub, remetente)


def _push_grupo_adicionado(
    estado: EstadoCliente,
    stub: StubServidor,
    mensagem: dict[str, Any],
    imprimir_prompt: Callable[[], None],
) -> bool:
    group_id = mensagem.get("group_id", "?")
    nome = mensagem.get("nome") or group_id
    adicionado_por = mensagem.get("adicionado_por", "?")
    msg_id = mensagem.get("msg_id") if isinstance(mensagem.get("msg_id"), str) else None
    if estado.chat_activo is None:
        print(
            f"\n Foste adicionado ao grupo {ui.negrito(nome)} "
            f"({group_id}) por {ui.magenta(str(adicionado_por))}."
        )
        imprimir_prompt()
    if msg_id:
        stub.ack_entrega(msg_id)
    return True


def _push_grupo_saida_pedida(
    estado: EstadoCliente,
    stub: StubServidor,
    mensagem: dict[str, Any],
    imprimir_prompt: Callable[[], None],
) -> bool:
    group_id = mensagem.get("group_id", "?")
    nome = mensagem.get("nome") or group_id
    membro = mensagem.get("membro", "?")
    msg_id = mensagem.get("msg_id") if isinstance(mensagem.get("msg_id"), str) else None
    if mensagem.get("admin_transferido"):
        print(
            f"\n  {membro} pediu para sair do grupo {ui.negrito(str(nome))} "
            f"({group_id}). Agora es admin; usa /gremover {group_id} {membro} "
            "para finalizar com rekey."
        )
    else:
        print(
            f"\n  {membro} pediu para sair do grupo {ui.negrito(str(nome))} "
            f"({group_id}). Usa /gremover {group_id} {membro} para finalizar com rekey."
        )
    imprimir_prompt()
    if msg_id:
        stub.ack_entrega(msg_id)
    return True


def _push_receber_chave_grupo(
    estado: EstadoCliente,
    stub: StubServidor,
    envelope: dict[str, Any],
    sign_pub: Any,
    remetente: str,
    msg_id: str | None,
    imprimir_prompt: Callable[[], None],
) -> bool:
    pw = getattr(estado, "_password_cache", None)
    if not pw:
        if estado.chat_activo != remetente:
            print(
                f"\n  Recebeste uma chave de grupo de {remetente}, "
                "mas a password nao esta em cache."
            )
            imprimir_prompt()
        return False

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
        if estado.chat_activo != remetente:
            print(f"\n Chave de grupo {group_id} rejeitada: {exc}")
            imprimir_prompt()
        if msg_id:
            stub.ack_entrega(msg_id)
        return True
    guardar_chave_grupo(estado.user_id, group_id, chave, pw, epoch=epoch)
    if estado.chat_activo != remetente:
        print(
            f"\n  Chave de grupo {ui.negrito(group_id)} epoch {epoch} "
            f"recebida de {ui.magenta(str(remetente))}."
        )
        imprimir_prompt()
    if msg_id:
        stub.ack_entrega(msg_id)
    return True
