"""
Helpers partilhados pelo modo P2P.

Responsabilidade:
- Resolver chaves públicas de peers (cache → keyring local → servidor).
- Tentar entrega directa de envelopes via TCP P2P.

"""

from __future__ import annotations

import base64
import json
import secrets
import socket
import time
from typing import TYPE_CHECKING, Any

from common.crypto import assinar, chave_publica_para_b64, verificar_assinatura
from common.protocolo import enviar_mensagem, receber_mensagem

from client.p2p.p2p_enderecos import obter_endereco

if TYPE_CHECKING:
    from client.commands.state import EstadoCliente
    from client.stub import StubServidor

# Timeout de ligação directa (segundos)
TIMEOUT_DIRECTO = 8
DESVIO_MAXIMO_HANDSHAKE = 120


def chaves_pub_locais(estado: "EstadoCliente") -> tuple[str, str] | None:
    """Devolve (sign_pub_b64, dh_pub_b64) das chaves locais, ou None."""
    if not estado.priv:
        return None
    sign_pub = chave_publica_para_b64(estado.priv["sign_pub"])
    dh_pub   = chave_publica_para_b64(estado.priv["dh_pub"])
    return sign_pub, dh_pub


def _payload_assinado_p2p(dados: dict[str, Any], *, campo_sig: str) -> bytes:
    sem_sig = {k: v for k, v in dados.items() if k != campo_sig}
    return json.dumps(
        sem_sig,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _assinar_bloco_p2p(
    dados: dict[str, Any],
    *,
    chave_privada: Any,
    campo_sig: str,
) -> dict[str, Any]:
    assinados = dict(dados)
    assinatura = assinar(chave_privada, _payload_assinado_p2p(assinados, campo_sig=campo_sig))
    assinados[campo_sig] = base64.b64encode(assinatura).decode("utf-8")
    return assinados


def _verificar_bloco_p2p_assinado(
    dados: dict[str, Any],
    *,
    chave_publica: Any,
    campo_sig: str,
) -> bool:
    sig_b64 = dados.get(campo_sig)
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    try:
        assinatura = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    return verificar_assinatura(
        chave_publica,
        _payload_assinado_p2p(dados, campo_sig=campo_sig),
        assinatura,
    )


def construir_hello_p2p(estado: "EstadoCliente", destinatario: str) -> dict[str, Any]:
    return _assinar_bloco_p2p(
        {
            "tipo": "p2p_hello",
            "remetente": estado.user_id,
            "destinatario": destinatario,
            "nonce_c": base64.b64encode(secrets.token_bytes(16)).decode("utf-8"),
            "ts": int(time.time()),
        },
        chave_privada=estado.priv["sign_priv"],
        campo_sig="sig_handshake",
    )


def responder_hello_p2p(
    *,
    estado: "EstadoCliente",
    remetente: str,
    nonce_c: str,
) -> dict[str, Any]:
    return _assinar_bloco_p2p(
        {
            "tipo": "p2p_hello_ack",
            "ok": True,
            "remetente": estado.user_id,
            "destinatario": remetente,
            "nonce_c": nonce_c,
            "nonce_s": base64.b64encode(secrets.token_bytes(16)).decode("utf-8"),
            "ts": int(time.time()),
        },
        chave_privada=estado.priv["sign_priv"],
        campo_sig="sig_handshake",
    )


def validar_hello_p2p(
    hello: dict[str, Any],
    *,
    sign_pub_peer: Any,
    destinatario_esperado: str,
) -> tuple[bool, str | None, str | None]:
    if hello.get("tipo") != "p2p_hello":
        return False, None, None
    remetente = hello.get("remetente")
    destinatario = hello.get("destinatario")
    nonce_c = hello.get("nonce_c")
    ts = hello.get("ts")
    if not all(isinstance(v, str) and v for v in (remetente, destinatario, nonce_c)):
        return False, None, None
    if destinatario != destinatario_esperado or not isinstance(ts, int):
        return False, None, None
    if abs(int(time.time()) - ts) > DESVIO_MAXIMO_HANDSHAKE:
        return False, None, None
    if not _verificar_bloco_p2p_assinado(hello, chave_publica=sign_pub_peer, campo_sig="sig_handshake"):
        return False, None, None
    return True, remetente, nonce_c


def validar_hello_ack_p2p(
    ack: dict[str, Any],
    *,
    remetente_esperado: str,
    destinatario_esperado: str,
    nonce_c_esperado: str,
    sign_pub_peer: Any,
) -> bool:
    if ack.get("tipo") != "p2p_hello_ack" or not ack.get("ok"):
        return False
    if ack.get("remetente") != remetente_esperado:
        return False
    if ack.get("destinatario") != destinatario_esperado:
        return False
    if ack.get("nonce_c") != nonce_c_esperado:
        return False
    ts = ack.get("ts")
    nonce_s = ack.get("nonce_s")
    if not isinstance(ts, int) or not isinstance(nonce_s, str) or not nonce_s:
        return False
    if abs(int(time.time()) - ts) > DESVIO_MAXIMO_HANDSHAKE:
        return False
    return _verificar_bloco_p2p_assinado(ack, chave_publica=sign_pub_peer, campo_sig="sig_handshake")


def obter_chaves_peer(
    estado: "EstadoCliente",
    stub: "StubServidor",
    peer_id: str,
) -> tuple[Any, Any] | None:
    """Resolve chaves públicas de um peer.

    Ordem de preferência:
      1. Cache em memória (já verificadas).
      2. Keyring local (importadas fora-de-banda).
      3. Servidor (se ligado).

    Devolve (sign_pub_obj, dh_pub_obj) ou None.
    """
    from common.crypto import b64_para_pub_ed25519, b64_para_pub_x25519
    from client.p2p.p2p_keyring import carregar_chave_peer

    # 1. Cache de memória
    if peer_id in estado.pub_sign and peer_id in estado.pub_dh:
        return estado.pub_sign[peer_id], estado.pub_dh[peer_id]

    # 2. Keyring local
    entrada = carregar_chave_peer(
        estado.user_id,
        peer_id,
        password=getattr(estado, "_password_cache", None),
    )
    if entrada:
        if not entrada.get("confirmado", True):
            return None
        try:
            sp = b64_para_pub_ed25519(entrada["sign_pub"])
            dp = b64_para_pub_x25519(entrada["dh_pub"])
            estado.pub_sign[peer_id] = sp
            estado.pub_dh[peer_id]   = dp
            return sp, dp
        except Exception:
            pass

    # 3. Servidor (se disponível)
    if stub.ligado:
        try:
            from client.commands.shared import _obter_chaves_utilizador
            sp, dp = _obter_chaves_utilizador(estado, stub, peer_id)
            return sp, dp
        except Exception:
            pass

    return None


def enviar_directo(
    estado: "EstadoCliente",
    destinatario: str,
    envelope: dict[str, Any],
    sign_pub_destinatario: Any,
) -> bool:
    """Tenta entregar o envelope directamente ao peer via TCP P2P.

    Devolve True se entregue com ACK positivo, False caso contrário.
    """
    endereco = obter_endereco(
        estado.user_id,
        destinatario,
        password=getattr(estado, "_password_cache", None),
    )
    if endereco is None:
        return False

    host, porto = endereco
    payload: dict[str, Any] = {
        "tipo": "entregar",
        "remetente": estado.user_id,
        "envelope": envelope,
        "p2p": True,
    }
    try:
        sock = socket.create_connection((host, porto), timeout=TIMEOUT_DIRECTO)
        sock.settimeout(TIMEOUT_DIRECTO)
        hello = construir_hello_p2p(estado, destinatario)
        enviar_mensagem(sock, hello)
        ack_hello = receber_mensagem(sock)
        if not isinstance(ack_hello, dict) or not validar_hello_ack_p2p(
            ack_hello,
            remetente_esperado=destinatario,
            destinatario_esperado=str(estado.user_id),
            nonce_c_esperado=str(hello["nonce_c"]),
            sign_pub_peer=sign_pub_destinatario,
        ):
            sock.close()
            return False
        enviar_mensagem(sock, payload)
        ack = receber_mensagem(sock)
        sock.close()
        return bool(ack and ack.get("ok"))
    except OSError:
        return False
