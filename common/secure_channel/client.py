from __future__ import annotations

import socket

from common.config import CONTEXTO_CANAL
from common.crypto import (
    b64_para_pub_ed25519,
    b64_para_pub_x25519,
    chave_publica_para_b64,
    derivar_chave_partilhada,
    gerar_par_diffie_hellman,
    verificar_assinatura,
)
from common.pki import Certificate, RevocationList
from common.protocolo import enviar_mensagem, receber_mensagem

from .constants import CLIENT_HELLO, SERVER_HELLO, VERSAO
from .session import SecureSession
from .utils import b64d, json_canonico, verificar_ou_fixar_ca_pub


def client_handshake(sock: socket.socket, *, user_id: str) -> SecureSession:
    """Efectua o handshake autenticado com o servidor, verificando o certificado PKI.

    Devolve uma SecureSession com chave de sessão derivada por ECDH.
    Lança ConnectionError se a verificação falhar.
    """
    _ = user_id  # reservado para binding de identidade futuro

    c_priv, c_pub = gerar_par_diffie_hellman()
    c_pub_b64 = chave_publica_para_b64(c_pub)

    enviar_mensagem(
        sock,
        {
            "tipo": CLIENT_HELLO,
            "v": VERSAO,
            "client_eph_pub": c_pub_b64,
        },
    )

    resposta = receber_mensagem(sock)
    if resposta is None:
        raise ConnectionError("Servidor fechou durante handshake")
    if resposta.get("tipo") != SERVER_HELLO or resposta.get("v") != VERSAO:
        raise ConnectionError("Handshake do servidor invalido")

    s_pub_b64 = resposta.get("server_eph_pub")
    ca_pub_b64 = resposta.get("ca_pub")
    cert_dict = resposta.get("server_cert")
    sig_b64 = resposta.get("sig")
    crl_dict = resposta.get("crl")

    if not all(isinstance(x, str) for x in (s_pub_b64, ca_pub_b64, sig_b64)):
        raise ConnectionError("Campos de handshake em falta (server_eph_pub / ca_pub / sig)")

    verificar_ou_fixar_ca_pub(ca_pub_b64)
    ca_pub = b64_para_pub_ed25519(ca_pub_b64)

    if cert_dict is None:
        raise ConnectionError("Servidor nao enviou certificado PKI - ligacao rejeitada")
    try:
        cert = Certificate.from_dict(cert_dict)
        cert.verificar(ca_pub)
        if isinstance(crl_dict, dict):
            crl = RevocationList.from_dict(crl_dict)
            crl.verificar(ca_pub)
            if crl.esta_revogado_cert(cert):
                raise ConnectionError("Certificado do servidor revogado")
        server_sign_pub_b64 = cert.sign_pub
    except ValueError as exc:
        raise ConnectionError(f"Certificado do servidor invalido: {exc}") from exc

    signed_payload = {
        "v": VERSAO,
        "client_eph_pub": c_pub_b64,
        "server_eph_pub": s_pub_b64,
    }
    server_sign_pub = b64_para_pub_ed25519(server_sign_pub_b64)
    if not verificar_assinatura(server_sign_pub, json_canonico(signed_payload), b64d(sig_b64)):
        raise ConnectionError("Assinatura do handshake invalida - possivel MITM")

    s_pub = b64_para_pub_x25519(s_pub_b64)
    key = derivar_chave_partilhada(c_priv, s_pub, CONTEXTO_CANAL)
    return SecureSession(sock, key, role="client")
