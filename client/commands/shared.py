from __future__ import annotations

import re
from getpass import getpass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from client.contactos import registar_mensagem_enviada
from client.stub import StubServidor
from common.config import DIR_CLIENTE
from common.crypto import b64_para_pub_ed25519, b64_para_pub_x25519
from common.e2ee import criar_envelope
from common.erros import ERRO_IDENTIDADE_INVALIDA
from common.limites import validar_envelope_direto, validar_texto_comando
from common.pki import Certificate, RevocationList

from .state import EstadoCliente


def _limpar_id(user_id: str) -> str:
    """Remove caracteres não-alfanuméricos de um user_id para uso em caminhos."""
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", user_id)


def caminho_keystore(user_id: str) -> str:
    """Devolve o caminho do ficheiro keystore para o utilizador."""
    return str(Path(DIR_CLIENTE) / f"{_limpar_id(user_id)}.keystore.json")


def _extrair_chaves_publicas(resposta: dict[str, Any]) -> tuple[str, str]:
    sign = (
        resposta.get("chave_assinatura")
        or resposta.get("sign_pub")
        or resposta.get("chave_assinatura_b64")
    )
    dh = (
        resposta.get("chave_dh")
        or resposta.get("dh_pub")
        or resposta.get("chave_dh_b64")
    )
    if not isinstance(sign, str) or not isinstance(dh, str):
        raise ValueError(f"Resposta nao contem chaves publicas: {resposta}")
    return sign, dh


def _verificar_autenticado(estado: EstadoCliente) -> None:
    """Lança ConnectionError se o utilizador não estiver autenticado."""
    if not estado.user_id or not estado.chaves or not estado.priv:
        raise ConnectionError("Nao esta autenticado; usa /login")


def _ca_pub_b64() -> str | None:
    path = Path(DIR_CLIENTE) / "ca_pub.b64"
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8").strip()


def _verificar_certificado_contacto(
    resposta: dict[str, Any],
    user_id: str,
    sign_b64: str,
    dh_b64: str,
) -> None:
    cert_dict = resposta.get("certificado")
    ca_pub_b64_servidor = resposta.get("ca_pub")
    crl_dict = resposta.get("crl")

    if cert_dict is None:
        raise ValueError(
            f"Servidor nao enviou certificado para '{user_id}' - ligacao rejeitada"
        )

    ca_pub_b64 = _ca_pub_b64() or ca_pub_b64_servidor
    if not ca_pub_b64:
        raise ValueError("Chave da CA nao disponivel - nao foi possivel verificar contacto")

    try:
        ca_pub = b64_para_pub_ed25519(ca_pub_b64)
        cert = Certificate.from_dict(cert_dict)
        cert.verificar(ca_pub)
        if isinstance(crl_dict, dict):
            crl = RevocationList.from_dict(crl_dict)
            crl.verificar(ca_pub)
            if crl.esta_revogado_cert(cert):
                raise ValueError("Certificado revogado")
    except ValueError as exc:
        raise ValueError(ERRO_IDENTIDADE_INVALIDA) from exc

    if cert.sign_pub != sign_b64:
        raise ValueError(ERRO_IDENTIDADE_INVALIDA)
    if cert.dh_pub is not None and cert.dh_pub != dh_b64:
        raise ValueError(ERRO_IDENTIDADE_INVALIDA)


def _obter_chaves_utilizador(
    estado: EstadoCliente,
    stub: StubServidor,
    outro: str,
) -> tuple[Ed25519PublicKey, X25519PublicKey]:
    if outro in estado.pub_sign and outro in estado.pub_dh:
        return estado.pub_sign[outro], estado.pub_dh[outro]

    resposta = stub.obter_chaves(outro)
    sign_b64, dh_b64 = _extrair_chaves_publicas(resposta)
    _verificar_certificado_contacto(resposta, outro, sign_b64, dh_b64)

    sign_pub = b64_para_pub_ed25519(sign_b64)
    dh_pub = b64_para_pub_x25519(dh_b64)
    estado.pub_sign[outro] = sign_pub
    estado.pub_dh[outro] = dh_pub
    return sign_pub, dh_pub


def _enviar_mensagem_e2ee(
    estado: EstadoCliente,
    stub: StubServidor,
    destinatario: str,
    texto: str,
    *,
    comando: str = "/msg",
) -> bool:
    """Cifra e envia. Devolve True se entregue online, False se ficou offline."""
    validar_texto_comando(comando, texto)
    _, dh_pub = _obter_chaves_utilizador(estado, stub, destinatario)
    envelope = criar_envelope(
        sender_id=estado.user_id,
        receiver_id=destinatario,
        sender_sign_priv=estado.priv["sign_priv"],
        receiver_dh_pub=dh_pub,
        plaintext={"texto": texto},
    )
    validar_envelope_direto(envelope)
    resposta = stub.enviar_envelope(destinatario, envelope)
    if resposta.get("tipo") != "ok":
        raise ConnectionError("Erro ao enviar mensagem.")
    registar_mensagem_enviada(
        estado.user_id,
        destinatario,
        texto,
        password=_password_do_estado(estado),
    )
    return bool(resposta.get("entregue", False))


def _obter_online(stub: StubServidor) -> list[str]:
    """Devolve lista de utilizadores online (lista vazia se falhar)."""
    try:
        r = stub.listar_utilizadores()
        return r.get("utilizadores") or []
    except Exception:
        return []


def _password_do_estado(estado: EstadoCliente) -> str:
    """Devolve a password em cache (se disponivel) ou pede ao utilizador."""
    if hasattr(estado, "_password_cache") and estado._password_cache:
        return estado._password_cache
    pw = getpass("  Password (para dados locais cifrados): ")
    estado._password_cache = pw
    return pw
