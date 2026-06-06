"""
Keystore local do cliente.

Responsabilidade:
- Gerar/guardar as chaves privadas do utilizador.
- Proteger em repouso com cifra AES-GCM derivada da password (Scrypt).
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from common import persistencia
from common.crypto import (
    SCRYPT_N, SCRYPT_R, SCRYPT_P,
    TAMANHO_CHAVE, TAMANHO_NONCE, TAMANHO_SALT,
    gerar_par_assinatura,
    gerar_par_diffie_hellman,
    chave_privada_para_b64,
    chave_publica_para_b64,
    b64_para_priv_ed25519,
    b64_para_priv_x25519,
)


@dataclass(frozen=True, slots=True)
class ChavesCliente:
    """Chaves do cliente em formato serializável (base64)."""

    user_id: str
    sign_priv_b64: str
    dh_priv_b64: str
    sign_pub_b64: str
    dh_pub_b64: str


def _b64_codificar(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def _b64_descodificar(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception as exc:
        raise ValueError("base64 inválido") from exc


def _derivar_chave_password(password: str, salt: bytes) -> bytes:
    """Deriva uma chave AES-256 a partir da password usando Scrypt."""
    if not isinstance(password, str):
        raise TypeError("password tem de ser str")
    kdf = Scrypt(salt=salt, length=TAMANHO_CHAVE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def inicializar_novo_utilizador(user_id: str) -> ChavesCliente:
    """Cria um novo conjunto de chaves para um utilizador."""
    sign_priv, sign_pub = gerar_par_assinatura()
    dh_priv, dh_pub = gerar_par_diffie_hellman()
    
    return ChavesCliente(
        user_id=user_id,
        sign_priv_b64=chave_privada_para_b64(sign_priv),
        dh_priv_b64=chave_privada_para_b64(dh_priv),
        sign_pub_b64=chave_publica_para_b64(sign_pub),
        dh_pub_b64=chave_publica_para_b64(dh_pub),
    )


def guardar_encrypted(caminho: str, chaves: ChavesCliente, password: str) -> None:
    """Guarda o keystore cifrado com a password do utilizador.

    Usa Scrypt para derivar a chave AES-GCM — resistente a ataques de dicionário.
    Salt e nonce são gerados aleatoriamente em cada gravação.
    """
    salt = os.urandom(TAMANHO_SALT)
    nonce = os.urandom(TAMANHO_NONCE)
    chave = _derivar_chave_password(password, salt)

    plaintext = json.dumps(
        {
            "v":            1,
            "user_id":      chaves.user_id,
            "sign_priv_b64": chaves.sign_priv_b64,
            "dh_priv_b64":  chaves.dh_priv_b64,
            "sign_pub_b64": chaves.sign_pub_b64,
            "dh_pub_b64":   chaves.dh_pub_b64,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    criptograma = AESGCM(chave).encrypt(nonce, plaintext, None)
    envelope = {
        "v":        1,
        "kdf":      "scrypt",
        "salt_b64": _b64_codificar(salt),
        "nonce_b64": _b64_codificar(nonce),
        "ct_b64":   _b64_codificar(criptograma),
    }
    persistencia.guardar_json(caminho, envelope)


def carregar_encrypted(caminho: str, password: str) -> ChavesCliente:
    """Carrega e decifra o keystore. Lança exceção se a password for errada."""
    envelope: dict[str, Any] = persistencia.carregar_json(caminho, omissao=None)
    if envelope is None:
        raise FileNotFoundError(caminho)

    if envelope.get("v") != 1 or envelope.get("kdf") != "scrypt":
        raise ValueError("formato de keystore desconhecido")

    salt        = _b64_descodificar(envelope["salt_b64"])
    nonce       = _b64_descodificar(envelope["nonce_b64"])
    criptograma = _b64_descodificar(envelope["ct_b64"])

    if len(salt) != TAMANHO_SALT or len(nonce) != TAMANHO_NONCE:
        raise ValueError("keystore corrompido")

    chave = _derivar_chave_password(password, salt)
    try:
        plaintext = AESGCM(chave).decrypt(nonce, criptograma, None)
    except InvalidTag:
        raise ValueError("Password incorreta ou keystore corrompido")
    dados = json.loads(plaintext.decode("utf-8"))
    return ChavesCliente(
        user_id=dados["user_id"],
        sign_priv_b64=dados["sign_priv_b64"],
        dh_priv_b64=dados["dh_priv_b64"],
        sign_pub_b64=dados["sign_pub_b64"],
        dh_pub_b64=dados["dh_pub_b64"],
    )


def materializar_chaves_privadas(chaves: ChavesCliente) -> dict:
    """Converte as chaves (base64) para objectos de runtime da biblioteca cryptography.

    As chaves públicas são sempre recomputadas a partir das privadas,
    garantindo consistência mesmo que o keystore esteja parcialmente corrompido.
    """
    sign_priv = b64_para_priv_ed25519(chaves.sign_priv_b64)
    dh_priv   = b64_para_priv_x25519(chaves.dh_priv_b64)
    return {
        "sign_priv": sign_priv,
        "sign_pub":  sign_priv.public_key(),
        "dh_priv":   dh_priv,
        "dh_pub":    dh_priv.public_key(),
    }
