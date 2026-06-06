"""Persistencia local de JSON cifrado com password do utilizador."""

from __future__ import annotations

import base64
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from common.crypto import (
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    TAMANHO_CHAVE,
    TAMANHO_NONCE,
    TAMANHO_SALT,
)


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data, validate=True)


def _derivar_chave(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=TAMANHO_CHAVE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def cifrar_json(dados: Any, password: str) -> dict[str, str | int]:
    """Cifra dados JSON com AES-256-GCM derivado da password. Devolve envelope cifrado."""
    salt = os.urandom(TAMANHO_SALT)
    nonce = os.urandom(TAMANHO_NONCE)
    chave = _derivar_chave(password, salt)
    plaintext = json.dumps(dados, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(chave).encrypt(nonce, plaintext, None)
    return {
        "v": 1,
        "kdf": "scrypt",
        "alg": "AES-256-GCM",
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ct": _b64e(ct),
    }


def decifrar_json(envelope: dict[str, Any], password: str) -> Any:
    """Decifra um envelope cifrado com a password. Lança ValueError se falhar."""
    if int(envelope.get("v", 0)) != 1:
        raise ValueError("Versao de historico cifrado nao suportada")
    salt = _b64d(str(envelope["salt"]))
    nonce = _b64d(str(envelope["nonce"]))
    ct = _b64d(str(envelope["ct"]))
    chave = _derivar_chave(password, salt)
    try:
        plaintext = AESGCM(chave).decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise ValueError("Password invalida ou historico corrompido") from exc
    return json.loads(plaintext.decode("utf-8"))
