"""
Caixa de saída P2P — store-and-forward local.

Quando um peer não está acessível directamente, as mensagens são guardadas
em disco e retransmitidas automaticamente quando o peer voltar a estar online.

Estrutura em disco:
    <DIR_CLIENTE>/<user_id>/p2p_outbox/<hash_destinatario>/<uuid>.json
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from common import persistencia
from common.config import DIR_CLIENTE, P2P_OUTBOX_TTL_SEGUNDOS
from common.crypto import SCRYPT_N, SCRYPT_P, SCRYPT_R, TAMANHO_CHAVE, TAMANHO_NONCE, TAMANHO_SALT
import re


def _limpar_id(uid: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", uid)


def _hash_destinatario(user_id: str, destinatario: str) -> str:
    material = f"p2p-outbox-v1\0{user_id}\0{destinatario}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _dir_outbox(user_id: str, destinatario: str) -> Path:
    return (
        Path(DIR_CLIENTE)
        / _limpar_id(user_id)
        / "p2p_outbox"
        / _hash_destinatario(user_id, destinatario)
    )


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def _derivar_chave(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Password da sessão indisponível para abrir a outbox P2P.")
    kdf = Scrypt(salt=salt, length=TAMANHO_CHAVE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def _cifrar_entrada(entrada: dict[str, Any], password: str) -> dict[str, Any]:
    salt = os.urandom(TAMANHO_SALT)
    nonce = os.urandom(TAMANHO_NONCE)
    chave = _derivar_chave(password, salt)
    plaintext = json.dumps(entrada, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(chave).encrypt(nonce, plaintext, None)
    return {
        "v": 1,
        "kdf": "scrypt",
        "salt_b64": _b64e(salt),
        "nonce_b64": _b64e(nonce),
        "ct_b64": _b64e(ct),
    }


def _decifrar_entrada(dados: dict[str, Any], password: str) -> dict[str, Any]:
    if dados.get("kdf") != "scrypt":
        if all(k in dados for k in ("id", "ts", "destinatario", "envelope")):
            return dados
        raise ValueError("Formato de outbox P2P desconhecido.")

    try:
        salt = _b64d(str(dados["salt_b64"]))
        nonce = _b64d(str(dados["nonce_b64"]))
        ct = _b64d(str(dados["ct_b64"]))
    except Exception as exc:
        raise ValueError("Outbox P2P corrompida.") from exc

    try:
        chave = _derivar_chave(password, salt)
        plaintext = AESGCM(chave).decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise ValueError("Password incorreta ou outbox P2P corrompida.") from exc

    entrada = json.loads(plaintext.decode("utf-8"))
    if not isinstance(entrada, dict):
        raise ValueError("Outbox P2P corrompida.")
    return entrada


def _ler_entrada(path: Path, password: str) -> dict[str, Any] | None:
    try:
        dados = persistencia.carregar_json(str(path), omissao=None)
    except Exception:
        return None
    if not isinstance(dados, dict):
        return None
    try:
        return _decifrar_entrada(dados, password)
    except ValueError:
        return None


def guardar_pendente(user_id: str, destinatario: str, envelope: dict[str, Any], *, password: str) -> str:
    """Guarda um envelope pendente. Devolve o ID único da entrada."""
    d = _dir_outbox(user_id, destinatario)
    d.mkdir(parents=True, exist_ok=True)
    entry_id = uuid.uuid4().hex
    entrada = {
        "id": entry_id,
        "ts": time.time(),
        "destinatario": destinatario,
        "envelope": envelope,
    }
    persistencia.guardar_json(str(d / f"{entry_id}.json"), _cifrar_entrada(entrada, password))
    return entry_id


def carregar_pendentes(user_id: str, destinatario: str, *, password: str) -> list[dict[str, Any]]:
    """Devolve todos os envelopes pendentes para `destinatario`, ordenados por timestamp."""
    d = _dir_outbox(user_id, destinatario)
    if not d.exists():
        return []
    entradas = []
    for f in sorted(d.glob("*.json")):
        entrada = _ler_entrada(f, password)
        if entrada is not None:
            entradas.append(entrada)
    return sorted(entradas, key=lambda e: e.get("ts", 0))


def remover_pendente(user_id: str, destinatario: str, entry_id: str) -> None:
    d = _dir_outbox(user_id, destinatario)
    f = d / f"{entry_id}.json"
    try:
        f.unlink(missing_ok=True)
    except OSError:
        pass


def contar_pendentes(user_id: str, *, password: str) -> dict[str, int]:
    """Devolve {destinatario: n_pendentes} para todos os peers com mensagens em espera."""
    base = Path(DIR_CLIENTE) / _limpar_id(user_id) / "p2p_outbox"
    if not base.exists():
        return {}
    resultado = {}
    for d in base.iterdir():
        if d.is_dir():
            entradas = [e for f in d.glob("*.json") if (e := _ler_entrada(f, password)) is not None]
            if entradas:
                dest = entradas[0].get("destinatario")
                if isinstance(dest, str) and dest:
                    resultado[dest] = len(entradas)
    return resultado


def carregar_todos_destinatarios(user_id: str, *, password: str) -> list[str]:
    base = Path(DIR_CLIENTE) / _limpar_id(user_id) / "p2p_outbox"
    if not base.exists():
        return []
    destinos = set()
    for d in base.iterdir():
        if not d.is_dir():
            continue
        for f in d.glob("*.json"):
            entrada = _ler_entrada(f, password)
            if entrada is None:
                continue
            dest = entrada.get("destinatario")
            if isinstance(dest, str) and dest:
                destinos.add(dest)
                break
    return sorted(destinos)


def limpar_pendentes_expirados(
    user_id: str,
    destinatario: str | None = None,
    *,
    password: str,
    ttl_segundos: int = P2P_OUTBOX_TTL_SEGUNDOS,
) -> int:
    """Remove mensagens pendentes expiradas. Devolve número de entradas removidas."""
    if ttl_segundos <= 0:
        return 0

    agora = time.time()
    removidos = 0

    destinos: list[Path] = []
    if destinatario:
        d = _dir_outbox(user_id, destinatario)
        if d.exists():
            destinos = [d]
    else:
        base = Path(DIR_CLIENTE) / _limpar_id(user_id) / "p2p_outbox"
        if base.exists():
            destinos = [d for d in base.iterdir() if d.is_dir()]

    for d in destinos:
        for f in d.glob("*.json"):
            entrada = _ler_entrada(f, password)
            if entrada is None:
                continue
            ts = entrada.get("ts")
            try:
                tsf = float(ts)
            except Exception:
                continue
            if (agora - tsf) > ttl_segundos:
                try:
                    f.unlink(missing_ok=True)
                    removidos += 1
                except OSError:
                    pass

    return removidos
