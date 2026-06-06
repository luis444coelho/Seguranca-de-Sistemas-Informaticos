"""
Gestão local de chaves de grupo no cliente.

A group key é guardada localmente em .chat_seguro/<user>/grupos/<gid>.key
cifrada com a password do utilizador (AES-GCM + Scrypt), tal como o keystore.

Histórico de grupo é guardado em .chat_seguro/<user>/grupos/hist_<gid>.json
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, asdict
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from common.config import DIR_CLIENTE
from common.crypto import TAMANHO_CHAVE, TAMANHO_NONCE, TAMANHO_SALT, SCRYPT_N, SCRYPT_R, SCRYPT_P
from client.historico_cifrado import cifrar_json, decifrar_json
import re

MAX_HIST_GRUPO = 500


@dataclass
class MensagemGrupo:
    group_id: str
    remetente: str
    texto: str
    timestamp: float

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(d):
        return MensagemGrupo(
            group_id=d["group_id"], remetente=d["remetente"],
            texto=d["texto"], timestamp=float(d.get("timestamp", 0))
        )


def _limpar(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", s)


def _dir_grupos(user_id: str) -> Path:
    return Path(DIR_CLIENTE) / _limpar(user_id) / "grupos"


def _key_path(user_id: str, group_id: str) -> Path:
    return _dir_grupos(user_id) / f"{_limpar(group_id)}.key"


def _hist_path(user_id: str, group_id: str) -> Path:
    return _dir_grupos(user_id) / f"hist_{_limpar(group_id)}.json"


def _b64e(b): return base64.b64encode(b).decode()
def _b64d(s): return base64.b64decode(s, validate=True)


def _derivar_chave(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=TAMANHO_CHAVE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


# ── Persistência da group key ──────────────────────────────────────

def guardar_chave_grupo(
    user_id: str,
    group_id: str,
    chave: bytes,
    password: str,
    *,
    epoch: int,
) -> None:
    """Cifra e guarda a group key e a sua epoch no disco."""
    if not isinstance(epoch, int) or epoch < 1:
        raise ValueError("epoch de grupo invalida")
    path = _key_path(user_id, group_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    salt  = os.urandom(TAMANHO_SALT)
    nonce = os.urandom(TAMANHO_NONCE)
    kdf_key = _derivar_chave(password, salt)
    plaintext = json.dumps(
        {"epoch": epoch, "key_b64": _b64e(chave)},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    ct = AESGCM(kdf_key).encrypt(nonce, plaintext, None)
    envelope = {"v": 2, "salt": _b64e(salt), "nonce": _b64e(nonce), "ct": _b64e(ct)}
    path.write_text(json.dumps(envelope), encoding="utf-8")


def carregar_chave_grupo(user_id: str, group_id: str, password: str) -> tuple[bytes, int] | None:
    """Carrega e decifra a group key local. Devolve (chave, epoch) ou None."""
    path = _key_path(user_id, group_id)
    if not path.exists():
        return None
    try:
        env    = json.loads(path.read_text(encoding="utf-8"))
        if env.get("v") != 2:
            return None
        salt   = _b64d(env["salt"])
        nonce  = _b64d(env["nonce"])
        ct     = _b64d(env["ct"])
        kdf_key = _derivar_chave(password, salt)
        plaintext = AESGCM(kdf_key).decrypt(nonce, ct, None)
        dados = json.loads(plaintext.decode("utf-8"))
        epoch = int(dados["epoch"])
        if epoch < 1:
            return None
        chave = _b64d(dados["key_b64"])
        return chave, epoch
    except (InvalidTag, KeyError, Exception):
        return None


def tem_chave_grupo(user_id: str, group_id: str) -> bool:
    """Verifica se existe ficheiro de chave de grupo local."""
    return _key_path(user_id, group_id).exists()


# ── Histórico de grupo ─────────────────────────────────────────────

def guardar_msg_grupo(
    user_id: str,
    msg: MensagemGrupo,
    password: str | None = None,
) -> None:
    if not password:
        raise ValueError("Password necessaria para cifrar historico local de grupo")
    path = _hist_path(user_id, msg.group_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    hist = carregar_hist_grupo(user_id, msg.group_id, password=password)
    hist.append(msg)
    recente = hist[-MAX_HIST_GRUPO:]
    envelope = cifrar_json([m.to_dict() for m in recente], password)
    path.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def carregar_hist_grupo(
    user_id: str,
    group_id: str,
    password: str | None = None,
) -> list[MensagemGrupo]:
    path = _hist_path(user_id, group_id)
    if not path.exists():
        return []
    try:
        dados = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(dados, dict) and password:
            claro = decifrar_json(dados, password)
            if isinstance(claro, list):
                return [MensagemGrupo.from_dict(d) for d in claro if isinstance(d, dict)]
    except Exception:
        return []
    return []
