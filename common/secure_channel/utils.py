from __future__ import annotations

import base64
import json
import os
import threading
from pathlib import Path
from typing import Any

from common.config import DIR_CLIENTE, DIR_SERVIDOR
from common.crypto import (
    b64_para_priv_ed25519,
    chave_privada_para_b64,
    gerar_par_assinatura,
)

_CA_PUB_LOCK = threading.Lock()
_SERVER_KEY_LOCK = threading.Lock()


def b64e(data: bytes) -> str:
    """Codifica bytes para string base64."""
    return base64.b64encode(data).decode("utf-8")


def b64d(data: str) -> bytes:
    """Descodifica string base64 para bytes."""
    return base64.b64decode(data.encode("utf-8"), validate=True)


def json_canonico(dados: dict[str, Any]) -> bytes:
    """Serializa dict em JSON canónico (chaves ordenadas, sem espaços)."""
    return json.dumps(dados, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )


def ca_pub_path() -> Path:
    """Devolve o caminho do ficheiro com a chave pública da CA no cliente."""
    return Path(DIR_CLIENTE) / "ca_pub.b64"


def verificar_ou_fixar_ca_pub(ca_pub_b64: str) -> None:
    """Fixa (TOFU) ou verifica a chave publica da CA no cliente."""
    path = ca_pub_path()
    with _CA_PUB_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)

        if not path.exists():
            _write_text_atomic(path, ca_pub_b64)
            print(f"[PKI] Chave da CA fixada (TOFU): {ca_pub_b64[:20]}...")
            return

        fixada = path.read_text(encoding="utf-8").strip()
        if fixada != ca_pub_b64:
            raise ConnectionError(
                "A chave publica da CA mudou - possivel ataque!\n"
                f"  Esperado: {fixada[:30]}...\n"
                f"  Recebido: {ca_pub_b64[:30]}..."
            )


def server_key_path() -> Path:
    """Devolve o caminho do ficheiro com a chave privada de assinatura do servidor."""
    return Path(DIR_SERVIDOR) / "server_sign_priv.b64"


def load_or_create_server_signing_key():
    """Carrega ou gera a chave Ed25519 de assinatura do servidor."""
    path = server_key_path()
    with _SERVER_KEY_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            return b64_para_priv_ed25519(path.read_text(encoding="utf-8").strip())

        priv, _ = gerar_par_assinatura()
        _write_text_atomic(path, chave_privada_para_b64(priv))
        return priv


def _write_text_atomic(path: Path, text: str) -> None:
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(tmp_path, path)
