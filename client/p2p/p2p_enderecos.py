"""
Livro de endereços P2P.

Guarda os endereços IP:porta de cada peer, obtidos via servidor ou
partilhados fora de banda (e.g. QR code / texto).

Estrutura em disco:
    <DIR_CLIENTE>/<user_id>/p2p_enderecos.json — envelope cifrado
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from common.config import DIR_CLIENTE
from client.historico_cifrado import cifrar_json, decifrar_json


def _limpar_id(uid: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", uid)


def _path(user_id: str) -> Path:
    return Path(DIR_CLIENTE) / _limpar_id(user_id) / "p2p_enderecos.json"


def _ler(user_id: str, password: str | None = None) -> dict[str, Any]:
    p = _path(user_id)
    if not p.exists():
        return {}
    try:
        dados = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(dados, dict) and dados.get("alg") == "AES-256-GCM" and password:
            claro = decifrar_json(dados, password)
            return claro if isinstance(claro, dict) else {}
        return dados if isinstance(dados, dict) else {}
    except (json.JSONDecodeError, OSError, ValueError, KeyError, TypeError):
        return {}


def _escrever(user_id: str, dados: dict[str, Any], password: str | None = None) -> None:
    if not password:
        raise ValueError("Password necessaria para cifrar enderecos P2P locais")
    p = _path(user_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    envelope = cifrar_json(dados, password)
    p.write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")


def registar_endereco(user_id: str, peer_id: str, host: str, porto: int, password: str | None = None) -> None:
    """Guarda/actualiza o endereço P2P de um peer."""
    dados = _ler(user_id, password=password)
    dados[peer_id] = {"host": host, "porto": porto, "ts": int(time.time())}
    _escrever(user_id, dados, password=password)


def obter_endereco(user_id: str, peer_id: str, password: str | None = None) -> tuple[str, int] | None:
    """Devolve (host, porto) ou None se desconhecido."""
    dados = _ler(user_id, password=password)
    entrada = dados.get(peer_id)
    if not entrada:
        return None
    return entrada["host"], entrada["porto"]


def listar_enderecos(user_id: str, password: str | None = None) -> dict[str, dict[str, Any]]:
    return _ler(user_id, password=password)
