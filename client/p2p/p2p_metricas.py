"""Métricas locais do modo P2P.

Mantém um pequeno resumo persistente de tentativas de retransmissão por peer,
útil para perceber se a entrega directa está saudável ou a falhar recorrentemente.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from common import persistencia
from common.config import DIR_CLIENTE
from client.historico_cifrado import cifrar_json, decifrar_json


def _limpar_id(uid: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", uid)


def _path(user_id: str) -> Path:
    return Path(DIR_CLIENTE) / _limpar_id(user_id) / "p2p_metricas.json"


def _ler(user_id: str, password: str | None = None) -> dict[str, Any]:
    dados = persistencia.carregar_json(str(_path(user_id)), omissao={})
    if isinstance(dados, dict) and dados.get("alg") == "AES-256-GCM" and password:
        try:
            claro = decifrar_json(dados, password)
            return claro if isinstance(claro, dict) else {}
        except (ValueError, KeyError, TypeError):
            return {}
    return dados if isinstance(dados, dict) else {}


def _escrever(user_id: str, dados: dict[str, Any], password: str | None = None) -> None:
    if not password:
        raise ValueError("Password necessaria para cifrar metricas P2P locais")
    persistencia.guardar_json(str(_path(user_id)), cifrar_json(dados, password))


def _normalizar(entrada: dict[str, Any]) -> dict[str, Any]:
    normalizada = {
        "tentativas": int(entrada.get("tentativas", 0) or 0),
        "sucessos": int(entrada.get("sucessos", 0) or 0),
        "falhas": int(entrada.get("falhas", 0) or 0),
        "entregues": int(entrada.get("entregues", 0) or 0),
        "ultima_tentativa_ts": int(entrada.get("ultima_tentativa_ts", 0) or 0),
        "ultimo_sucesso_ts": int(entrada.get("ultimo_sucesso_ts", 0) or 0),
        "ultima_falha_ts": int(entrada.get("ultima_falha_ts", 0) or 0),
        "ultimo_motivo": str(entrada.get("ultimo_motivo", "" ) or ""),
    }
    return normalizada


def carregar_metricas(user_id: str, password: str | None = None) -> dict[str, dict[str, Any]]:
    return {
        peer_id: _normalizar(entrada)
        for peer_id, entrada in _ler(user_id, password=password).items()
        if isinstance(entrada, dict)
    }


def registar_tentativa(
    user_id: str,
    peer_id: str,
    *,
    sucesso: bool,
    entregues: int = 0,
    motivo: str = "",
    password: str | None = None,
) -> None:
    dados = _ler(user_id, password=password)
    entrada = _normalizar(dados.get(peer_id, {}) if isinstance(dados.get(peer_id), dict) else {})
    agora = int(time.time())

    entrada["tentativas"] += 1
    entrada["entregues"] += max(0, int(entregues))
    entrada["ultima_tentativa_ts"] = agora
    entrada["ultimo_motivo"] = motivo or ("entregue" if sucesso else "falha")

    if sucesso:
        entrada["sucessos"] += 1
        entrada["ultimo_sucesso_ts"] = agora
    else:
        entrada["falhas"] += 1
        entrada["ultima_falha_ts"] = agora

    dados[peer_id] = entrada
    _escrever(user_id, dados, password=password)
