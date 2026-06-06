"""
Keyring P2P — chaves públicas importadas fora-de-banda.

Guarda as chaves públicas de peers que foram importados sem passar pelo servidor.
Equivalente a um "pubring" PGP.

Estrutura em disco:
    <DIR_CLIENTE>/<user_id>/p2p_keyring.json — envelope cifrado
"""

from __future__ import annotations

import hashlib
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
    return Path(DIR_CLIENTE) / _limpar_id(user_id) / "p2p_keyring.json"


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
        raise ValueError("Password necessaria para cifrar keyring P2P local")
    p = _path(user_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    envelope = cifrar_json(dados, password)
    p.write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")


def calcular_fingerprint_peer(sign_pub: str, dh_pub: str) -> str:
    bruto = f"{sign_pub}|{dh_pub}".encode("utf-8")
    return hashlib.sha256(bruto).hexdigest().upper()


def formatar_fingerprint_peer(fingerprint: str) -> str:
    limpo = "".join(ch for ch in fingerprint.upper() if ch.isalnum())
    return " ".join(limpo[i : i + 4] for i in range(0, len(limpo), 4))


def _normalizar_entrada(entrada: dict[str, Any]) -> dict[str, Any]:
    sign_pub = entrada.get("sign_pub")
    dh_pub = entrada.get("dh_pub")
    fingerprint = entrada.get("fingerprint")
    if not isinstance(fingerprint, str) and isinstance(sign_pub, str) and isinstance(dh_pub, str):
        fingerprint = calcular_fingerprint_peer(sign_pub, dh_pub)

    confirmado = entrada.get("confirmado")
    if not isinstance(confirmado, bool):
        confirmado = True

    confirmado_em = entrada.get("confirmado_em")
    if confirmado and not isinstance(confirmado_em, int):
        confirmado_em = entrada.get("ts") if isinstance(entrada.get("ts"), int) else None

    cartao_assinado = entrada.get("cartao_assinado")
    if not isinstance(cartao_assinado, bool):
        cartao_assinado = False

    certificado_validado = entrada.get("certificado_validado")
    if not isinstance(certificado_validado, bool):
        certificado_validado = False

    normalizada = dict(entrada)
    if isinstance(fingerprint, str):
        normalizada["fingerprint"] = fingerprint
    normalizada["confirmado"] = confirmado
    normalizada["cartao_assinado"] = cartao_assinado
    normalizada["certificado_validado"] = certificado_validado
    if confirmado_em is not None:
        normalizada["confirmado_em"] = confirmado_em
    return normalizada


def guardar_chave_peer(
    user_id: str,
    peer_id: str,
    sign_pub: str,
    dh_pub: str,
    fonte: str = "manual",
    confirmado: bool = True,
    cartao_assinado: bool = False,
    certificado_validado: bool = False,
    password: str | None = None,
) -> None:
    """Guarda/actualiza as chaves públicas de um peer."""
    dados = _ler(user_id, password=password)
    agora = int(time.time())
    dados[peer_id] = {
        "sign_pub": sign_pub,
        "dh_pub":   dh_pub,
        "ts":       agora,
        "fonte":    fonte,
        "fingerprint": calcular_fingerprint_peer(sign_pub, dh_pub),
        "confirmado": confirmado,
        "confirmado_em": agora if confirmado else None,
        "cartao_assinado": cartao_assinado,
        "certificado_validado": certificado_validado,
    }
    _escrever(user_id, dados, password=password)


def carregar_chave_peer(user_id: str, peer_id: str, password: str | None = None) -> dict[str, Any] | None:
    """Devolve a entrada do keyring para `peer_id`, ou None."""
    entrada = _ler(user_id, password=password).get(peer_id)
    if not isinstance(entrada, dict):
        return None
    return _normalizar_entrada(entrada)


def listar_chaves_peer(user_id: str, password: str | None = None) -> dict[str, Any]:
    """Lista todas as entradas do keyring P2P, normalizadas."""
    return {
        peer_id: _normalizar_entrada(entrada)
        for peer_id, entrada in _ler(user_id, password=password).items()
        if isinstance(entrada, dict)
    }
