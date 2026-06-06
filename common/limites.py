"""Limites de tamanho por comando e payload.

Mantém regras simples e centrais para limitar texto introduzido pelo
utilizador e payloads cifrados aceites pelo servidor.
"""

from __future__ import annotations

import json
from typing import Any

from common.config import (
    LIMITE_BYTES_ENVELOPE_DIRETO,
    LIMITE_BYTES_MSG_GRUPO,
    LIMITE_PASSWORD,
    LIMITE_TEXTO_GCHAT,
    LIMITE_TEXTO_MSG,
    LIMITE_TEXTO_P2PMSG,
    LIMITE_USER_ID,
    MIN_PASSWORD_LEN,
)


LIMITES_TEXTO_POR_COMANDO = {
    "/msg": LIMITE_TEXTO_MSG,
    "/chat": LIMITE_TEXTO_MSG,
    "/gchat": LIMITE_TEXTO_GCHAT,
    "/p2pmsg": LIMITE_TEXTO_P2PMSG,
}


def validar_user_id(user_id: str) -> str | None:
    """Valida formato do user_id. Devolve mensagem de erro ou None se válido."""
    if not isinstance(user_id, str):
        return "utilizador inválido"
    user_id = user_id.strip()
    if not user_id:
        return "utilizador inválido"
    if len(user_id) > LIMITE_USER_ID:
        return f"utilizador demasiado longo (máximo {LIMITE_USER_ID})"
    permitidos = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
    if any(c not in permitidos for c in user_id):
        return "utilizador inválido: usa apenas letras, dígitos, '_' , '-' ou '.'"
    return None


def validar_password_basica(password: str) -> str | None:
    """Valida política mínima de password. Devolve mensagem de erro ou None se válida."""
    if not isinstance(password, str):
        return "password inválida"
    if len(password) < MIN_PASSWORD_LEN:
        return f"minimo de {MIN_PASSWORD_LEN} caracteres"
    if len(password) > LIMITE_PASSWORD:
        return f"password demasiado longa (máximo {LIMITE_PASSWORD})"
    if not any(c.isalpha() for c in password):
        return "tem de conter pelo menos uma letra"
    if not any(c.isdigit() for c in password):
        return "tem de conter pelo menos um digito"
    return None


def validar_texto_comando(comando: str, texto: str) -> None:
    """Lança ValueError se o texto exceder o limite do comando."""
    limite = LIMITES_TEXTO_POR_COMANDO.get(comando)
    if limite is None:
        return
    if len(texto) > limite:
        raise ValueError(
            f"Mensagem demasiado longa para {comando}: máximo de {limite} caracteres"
        )


def tamanho_json_bytes(payload: Any) -> int:
    """Calcula o tamanho em bytes do payload serializado em JSON compacto."""
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def validar_envelope_direto(envelope: dict[str, Any]) -> None:
    """Lança ValueError se o envelope E2EE exceder o limite de bytes."""
    tamanho = tamanho_json_bytes(envelope)
    if tamanho > LIMITE_BYTES_ENVELOPE_DIRETO:
        raise ValueError(
            "Envelope de mensagem direta demasiado grande: "
            f"máximo de {LIMITE_BYTES_ENVELOPE_DIRETO} bytes"
        )


def validar_msg_grupo(msg_cifrada: dict[str, Any]) -> None:
    """Lança ValueError se a mensagem de grupo cifrada exceder o limite de bytes."""
    tamanho = tamanho_json_bytes(msg_cifrada)
    if tamanho > LIMITE_BYTES_MSG_GRUPO:
        raise ValueError(
            "Mensagem de grupo demasiado grande: "
            f"máximo de {LIMITE_BYTES_MSG_GRUPO} bytes"
        )