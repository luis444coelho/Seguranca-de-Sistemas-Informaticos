from __future__ import annotations

import hashlib
import json
from typing import Any


def hash_obj(dados: dict[str, Any]) -> str:
    """Calcula SHA-256 do JSON canónico de um dicionário."""
    bruto = json.dumps(
        dados,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(bruto).hexdigest()


def token_replay_direta(remetente: str, envelope: dict[str, Any], msg_id: str | None) -> str:
    """Gera token anti-replay para uma mensagem directa."""
    if msg_id:
        return f"direct-msgid:{remetente}:{msg_id}"
    return f"direct-hash:{remetente}:{hash_obj(envelope)}"


def token_replay_grupo(
    remetente: str,
    group_id: str,
    msg_cifrada: dict[str, Any],
    msg_id: str | None,
) -> str:
    """Gera token anti-replay para uma mensagem de grupo."""
    if msg_id:
        return f"group-msgid:{group_id}:{remetente}:{msg_id}"
    return f"group-hash:{group_id}:{remetente}:{hash_obj(msg_cifrada)}"
