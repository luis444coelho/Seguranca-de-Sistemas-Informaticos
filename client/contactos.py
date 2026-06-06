"""
Contactos e histórico de conversas do cliente.

Responsabilidade:
- Guardar/carregar lista de contactos do utilizador.
- Guardar/carregar histórico de mensagens por conversa.
- Toda a persistência é local (não passa pelo servidor).

Estrutura em disco (.chat_seguro/<user_id>/):
    contactos.json   — lista de contactos adicionados, cifrada
    hist_<hash>.json — histórico cifrado da conversa com <outro>
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

from common.config import DIR_CLIENTE, HISTORICO_LOCAL_TTL_DIAS
from client.historico_cifrado import cifrar_json, decifrar_json

MAX_HISTORICO = 500   # máximo de mensagens guardadas por conversa


@dataclass
class MensagemLocal:
    """Uma mensagem guardada no histórico local."""
    direcao: str          # "enviada" | "recebida"
    outro: str            # utilizador remoto
    texto: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "MensagemLocal":
        return MensagemLocal(
            direcao=d["direcao"],
            outro=d["outro"],
            texto=d["texto"],
            timestamp=float(d.get("timestamp", 0)),
        )


def _limpar_id(uid: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", uid)


def _dir_usuario(user_id: str) -> Path:
    return Path(DIR_CLIENTE) / _limpar_id(user_id)


def _contactos_path(user_id: str) -> Path:
    return _dir_usuario(user_id) / "contactos.json"


def _hash_conversa(user_id: str, outro: str) -> str:
    material = f"chat-local-v1\0{user_id}\0{outro}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _hist_path(user_id: str, outro: str) -> Path:
    return _dir_usuario(user_id) / f"hist_{_hash_conversa(user_id, outro)}.json"


def _lido_path(user_id: str, outro: str) -> Path:
    return _dir_usuario(user_id) / f"lido_{_hash_conversa(user_id, outro)}.txt"


# Contactos
def carregar_contactos(user_id: str, password: str | None = None) -> list[str]:
    """Devolve lista de contactos guardados localmente."""
    path = _contactos_path(user_id)
    if not path.exists():
        return []
    try:
        dados = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(dados, dict) and password:
            claro = decifrar_json(dados, password)
            if isinstance(claro, list):
                return sorted({str(c) for c in claro if isinstance(c, str)})
        if isinstance(dados, list):
            return sorted({str(c) for c in dados if isinstance(c, str)})
    except (json.JSONDecodeError, OSError, ValueError, KeyError, TypeError):
        pass
    return []


def guardar_contactos(user_id: str, contactos: list[str], password: str | None = None) -> None:
    if not password:
        raise ValueError("Password necessaria para cifrar contactos locais")
    path = _contactos_path(user_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    envelope = cifrar_json(sorted(set(contactos)), password)
    path.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def adicionar_contacto(user_id: str, outro: str, password: str | None = None) -> bool:
    """Adiciona um contacto. Devolve False se já existia."""
    contactos = carregar_contactos(user_id, password=password)
    if outro in contactos:
        return False
    contactos.append(outro)
    guardar_contactos(user_id, contactos, password=password)
    return True


def remover_contacto(user_id: str, outro: str, password: str | None = None) -> bool:
    """Remove um contacto. Devolve False se não existia."""
    contactos = carregar_contactos(user_id, password=password)
    if outro not in contactos:
        return False
    contactos.remove(outro)
    guardar_contactos(user_id, contactos, password=password)
    return True


# Histórico de conversas
def carregar_historico(
    user_id: str,
    outro: str,
    password: str | None = None,
) -> list[MensagemLocal]:
    path = _hist_path(user_id, outro)
    if not path.exists():
        return []
    try:
        dados = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(dados, dict) and password:
            claro = decifrar_json(dados, password)
            if isinstance(claro, list):
                historico = [MensagemLocal.from_dict(d) for d in claro if isinstance(d, dict)]
                return _filtrar_historico_antigo(historico)
    except (json.JSONDecodeError, OSError, ValueError, KeyError, TypeError):
        pass
    return []


def guardar_historico(
    user_id: str,
    outro: str,
    historico: list[MensagemLocal],
    *,
    password: str | None = None,
) -> None:
    if not password:
        raise ValueError("Password necessaria para cifrar historico local")
    path = _hist_path(user_id, outro)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Manter apenas as últimas MAX_HISTORICO mensagens
    recente = _filtrar_historico_antigo(historico)[-MAX_HISTORICO:]
    envelope = cifrar_json([m.to_dict() for m in recente], password)
    path.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def registar_mensagem_enviada(
    user_id: str,
    destinatario: str,
    texto: str,
    *,
    password: str | None = None,
) -> None:
    hist = carregar_historico(user_id, destinatario, password=password)
    hist.append(MensagemLocal(direcao="enviada", outro=destinatario, texto=texto))
    guardar_historico(user_id, destinatario, hist, password=password)
    # Garantir que o destinatário está nos contactos
    adicionar_contacto(user_id, destinatario, password=password)


def registar_mensagem_recebida(
    user_id: str,
    remetente: str,
    texto: str,
    *,
    password: str | None = None,
) -> None:
    hist = carregar_historico(user_id, remetente, password=password)
    hist.append(MensagemLocal(direcao="recebida", outro=remetente, texto=texto))
    guardar_historico(user_id, remetente, hist, password=password)
    # Garantir que o remetente está nos contactos
    adicionar_contacto(user_id, remetente, password=password)


def conversas_com_nao_lidas(user_id: str, password: str | None = None) -> dict[str, int]:
    """Devolve {outro: n_mensagens} com contagem de não-lidas por conversa.

    Usa um ficheiro de 'último lido' por conversa para rastrear não-lidas.
    """
    resultado: dict[str, int] = {}
    base = _dir_usuario(user_id)
    if not base.exists():
        return resultado

    for outro in carregar_contactos(user_id, password=password):
        hist = carregar_historico(user_id, outro, password=password)
        lido_path = _lido_path(user_id, outro)
        ultimo_lido = 0.0
        if lido_path.exists():
            try:
                ultimo_lido = float(lido_path.read_text(encoding="utf-8").strip())
            except (ValueError, OSError):
                pass
        nao_lidas = sum(
            1 for m in hist
            if m.direcao == "recebida" and m.timestamp > ultimo_lido
        )
        if nao_lidas > 0:
            resultado[outro] = nao_lidas
    return resultado


def marcar_conversa_lida(user_id: str, outro: str) -> None:
    """Marca todas as mensagens da conversa com `outro` como lidas."""
    base = _dir_usuario(user_id)
    base.mkdir(parents=True, exist_ok=True)
    lido_path = _lido_path(user_id, outro)
    lido_path.write_text(str(time.time()), encoding="utf-8")


def _filtrar_historico_antigo(historico: list[MensagemLocal]) -> list[MensagemLocal]:
    if HISTORICO_LOCAL_TTL_DIAS <= 0:
        return historico
    limite = time.time() - (HISTORICO_LOCAL_TTL_DIAS * 24 * 60 * 60)
    return [m for m in historico if m.timestamp >= limite]
