"""Mailbox de mensagens offline.

Responsabilidade:
- Guardar mensagens cifradas (envelopes E2EE) quando destinatário está offline.
- Devolver e limpar quando o destinatário faz fetch.
- Expirar automaticamente mensagens com TTL ultrapassado.
"""

from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path
from typing import Any

from common import persistencia

# TTL padrão: 30 dias (em segundos)
TTL_PADRAO = 30 * 24 * 3600


class Mailbox:
    def __init__(
        self,
        path: str,
        *,
        ttl: int = TTL_PADRAO,
        ttl_seconds: int | None = None,
        time_fn=None,
    ):
        self._path = Path(path)
        self._lock = threading.Lock()
        ttl_efetivo = ttl if ttl_seconds is None else ttl_seconds
        self._ttl_seconds = max(0, int(ttl_efetivo))
        self._time_fn = time_fn or time.time

    def _load(self) -> dict[str, list[dict[str, Any]]]:
        dados = persistencia.carregar_json(str(self._path), omissao={})
        if not isinstance(dados, dict):
            return {}
        return dados

    def _save(self, dados: dict[str, list[dict[str, Any]]]) -> None:
        persistencia.guardar_json(str(self._path), dados)

    def _agora(self) -> float:
        return float(self._time_fn())

    def _timestamp_item(self, item: dict[str, Any]) -> float | None:
        timestamp = item.get("timestamp")
        if isinstance(timestamp, (int, float)):
            return float(timestamp)
        return None

    def _expirada(self, item: dict[str, Any], agora: float) -> bool:
        if self._ttl_seconds <= 0:
            return False
        timestamp = self._timestamp_item(item)
        if timestamp is None:
            return False
        return (agora - timestamp) >= self._ttl_seconds

    def _limpar_expiradas(self, dados: dict[str, list[dict[str, Any]]]) -> bool:
        if self._ttl_seconds <= 0:
            return False

        alterado = False
        agora = self._agora()
        for user_id in list(dados.keys()):
            lista = dados.get(user_id)
            if not isinstance(lista, list):
                dados.pop(user_id, None)
                alterado = True
                continue

            nova_lista = []
            for item in lista:
                if not isinstance(item, dict):
                    alterado = True
                    continue
                if self._expirada(item, agora):
                    alterado = True
                    continue
                nova_lista.append(item)

            if nova_lista:
                if len(nova_lista) != len(lista):
                    alterado = True
                dados[user_id] = nova_lista
            else:
                dados.pop(user_id, None)
                alterado = True

        return alterado

    def put(self, user_id: str, envelope: dict[str, Any]) -> None:
        with self._lock:
            dados = self._load()
            alterado = self._limpar_expiradas(dados)
            lista = dados.setdefault(user_id, [])
            item = dict(envelope)
            if not isinstance(item.get("msg_id"), str) or not item["msg_id"]:
                item["msg_id"] = uuid.uuid4().hex
            if self._timestamp_item(item) is None:
                item["timestamp"] = self._agora()
            lista.append(item)
            if alterado:
                dados[user_id] = lista
            self._save(dados)

    def list_all(self, user_id: str) -> list[dict[str, Any]]:
        """Devolve mensagens pendentes sem as remover.

        A remoção definitiva acontece apenas via ack(msg_id), depois de o
        cliente conseguir tratar a mensagem. Mensagens expiradas são filtradas.
        """
        with self._lock:
            dados = self._load()
            alterado = self._limpar_expiradas(dados)
            mensagens = dados.get(user_id, [])
            if alterado:
                self._save(dados)
        if not isinstance(mensagens, list):
            return []
        return [m for m in mensagens if isinstance(m, dict)]

    def ack(self, user_id: str, msg_id: str) -> bool:
        """Remove uma mensagem da mailbox por msg_id após confirmação do cliente."""
        if not msg_id:
            return False

        with self._lock:
            dados = self._load()
            alterado = self._limpar_expiradas(dados)
            lista = dados.get(user_id)
            if not isinstance(lista, list):
                if alterado:
                    self._save(dados)
                return False

            novo = [m for m in lista if not (isinstance(m, dict) and m.get("msg_id") == msg_id)]
            if len(novo) == len(lista):
                if alterado:
                    self._save(dados)
                return False

            if novo:
                dados[user_id] = novo
            else:
                dados.pop(user_id, None)
            self._save(dados)
            return True
