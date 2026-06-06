"""
Persistência de grupos no servidor.

O servidor guarda APENAS metadados:
    - group_id (UUID)
    - nome do grupo
    - lista de membros
    - admin (criador)

A chave de grupo (group key) NUNCA passa pelo servidor em claro —
é distribuída como envelopes E2EE normais via o endpoint ENVIAR.
"""

from __future__ import annotations

import threading
import uuid
from pathlib import Path
from typing import Any

from common import persistencia


class Grupos:
    """Registo thread-safe de grupos e seus membros."""

    def __init__(self, path: str):
        self._path = Path(path)
        self._lock = threading.Lock()

    def _load(self) -> dict[str, Any]:
        dados = persistencia.carregar_json(str(self._path), omissao={})
        return dados if isinstance(dados, dict) else {}

    def _save(self, dados: dict[str, Any]) -> None:
        persistencia.guardar_json(str(self._path), dados)

    # ------------------------------------------------------------------
    # CRUD de grupos
    # ------------------------------------------------------------------

    def criar(self, nome: str, admin: str) -> str:
        """Cria um grupo e devolve o group_id."""
        with self._lock:
            dados = self._load()
            gid = uuid.uuid4().hex[:12]
            dados[gid] = {
                "nome":    nome,
                "admin":   admin,
                "membros": [admin],
                "key_epoch": 1,
            }
            self._save(dados)
        return gid

    def get(self, group_id: str) -> dict[str, Any] | None:
        """Devolve os dados do grupo ou None se não existir."""
        with self._lock:
            grupo = self._load().get(group_id)
        if isinstance(grupo, dict):
            return self._normalizar_grupo(grupo)
        return None

    def listar_por_membro(self, user_id: str) -> list[dict[str, Any]]:
        """Devolve lista de {group_id, nome, admin, membros} onde user_id é membro."""
        with self._lock:
            dados = self._load()
        resultado = []
        for gid, g in dados.items():
            if user_id in g.get("membros", []):
                resultado.append({"group_id": gid, **self._normalizar_grupo(g)})
        return resultado

    def adicionar_membro(self, group_id: str, novo_membro: str, solicitante: str) -> bool:
        """Adiciona membro. Só o admin pode. Devolve False se não autorizado/não existe."""
        with self._lock:
            dados = self._load()
            g = dados.get(group_id)
            if g is None:
                return False
            if g["admin"] != solicitante:
                return False
            if novo_membro not in g["membros"]:
                g["membros"].append(novo_membro)
                self._save(dados)
        return True

    def remover_membro(
        self,
        group_id: str,
        membro: str,
        solicitante: str,
        *,
        nova_epoch: int | None = None,
    ) -> bool:
        """Remove membro. Só o admin remove membros e não pode remover-se."""
        with self._lock:
            dados = self._load()
            g = dados.get(group_id)
            if g is None:
                return False
            if g["admin"] != solicitante:
                return False
            if membro == g["admin"]:
                return False
            if membro not in g["membros"]:
                return False
            epoch_atual = int(g.get("key_epoch", 1))
            if nova_epoch is not None and nova_epoch != epoch_atual + 1:
                return False
            g["membros"].remove(membro)
            g["key_epoch"] = nova_epoch if nova_epoch is not None else epoch_atual + 1
            self._save(dados)
        return True

    def rotacionar_chave(
        self,
        group_id: str,
        solicitante: str,
        *,
        nova_epoch: int,
    ) -> int | None:
        """Incrementa a epoch da chave. Só o admin pode. Devolve nova epoch."""
        with self._lock:
            dados = self._load()
            g = dados.get(group_id)
            if g is None:
                return None
            if g["admin"] != solicitante:
                return None
            if nova_epoch != int(g.get("key_epoch", 1)) + 1:
                return None
            g["key_epoch"] = nova_epoch
            self._save(dados)
            return nova_epoch

    def transferir_admin(self, group_id: str, admin_atual: str, novo_admin: str) -> bool:
        """Transfere admin para outro membro. Só o admin actual pode transferir."""
        with self._lock:
            dados = self._load()
            g = dados.get(group_id)
            if g is None:
                return False
            if g["admin"] != admin_atual:
                return False
            if novo_admin == admin_atual or novo_admin not in g.get("membros", []):
                return False
            g["admin"] = novo_admin
            self._save(dados)
            return True

    def membros(self, group_id: str) -> list[str]:
        """Devolve a lista de membros do grupo."""
        with self._lock:
            g = self._load().get(group_id, {})
        return list(g.get("membros", []))

    def e_membro(self, group_id: str, user_id: str) -> bool:
        """Verifica se user_id é membro do grupo."""
        return user_id in self.membros(group_id)

    @staticmethod
    def _normalizar_grupo(grupo: dict[str, Any]) -> dict[str, Any]:
        normalizado = dict(grupo)
        try:
            epoch = int(normalizado.get("key_epoch", 1))
        except (TypeError, ValueError):
            epoch = 1
        normalizado["key_epoch"] = max(1, epoch)
        return normalizado
