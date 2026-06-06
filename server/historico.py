"""Histórico estruturado de eventos sensíveis do servidor.

Mantém um histórico persistente em JSON Lines para operações relevantes de
autenticação e autorização, sem registar segredos nem payloads cifrados.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from common.config import HISTORICO_LOG_MAX_LINHAS


_CAMPOS_SENSIVEIS = {
    "password",
    "hash_password",
    "envelope",
    "key_envelope",
    "rekey_envelopes",
    "msg_cifrada",
    "ct",
    "nonce",
    "tag",
    "signature",
    "assinatura",
    "sig",
    "chave_privada",
    "private_key",
}


class HistoricoEventos:
    def __init__(self, path: str):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        _tentar_permissoes_dir(self._path.parent)
        self._lock = threading.Lock()

    def registar(
        self,
        evento: str,
        *,
        utilizador: str | None = None,
        origem: str | None = None,
        sucesso: bool | None = None,
        detalhes: dict[str, Any] | None = None,
    ) -> None:
        """Regista um evento de segurança no ficheiro de histórico (JSON Lines)."""
        registo: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "evento": evento,
        }
        if utilizador:
            registo["utilizador"] = utilizador
        if origem:
            registo["origem"] = origem
        if sucesso is not None:
            registo["sucesso"] = bool(sucesso)
        if detalhes:
            registo["detalhes"] = self._limpar_detalhes(detalhes)

        linha = json.dumps(registo, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            with self._path.open("a", encoding="utf-8") as f:
                f.write(linha + "\n")
            _tentar_permissoes_ficheiro(self._path)
            _limpar_historico(self._path)

    @classmethod
    def _limpar_detalhes(cls, valor: Any) -> Any:
        if isinstance(valor, dict):
            limpo: dict[str, Any] = {}
            for chave, conteudo in valor.items():
                if chave in _CAMPOS_SENSIVEIS:
                    limpo[chave] = "<oculto>"
                else:
                    limpo[chave] = cls._limpar_detalhes(conteudo)
            return limpo
        if isinstance(valor, list):
            return [cls._limpar_detalhes(item) for item in valor]
        if isinstance(valor, tuple):
            return [cls._limpar_detalhes(item) for item in valor]
        if isinstance(valor, (str, int, float, bool)) or valor is None:
            return valor
        return repr(valor)


def _tentar_permissoes_dir(path: Path) -> None:
    """Tenta aplicar permissões restritas à pasta (700)."""
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _tentar_permissoes_ficheiro(path: Path) -> None:
    """Tenta aplicar permissões restritas ao ficheiro (600)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _limpar_historico(path: Path) -> None:
    if HISTORICO_LOG_MAX_LINHAS <= 0:
        return
    try:
        linhas = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    if len(linhas) <= HISTORICO_LOG_MAX_LINHAS:
        return
    mantem = linhas[-HISTORICO_LOG_MAX_LINHAS:]
    try:
        path.write_text("\n".join(mantem) + "\n", encoding="utf-8")
    except OSError:
        pass