from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from client.keystore import ChavesCliente
from common.config import (
    DIR_CLIENTE,
    P2P_REPLAY_GUARDAR_INTERVALO,
    P2P_REPLAY_MAX_TOKENS,
    P2P_REPLAY_TTL_SEGUNDOS,
)
from common import persistencia

if TYPE_CHECKING:
    from client.stub import StubServidor


TipoComando = Callable[["EstadoCliente", "StubServidor", list[str]], bool]


@dataclass
class EstadoCliente:
    """Estado local do cliente durante a sessao."""

    user_id: str | None = None
    chaves: ChavesCliente | None = None
    priv: dict[str, Any] = field(default_factory=dict)

    # Cache de chaves publicas verificadas
    pub_sign: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    pub_dh: dict[str, X25519PublicKey] = field(default_factory=dict)

    # Conversa activa (modo chat)
    chat_activo: str | None = None

    # Buffer de mensagens recebidas durante o modo chat
    # {outro: [texto, ...]}
    _buffer_chat: dict[str, list[str]] = field(default_factory=dict)
    _lock_buffer: threading.Lock = field(default_factory=threading.Lock)

    # Guarda de anti-replay (tokens já vistos nesta sessão)
    _replay_tokens: dict[str, float] = field(default_factory=dict)
    _lock_replay: threading.Lock = field(default_factory=threading.Lock)
    _replay_dirty: bool = False
    _replay_ultima_gravacao: float = 0.0

    def buffer_push(self, remetente: str, texto: str) -> None:
        with self._lock_buffer:
            self._buffer_chat.setdefault(remetente, []).append(texto)

    def buffer_flush(self, remetente: str) -> list[str]:
        with self._lock_buffer:
            return self._buffer_chat.pop(remetente, [])

    def replay_detectado(
        self,
        token: str,
        *,
        ttl_segundos: int = P2P_REPLAY_TTL_SEGUNDOS,
        max_tokens: int = P2P_REPLAY_MAX_TOKENS,
    ) -> bool:
        """Regista token anti-replay e devolve True se já tinha sido visto.

        - memória local da sessão
        - expiração por TTL
        - limite de tamanho para evitar crescimento infinito
        """
        agora = time.time()
        with self._lock_replay:
            self._limpar_replay_tokens(agora, ttl_segundos, max_tokens)

            if token in self._replay_tokens:
                return True

            self._replay_tokens[token] = agora
            self._replay_dirty = True

            # Limite de memória: remove os mais antigos
            excesso = len(self._replay_tokens) - max_tokens
            if excesso > 0:
                antigos = sorted(self._replay_tokens.items(), key=lambda kv: kv[1])[:excesso]
                for k, _ in antigos:
                    self._replay_tokens.pop(k, None)

            deve_gravar = (
                (agora - self._replay_ultima_gravacao) >= P2P_REPLAY_GUARDAR_INTERVALO
                or len(self._replay_tokens) % 200 == 0
            )

        if deve_gravar:
            self.persistir_replay()
        return False

    def carregar_replay_persistido(self, user_id: str | None = None) -> None:
        """Carrega tokens anti-replay persistidos em disco (se existirem)."""
        uid = user_id or self.user_id
        if not uid:
            return

        caminho = self._caminho_replay(uid)
        dados = persistencia.carregar_json(str(caminho), omissao={"v": 1, "tokens": {}})
        if not isinstance(dados, dict):
            return
        tokens = dados.get("tokens")
        if not isinstance(tokens, dict):
            return

        agora = time.time()
        tokens_limpos: dict[str, float] = {}
        for k, ts in tokens.items():
            try:
                tsf = float(ts)
            except Exception:
                continue
            if (agora - tsf) <= P2P_REPLAY_TTL_SEGUNDOS:
                tokens_limpos[str(k)] = tsf

        if len(tokens_limpos) > P2P_REPLAY_MAX_TOKENS:
            antigos = sorted(tokens_limpos.items(), key=lambda kv: kv[1])[:
                len(tokens_limpos) - P2P_REPLAY_MAX_TOKENS
            ]
            for k, _ in antigos:
                tokens_limpos.pop(k, None)

        with self._lock_replay:
            self._replay_tokens = tokens_limpos
            self._replay_dirty = False
            self._replay_ultima_gravacao = agora

        if len(tokens_limpos) != len(tokens):
            self.persistir_replay()

    def persistir_replay(self, *, forcar: bool = False) -> None:
        """Persiste tokens anti-replay em disco (com throttling)."""
        uid = self.user_id
        if not uid:
            return

        agora = time.time()
        with self._lock_replay:
            if not self._replay_dirty and not forcar:
                return
            if not forcar and (agora - self._replay_ultima_gravacao) < P2P_REPLAY_GUARDAR_INTERVALO:
                return
            dados = {"v": 1, "tokens": self._replay_tokens}

        persistencia.guardar_json(str(self._caminho_replay(uid)), dados)
        with self._lock_replay:
            self._replay_dirty = False
            self._replay_ultima_gravacao = agora

    def _limpar_replay_tokens(self, agora: float, ttl_segundos: int, max_tokens: int) -> None:
        expirados = [k for k, ts in self._replay_tokens.items() if (agora - ts) > ttl_segundos]
        for k in expirados:
            self._replay_tokens.pop(k, None)

        excesso = len(self._replay_tokens) - max_tokens
        if excesso > 0:
            antigos = sorted(self._replay_tokens.items(), key=lambda kv: kv[1])[:excesso]
            for k, _ in antigos:
                self._replay_tokens.pop(k, None)

    def _caminho_replay(self, user_id: str) -> Path:
        uid = re.sub(r"[^a-zA-Z0-9_.-]", "_", user_id)
        return Path(DIR_CLIENTE) / uid / "p2p_replay.json"
