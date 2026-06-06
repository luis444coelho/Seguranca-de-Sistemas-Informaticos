"""
Retransmissor P2P — background thread.

De N em N segundos tenta entregar mensagens pendentes na caixa de saída P2P
directamente ao peer (sem passar pelo servidor).

Estratégia:
  1. Para cada destinatario com mensagens pendentes, tenta ligar ao endereço P2P
     guardado no livro de endereços.
  2. Se conseguir, envia todos os envelopes pendentes e remove-os da caixa.
  3. Se falhar, deixa para a próxima tentativa (backoff exponencial por peer).
"""

from __future__ import annotations

import socket
import threading
import time
from typing import Any

from .p2p_metricas import registar_tentativa
from .p2p_outbox import (
    carregar_pendentes,
    carregar_todos_destinatarios,
    limpar_pendentes_expirados,
    remover_pendente,
)
from common.config import P2P_OUTBOX_TTL_SEGUNDOS
from .p2p_enderecos import obter_endereco
from .p2p_helpers import enviar_directo, obter_chaves_peer

INTERVALO_BASE = 30      # segundos entre tentativas normais
TIMEOUT_CONN   = 6       # timeout de ligação P2P


class RetransmissorP2P:
    """Thread daemon que entrega mensagens P2P pendentes."""

    def __init__(self, estado: Any, stub: Any):
        self._estado = estado
        self._stub = stub
        self._user_id = estado.user_id
        self._parar = threading.Event()
        self._acordar = threading.Event()
        self._thread = threading.Thread(
            target=self._loop,
            daemon=True,
            name="p2p-retransmit",
        )
        # backoff por peer: {peer_id: próximo_timestamp}
        self._proximo: dict[str, float] = {}
        # intervalo actual por peer (segundos) para backoff exponencial
        self._intervalo_backoff: dict[str, float] = {}

    def iniciar(self) -> None:
        self._thread.start()

    def parar(self) -> None:
        self._parar.set()
        self._acordar.set()

    def forcar_tentativa(self, peer_id: str) -> None:
        """Agenda tentativa imediata para um peer específico."""
        self._proximo[peer_id] = 0.0
        self._acordar.set()

    # ── Loop interno ──────────────────────────────────────────────────

    def _loop(self) -> None:
        while not self._parar.is_set():
            self._acordar.wait(timeout=INTERVALO_BASE)
            self._acordar.clear()
            if self._parar.is_set():
                break
            self._tentar_todos()

    def _tentar_todos(self) -> None:
        agora = time.time()
        password = getattr(self._estado, "_password_cache", None)
        if not isinstance(password, str) or not password:
            return
        for dest in carregar_todos_destinatarios(self._user_id, password=password):
            if agora < self._proximo.get(dest, 0.0):
                continue
            entregues, falha = self._entregar_para(dest)
            if falha:
                # Backoff: 30s → 60s → 120s … máx 10 min
                anterior = self._intervalo_backoff.get(dest, 0.0)
                intervalo = INTERVALO_BASE if anterior <= 0 else min(600, anterior * 2)
                self._intervalo_backoff[dest] = intervalo
                self._proximo[dest] = agora + intervalo
            else:
                self._proximo.pop(dest, None)
                self._intervalo_backoff.pop(dest, None)

    def _entregar_para(self, dest: str) -> tuple[int, bool]:
        """Tenta entregar todas as mensagens pendentes para `dest`.
        Devolve (n_entregues, houve_falha).
        """
        password = getattr(self._estado, "_password_cache", None)
        if not isinstance(password, str) or not password:
            return 0, True

        endereco = obter_endereco(self._user_id, dest, password=password)
        if endereco is None:
            return 0, False   # sem endereço — não é falha, apenas desconhecido

        limpar_pendentes_expirados(
            self._user_id,
            dest,
            password=password,
            ttl_segundos=P2P_OUTBOX_TTL_SEGUNDOS,
        )

        host, porto = endereco
        pendentes = carregar_pendentes(self._user_id, dest, password=password)
        if not pendentes:
            return 0, False

        try:
            par = obter_chaves_peer(self._estado, self._stub, dest)
        except Exception:
            par = None
        if par is None:
            registar_tentativa(self._user_id, dest, sucesso=False, motivo="chaves_indisponiveis", password=password)
            return 0, True

        sign_pub, _ = par
        try:
            socket.create_connection((host, porto), timeout=TIMEOUT_CONN).close()
        except OSError:
            registar_tentativa(self._user_id, dest, sucesso=False, motivo="peer_inacessivel", password=password)
            return 0, True   # peer inacessível — tentar mais tarde

        entregues = 0
        for entrada in pendentes:
            env = entrada.get("envelope", {})
            entry_id = entrada.get("id", "")
            if enviar_directo(self._estado, dest, env, sign_pub):
                remover_pendente(self._user_id, dest, entry_id)
                entregues += 1
            else:
                registar_tentativa(
                    self._user_id,
                    dest,
                    sucesso=False,
                    entregues=entregues,
                    motivo="falha_parcial" if entregues else "falha_envio",
                    password=password,
                )
                return entregues, True

        registar_tentativa(self._user_id, dest, sucesso=True, entregues=entregues, motivo="entregue", password=password)
        return entregues, False
