"""
Demultiplexer assíncrono do cliente.

Responsabilidade:
- Gerir a ligação TCP ao servidor.
- Separar mensagens em dois canais:
    1. Respostas RPC  → resolve o Future pendente identificado por `seq`
    2. Mensagens push → chama o callback registado para o `tipo`
- Expor um método `enviar_pedido` thread-safe (usa uma queue interna).

Modelo de threads:
    Thread principal  → chama stub.metodo() → bloqueia em future.result()
    _thread_leitura   → lê do socket → resolve futures ou chama callbacks
    _thread_escrita   → consome a _fila_envio → escreve no socket
"""

from __future__ import annotations

import threading
import queue
from concurrent.futures import Future
from typing import Any, Callable

from common.protocolo import enviar_mensagem, receber_mensagem


class ClientConnection:
    """Ligação TCP assíncrona com demultiplexagem de mensagens."""

    def __init__(self, transport):
        self._transport = transport

        # Compatibilidade com transporte antigo (socket cru)
        self._recv = getattr(transport, "recv_message", None) or (lambda: receber_mensagem(transport))
        self._send = getattr(transport, "send_message", None) or (lambda msg: enviar_mensagem(transport, msg))
        self._close = getattr(transport, "close", None) or transport.close

        # seq → Future: pedidos RPC à espera de resposta
        self._pendentes: dict[int, Future] = {}
        self._lock_pendentes = threading.Lock()
        self._seq = 0

        # Callbacks para mensagens push: tipo → função(mensagem)
        self._callbacks: dict[str, Callable[[dict], None]] = {}

        # Fila de mensagens a enviar (thread-safe)
        self._fila_envio: queue.Queue[dict | None] = queue.Queue()

        # Evento para sinalizar que a ligação foi encerrada
        self._encerrado = threading.Event()

        # Threads daemon — terminam quando o processo principal termina
        threading.Thread(target=self._thread_leitura, daemon=True, name="demux-leitura").start()
        threading.Thread(target=self._thread_escrita, daemon=True, name="demux-escrita").start()


    # API pública
    def registar_callback(self, tipo: str, fn: Callable[[dict], None]) -> None:
        """Regista um callback para mensagens push de um determinado tipo."""
        self._callbacks[tipo] = fn

    def enviar_pedido(self, mensagem: dict[str, Any]) -> Future:
        """Envia uma mensagem RPC e devolve um Future com a resposta.

        Atribui um número de sequência (`seq`) à mensagem para correlacionar
        com a resposta correspondente.
        """
        future: Future = Future()

        with self._lock_pendentes:
            seq = self._seq
            self._seq += 1
            self._pendentes[seq] = future

        mensagem["seq"] = seq
        self._fila_envio.put(mensagem)
        return future

    def enviar_sem_resposta(self, mensagem: dict[str, Any]) -> None:
        """Envia uma mensagem sem registar Future (fire-and-forget)."""
        self._fila_envio.put(mensagem)

    def fechar(self) -> None:
        """Fecha a ligação de forma limpa."""
        self._fila_envio.put(None)  # sinal de paragem para _thread_escrita
        self._encerrado.set()

        try:
            self._close()
        except OSError:
            pass

        # Cancelar futures pendentes para não bloquear chamadores indefinidamente
        with self._lock_pendentes:
            for future in self._pendentes.values():
                if not future.done():
                    future.set_exception(ConnectionError("Ligação fechada"))
            self._pendentes.clear()

    @property
    def encerrado(self) -> bool:
        return self._encerrado.is_set()

    # Threads internas
    def _thread_leitura(self) -> None:
        """Lê mensagens do socket em loop e faz dispatch."""
        try:
            while not self._encerrado.is_set():
                mensagem = self._recv()
                if mensagem is None:
                    break  # servidor fechou a ligação
                self._dispatch(mensagem)
        except OSError:
            pass
        finally:
            self._encerrado.set()
            # Desbloquear futures ainda pendentes com erro
            with self._lock_pendentes:
                for future in self._pendentes.values():
                    if not future.done():
                        future.set_exception(ConnectionError("Ligação perdida"))
                self._pendentes.clear()

    def _thread_escrita(self) -> None:
        """Consome a fila de envio e escreve no socket."""
        try:
            while True:
                mensagem = self._fila_envio.get()
                if mensagem is None or self._encerrado.is_set():
                    break
                self._send(mensagem)
        except OSError:
            pass

    def _dispatch(self, mensagem: dict[str, Any]) -> None:
        """Encaminha uma mensagem recebida para o destino correto.

        Lógica de decisão:
        - Se tiver `seq` e existir um Future pendente → é uma resposta RPC.
        - Se for uma mensagem push conhecida → chama o callback registado.
        - Caso contrário → descarta silenciosamente.
        """
        seq = mensagem.get("seq")

        # 1. Resposta a um pedido RPC (identificada pelo número de sequência)
        if seq is not None:
            with self._lock_pendentes:
                future = self._pendentes.pop(seq, None)
            if future is not None and not future.done():
                future.set_result(mensagem)
            return

        # 2. Mensagem push do servidor (sem seq, tipo conhecido)
        tipo = mensagem.get("tipo")
        callback = self._callbacks.get(tipo)
        if callback is not None:
            try:
                callback(mensagem)
            except Exception as erro:
                print(f"Erro no callback '{tipo}': {erro}")
            return

        # 3. Mensagem inesperada — registar para diagnóstico
        print(f"Mensagem sem destinatário: {mensagem}")