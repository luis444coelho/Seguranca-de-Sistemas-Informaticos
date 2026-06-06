"""
Nó P2P do cliente — modo descentralizado (PGP-like).

Responsabilidade:
- Escutar ligações TCP directas de outros clientes.
- Entregar mensagens recebidas directamente ao handler de push.
- Expor a porta de escuta para ser publicada no servidor (opcional).

Segurança:
- Cada mensagem recebida é um envelope E2EE já assinado e cifrado.
- O nó P2P não decifra nada — passa o envelope ao handler normal.
- Suporta modo "offline store-and-forward" local: guarda numa caixa de
  saída e retransmite quando o peer volta a estar acessível.
"""

from __future__ import annotations

import socket
import threading
from typing import Callable, Any

from common.protocolo import enviar_mensagem, receber_mensagem

# Porta P2P por omissão (diferente do servidor)
PORTO_P2P_PADRAO = 0   # 0 = sistema escolhe porta livre


class NoP2P:
    """Servidor TCP mínimo que aceita mensagens directas de outros clientes."""

    def __init__(
        self,
        handler_push: Callable[[dict[str, Any]], bool],
        porto: int = PORTO_P2P_PADRAO,
        handler_handshake: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ):
        self._handler = handler_push
        self._handler_handshake = handler_handshake
        self._porto_pedido = porto
        self._porto_real: int = 0
        self._sock: socket.socket | None = None
        self._activo = threading.Event()
        self._thread: threading.Thread | None = None

    # ── Ciclo de vida ─────────────────────────────────────────────────

    def iniciar(self) -> int:
        """Abre o socket de escuta e arranca a thread. Devolve a porta real."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", self._porto_pedido))
        self._sock.listen(16)
        self._porto_real = self._sock.getsockname()[1]
        self._activo.set()
        self._thread = threading.Thread(
            target=self._loop_aceitacao,
            daemon=True,
            name="p2p-listen",
        )
        self._thread.start()
        return self._porto_real

    def parar(self) -> None:
        self._activo.clear()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None

    @property
    def porto(self) -> int:
        return self._porto_real

    @property
    def activo(self) -> bool:
        return self._activo.is_set()

    # ── Loop de aceitação ─────────────────────────────────────────────

    def _loop_aceitacao(self) -> None:
        while self._activo.is_set():
            try:
                conn, addr = self._sock.accept()
            except OSError:
                break
            threading.Thread(
                target=self._tratar_ligacao,
                args=(conn, addr),
                daemon=True,
                name=f"p2p-conn-{addr[0]}",
            ).start()

    def _tratar_ligacao(self, conn: socket.socket, addr: tuple) -> None:
        conn.settimeout(30)
        try:
            peer_autenticado: str | None = None
            if self._handler_handshake is not None:
                hello = receber_mensagem(conn)
                if hello is None:
                    return
                try:
                    resposta_handshake = self._handler_handshake(hello)
                except Exception:
                    resposta_handshake = {"tipo": "p2p_hello_ack", "ok": False}
                try:
                    enviar_mensagem(conn, resposta_handshake)
                except OSError:
                    return
                if not resposta_handshake.get("ok"):
                    return
                peer_autenticado = str(hello.get("remetente"))

            while True:
                msg = receber_mensagem(conn)
                if msg is None:
                    break
                if peer_autenticado is not None and msg.get("remetente") != peer_autenticado:
                    try:
                        enviar_mensagem(conn, {"tipo": "ack_p2p", "ok": False})
                    except OSError:
                        pass
                    break
                ok = False
                # O ACK só confirma entrega se o handler processou a mensagem.
                try:
                    ok = bool(self._handler(msg))
                except Exception as exc:
                    print(f"[P2P] Erro no handler: {exc}")
                try:
                    enviar_mensagem(conn, {"tipo": "ack_p2p", "ok": ok})
                except OSError:
                    pass
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
