"""
Servidor TCP do chat.

Responsabilidade:
- Aceitar ligações TCP.
- Lançar uma thread por cliente.
"""

from __future__ import annotations

import socket
import threading

from common.config import HOST_PADRAO, PORTO_PADRAO
from server.handlers.runtime import handle_cliente, iniciar_cli_admin

class ServidorChat:
    def __init__(self, host: str = HOST_PADRAO, porto: int = PORTO_PADRAO):
        self._host  = host
        self._porto = porto

    def servir(self) -> None:
        """Inicia o servidor TCP e aceita ligações em loop infinito."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self._host, self._porto))
        sock.listen(50)
        print(f"[*] Servidor à escuta em {self._host}:{self._porto}")
        print("[*] CLI admin activa: /revogar <utilizador> [motivo]")

        threading.Thread(
            target=iniciar_cli_admin,
            daemon=True,
            name="admin-cli",
        ).start()

        try:
            while True:
                ligacao, endereco = sock.accept()
                thread = threading.Thread(
                    target=handle_cliente,
                    args=(ligacao, endereco),
                    daemon=True,
                )
                thread.start()
        except KeyboardInterrupt:
            print("\n[*] Servidor encerrado.")
        finally:
            sock.close()


def main() -> None:
    """Ponto de entrada do servidor."""
    ServidorChat().servir()
    
if __name__ == "__main__":
    main()