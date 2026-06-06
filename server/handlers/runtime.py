from __future__ import annotations

import socket
import threading

from common.config import DIR_SERVIDOR
from common.secure_channel.server import server_handshake

from server import auditoria
from .context import create_server_context
from .dispatch import dispatch_message
from .transport import bind_secure_session, send_message, unbind_secure_session

_ctx = create_server_context(DIR_SERVIDOR)


def handle_cliente(
    ligacao: socket.socket,
    endereco: tuple,
    *,
    ctx: "ServerContext | None" = None,
) -> None:
    """Trata uma ligação de cliente: handshake, loop de mensagens e cleanup."""
    print(f"[+] Nova ligacao de {endereco}")
    ctx = _ctx if ctx is None else ctx
    sessao = None
    try:
        sessao = server_handshake(ligacao, ca=ctx.ca)
        bind_secure_session(ctx, ligacao, sessao)
        while True:
            mensagem = sessao.recv_message()
            if mensagem is None:
                break
            print(f"[>] {endereco}: {mensagem.get('tipo', '?')}")
            resposta = dispatch_message(ctx, ligacao, mensagem)
            if resposta is not None:
                send_message(ctx, sessao, resposta)
    except Exception:
        if sessao is None:
            auditoria.erro_handshake(str(endereco), "erro interno")
        print(f"[!] Erro com {endereco}: erro interno")
    finally:
        unbind_secure_session(ctx, ligacao)
        user = ctx.sessions.unbind_socket(ligacao)
        if user:
            print(f"[*] Sessao terminada: {user}")
        if sessao is not None:
            sessao.close()
        else:
            ligacao.close()
        print(f"[-] Ligacao encerrada: {endereco}")


def iniciar_cli_admin() -> None:
    """CLI simples para revogar certificados (admin local)."""
    while True:
        try:
            linha = input("[admin] ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not linha:
            continue
        if linha in {"/sair", "/exit", "/quit"}:
            break
        if linha.startswith("/revogar "):
            partes = linha.split(maxsplit=2)
            if len(partes) < 2:
                print("Uso: /revogar <utilizador> [motivo]")
                continue
            user_id = partes[1]
            motivo = partes[2] if len(partes) > 2 else None
            _ctx.ca.revogar(user_id, motivo=motivo)
            print(f"[admin] Certificado revogado: {user_id}")
            continue

        print("Comandos: /revogar <utilizador> [motivo] | /sair")
