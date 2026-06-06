from __future__ import annotations

import socket

from common.secure_channel.session import SecureSession

from .context import ServerContext


def bind_secure_session(ctx: ServerContext, sock: socket.socket, sessao: SecureSession) -> None:
    """Associa uma sessão segura a um socket no contexto do servidor."""
    with ctx.session_lock:
        ctx.socket_sessions[id(sock)] = sessao


def unbind_secure_session(ctx: ServerContext, sock: socket.socket) -> None:
    """Remove a associação de sessão segura de um socket."""
    with ctx.session_lock:
        ctx.socket_sessions.pop(id(sock), None)


def get_secure_session(ctx: ServerContext, sock: socket.socket) -> SecureSession | None:
    """Devolve a sessão segura associada ao socket, ou None."""
    with ctx.session_lock:
        return ctx.socket_sessions.get(id(sock))


def send_message(ctx: ServerContext, sessao: SecureSession, mensagem: dict) -> None:
    """Envia uma mensagem cifrada pela sessão segura (thread-safe)."""
    with ctx.send_lock:
        sessao.send_message(mensagem)


def deliver_or_store(ctx: ServerContext, destinatario: str, payload: dict) -> bool:
    """Tenta entregar online; se falhar guarda na mailbox. Devolve True se entregue."""
    sock_dest = ctx.sessions.socket_of(destinatario)
    if sock_dest is not None:
        try:
            sessao_dest = get_secure_session(ctx, sock_dest)
            if sessao_dest is not None:
                send_message(ctx, sessao_dest, payload)
                return True
        except OSError:
            pass
    ctx.mailbox.put(destinatario, payload)
    return False


def queue_and_try_deliver(ctx: ServerContext, destinatario: str, payload: dict) -> bool:
    """Guarda na mailbox e tenta entrega online. Devolve True se enviado no momento.

    A remoção definitiva da mailbox deve ocorrer apenas com ACK explícito do cliente.
    """
    ctx.mailbox.put(destinatario, payload)

    sock_dest = ctx.sessions.socket_of(destinatario)
    if sock_dest is not None:
        try:
            sessao_dest = get_secure_session(ctx, sock_dest)
            if sessao_dest is not None:
                send_message(ctx, sessao_dest, payload)
                return True
        except OSError:
            pass

    return False
