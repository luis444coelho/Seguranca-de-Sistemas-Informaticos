"""
Interface de linha de comandos do cliente.

Responsabilidade:
- Criar o StubServidor e ligar ao servidor.
- Registar o handler de mensagens push (servidor e P2P).
- Ler comandos do utilizador em loop e delegar para handlers.
- Nunca falar directamente com o socket — usa sempre o StubServidor.
"""

from __future__ import annotations

from client.stub import StubServidor
from client.commands.registry import criar_comandos
from client.commands.push import processar_push_direto, tratar_push_bk, tratar_push_grupo_bk
from client.commands.state import EstadoCliente
from client import ui
from common.config import HOST_PADRAO, PORTO_PADRAO


def _fabricar_handler_push(estado, stub, imprimir_prompt):
    """Devolve um handler de push unificado (servidor + P2P)."""
    def _handler(mensagem):
        tratar_push_bk(
            estado=estado,
            stub=stub,
            mensagem=mensagem,
            imprimir_prompt=imprimir_prompt,
        )
    return _handler


def _fabricar_handler_push_p2p(estado, stub, imprimir_prompt):
    """Devolve handler síncrono para ACK P2P só após processamento."""
    def _handler(mensagem):
        return processar_push_direto(
            estado=estado,
            stub=stub,
            mensagem=mensagem,
            imprimir_prompt=imprimir_prompt,
        )
    return _handler


def correr(host: str = HOST_PADRAO, porto: int = PORTO_PADRAO) -> None:
    """Ponto de entrada do cliente: liga ao servidor e arranca o loop de comandos."""
    stub    = StubServidor(host, porto)
    estado  = EstadoCliente()
    comandos = criar_comandos()

    handler_push = _fabricar_handler_push(estado, stub, ui.prompt_principal)
    handler_push_p2p = _fabricar_handler_push_p2p(estado, stub, ui.prompt_principal)

    # O handler P2P é síncrono para que o ACK reflita processamento real.
    estado._p2p_handler_push = handler_push_p2p  # type: ignore[attr-defined]

    stub.registar_handler_push(handler_push)
    stub.registar_handler_grupo(
        lambda mensagem: tratar_push_grupo_bk(
            estado=estado,
            stub=stub,
            mensagem=mensagem,
            imprimir_prompt=ui.prompt_principal,
        )
    )

    ui.cabecalho_app()

    # Ligação ao servidor é opcional no modo P2P
    try:
        stub.ligar()
        ui.ok(f"Ligado a {host}:{porto}")
        ui.info("Usa /registar <user> para criar conta ou /login <user> para entrar.")
    except ConnectionRefusedError:
        ui.aviso(
            "Servidor indisponível. A correr em modo offline/P2P.\n"
            "  Usa /login <user> para carregar as chaves locais,\n"
            "  depois /p2parrancar para receber mensagens directas."
        )
    print()

    continuar = True
    while continuar:
        # Mostrar estado de sessão se autenticado
        if estado.user_id and not estado.chat_activo:
            # Indicador de modo P2P activo
            no = getattr(estado, "_p2p_no", None)
            p2p_tag = f"  {ui.verde('◈ P2P:' + str(no.porto))}" if no and no.activo else ""
            ui.imprimir_estado_login(estado.user_id)
            if p2p_tag:
                print(p2p_tag)

        try:
            linha = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            _encerrar(estado, stub)
            break

        if not linha:
            continue

        partes  = linha.split()
        comando = partes[0]
        args    = partes[1:]

        if comando not in comandos:
            ui.erro_ui(f"Comando desconhecido: '{comando}'. Usa /ajuda.")
            continue

        handler, _ = comandos[comando]
        try:
            continuar = handler(estado, stub, args)
        except ConnectionError:
            ui.erro_ui("Ligação perdida.")
            # Não termina — pode continuar em modo P2P
            if not stub.ligado:
                ui.aviso("Sem ligação ao servidor. A continuar em modo P2P.")


def _encerrar(estado, stub) -> None:
    """Encerra o cliente de forma limpa."""
    no = getattr(estado, "_p2p_no", None)
    if no and no.activo:
        no.parar()
    retrans = getattr(estado, "_p2p_retrans", None)
    if retrans:
        retrans.parar()
    stub.fechar()
