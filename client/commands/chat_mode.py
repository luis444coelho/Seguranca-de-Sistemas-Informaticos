"""
Modo de chat interactivo (/chat).

Responsabilidade:
- Abrir e gerir a janela de conversa com um utilizador.
- Mostrar histórico, receber input e enviar mensagens E2EE.
- Mostrar mensagens push recebidas durante a conversa.
"""

from __future__ import annotations

import time

from client import ui
from client.contactos import (
    MensagemLocal,
    adicionar_contacto,
    carregar_contactos,
    carregar_historico,
    marcar_conversa_lida,
)
from client.stub import StubServidor
from common.erros import ERRO_COMUNICACAO, ERRO_IDENTIDADE_INVALIDA, ERRO_PROCESSAMENTO_MENSAGEM

from .shared import (
    _enviar_mensagem_e2ee,
    _obter_chaves_utilizador,
    _obter_online,
    _password_do_estado,
    _verificar_autenticado,
)
from .state import EstadoCliente


def cmd_chat(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) != 1:
        ui.erro_ui("Uso: /chat <utilizador> ou /chat <numero>")
        return True
    _verificar_autenticado(estado)
    password = _password_do_estado(estado)

    alvo = args[0]
    if alvo.isdigit():
        contactos = carregar_contactos(estado.user_id, password=password)
        idx = int(alvo) - 1
        if idx < 0 or idx >= len(contactos):
            ui.erro_ui("Numero invalido. Usa /contactos para ver a lista.")
            return True
        alvo = contactos[idx]

    try:
        _obter_chaves_utilizador(estado, stub, alvo)
    except ValueError as exc:
        ui.erro_publico(str(exc), ERRO_IDENTIDADE_INVALIDA)
        return True
    except Exception as exc:
        ui.erro_ui(ERRO_COMUNICACAO)
        return True

    adicionar_contacto(estado.user_id, alvo, password=password)
    _modo_chat(estado, stub, alvo)
    return True


# ── Implementação do modo interactivo ─────────────────────────────────────────


def _modo_chat(estado: EstadoCliente, stub: StubServidor, outro: str) -> None:
    estado.chat_activo = outro

    password = _password_do_estado(estado)
    online = _obter_online(stub)
    historico = carregar_historico(estado.user_id, outro, password=password)
    marcar_conversa_lida(estado.user_id, outro)

    ui.cabecalho_chat(outro, online=(outro in online))
    ui.mostrar_historico_chat(historico, outro, estado.user_id)

    # Esvaziar mensagens recebidas entretanto (push em background)
    msgs_buffer = estado.buffer_flush(outro)
    for txt in msgs_buffer:
        msg = MensagemLocal(direcao="recebida", outro=outro, texto=txt)
        ui.mostrar_mensagem_chat("recebida", outro, txt, msg.timestamp, estado.user_id)
    if msgs_buffer:
        marcar_conversa_lida(estado.user_id, outro)

    while True:
        linha = ui.prompt_chat(outro)

        if not linha:
            continue

        if linha in ("/voltar", "/sair_chat", "/back"):
            estado.chat_activo = None
            ui.ok(f"Saiste da conversa com {outro}.")
            print()
            return

        if linha == "/limpar":
            historico = carregar_historico(estado.user_id, outro, password=password)
            marcar_conversa_lida(estado.user_id, outro)
            ui.cabecalho_chat(outro, online=(outro in _obter_online(stub)))
            ui.mostrar_historico_chat(historico, outro, estado.user_id)
            continue

        if linha == "/ajuda":
            print(ui.cinzento("  Dentro do chat:  /voltar  /limpar  /ajuda"))
            continue

        if linha.startswith("/"):
            ui.aviso(f"Comando '{linha}' nao disponivel dentro do chat. Usa /voltar para sair.")
            continue

        try:
            entregue = _enviar_mensagem_e2ee(estado, stub, outro, linha, comando="/chat")
            msg = MensagemLocal(direcao="enviada", outro=outro, texto=linha)
            ui.mostrar_mensagem_chat("enviada", outro, linha, msg.timestamp, estado.user_id)

            if not entregue:
                ui.cinzento("  (guardado - sera entregue quando ficar online)")

        except ValueError as exc:
            ui.erro_publico(str(exc), ERRO_PROCESSAMENTO_MENSAGEM)
        except ConnectionError as exc:
            ui.erro_publico(str(exc), ERRO_COMUNICACAO)
            estado.chat_activo = None
            return

        # Mostrar mensagens recebidas enquanto escreviamos
        novas = estado.buffer_flush(outro)
        for txt in novas:
            ui.mostrar_mensagem_chat("recebida", outro, txt, time.time(), estado.user_id)
        if novas:
            marcar_conversa_lida(estado.user_id, outro)
