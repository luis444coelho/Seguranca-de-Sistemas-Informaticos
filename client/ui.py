"""
Interface de terminal (TUI) para o chat.

Usa apenas ANSI escape codes — sem dependências externas.
Compatível com qualquer terminal moderno (Linux, macOS, Windows 10+).
"""

from __future__ import annotations

import os
import shutil
from typing import Any

# ---------------------------------------------------------------------------
# ANSI codes
# ---------------------------------------------------------------------------

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
ITALIC = "\033[3m"

# Cores de texto (foreground)
PRETO     = "\033[30m"
VERMELHO  = "\033[31m"
VERDE     = "\033[32m"
AMARELO   = "\033[33m"
AZUL      = "\033[34m"
MAGENTA   = "\033[35m"
CIANO     = "\033[36m"
BRANCO    = "\033[37m"
CINZENTO  = "\033[90m"

# Cores de fundo
BG_AZUL_ESCURO = "\033[44m"
BG_CINZENTO    = "\033[100m"

# Movimento de cursor
CURSOR_CIMA    = "\033[A"
APAGAR_LINHA   = "\033[2K"
CURSOR_INICIO  = "\r"


def largura_terminal() -> int:
    """Devolve a largura actual do terminal em colunas."""
    return shutil.get_terminal_size((80, 24)).columns


def limpar_ecra() -> None:
    """Limpa o ecrã do terminal."""
    os.system("cls" if os.name == "nt" else "clear")


def _cor(texto: str, *codigos: str) -> str:
    return "".join(codigos) + texto + RESET


def negrito(t: str) -> str:       return _cor(t, BOLD)
def verde(t: str) -> str:         return _cor(t, VERDE)
def vermelho(t: str) -> str:      return _cor(t, VERMELHO)
def amarelo(t: str) -> str:       return _cor(t, AMARELO)
def azul(t: str) -> str:          return _cor(t, AZUL)
def cinzento(t: str) -> str:      return _cor(t, CINZENTO)
def magenta(t: str) -> str:       return _cor(t, MAGENTA)
def negrito_verde(t: str) -> str: return _cor(t, BOLD, VERDE)
def negrito_ciano(t: str) -> str: return _cor(t, BOLD, CIANO)


# ---------------------------------------------------------------------------
# Componentes visuais
# ---------------------------------------------------------------------------

def cabecalho_app() -> None:
    """Cabeçalho principal da aplicação."""
    w = largura_terminal()
    limpar_ecra()
    print(_cor("█" * w, AZUL))
    titulo = "  🔒 Chat Seguro E2EE"
    subtitulo = "  cifrado de ponta a ponta · Ed25519 + X25519 + AES-256-GCM"
    print(_cor(titulo.ljust(w), BOLD, AZUL))
    print(_cor(subtitulo.ljust(w), DIM, AZUL))
    print(_cor("█" * w, AZUL))
    print()


def cabecalho_secao(titulo: str) -> None:
    w = largura_terminal()
    print()
    print(negrito_ciano(f"  ┌─ {titulo} ").ljust(w))
    print(cinzento("  " + "─" * (w - 4)))


def imprimir_estado_login(user_id: str) -> None:
    w = largura_terminal()
    estado = f"  Sessão: {negrito_verde(user_id)}  │  /ajuda para comandos  │  /sair para fechar"
    print(cinzento("─" * w))
    print(estado)
    print(cinzento("─" * w))


# ---------------------------------------------------------------------------
# Lista de contactos
# ---------------------------------------------------------------------------

def mostrar_contactos(
    contactos: list[str],
    nao_lidas: dict[str, int],
    online: list[str] | None = None,
) -> None:
    """Apresenta a lista de contactos em formato de lista numerada."""
    cabecalho_secao("Contactos")

    if not contactos:
        print(cinzento("  (nenhum contacto ainda — usa /adicionar <utilizador>)"))
        print()
        return

    online_set = set(online or [])

    for i, c in enumerate(contactos, 1):
        badge_online = negrito_verde("●") if c in online_set else cinzento("○")
        nao_lida_str = ""
        if c in nao_lidas:
            n = nao_lidas[c]
            nao_lida_str = f"  {_cor(f' {n} ', BOLD, VERMELHO, BG_CINZENTO)}"

        numero = cinzento(f"  {i:>2}.")
        nome   = negrito(c) if c in online_set else c
        print(f"{numero} {badge_online} {nome}{nao_lida_str}")

    print()
    print(cinzento("  /chat <nome|número>  para abrir conversa"))
    print(cinzento("  /adicionar <nome>    para adicionar contacto"))
    print()


# ---------------------------------------------------------------------------
# Janela de chat
# ---------------------------------------------------------------------------

_LARGURA_BALAO = 52   # largura máxima do balão de mensagem


def _formatar_hora(ts: float) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M")


def _quebrar_linhas(texto: str, largura: int) -> list[str]:
    """Quebra texto em linhas de no máximo `largura` caracteres."""
    palavras = texto.split()
    linhas: list[str] = []
    atual = ""
    for p in palavras:
        if not atual:
            atual = p
        elif len(atual) + 1 + len(p) <= largura:
            atual += " " + p
        else:
            linhas.append(atual)
            atual = p
    if atual:
        linhas.append(atual)
    return linhas or [""]


def cabecalho_chat(outro: str, online: bool = False) -> None:
    """Barra de título da janela de chat."""
    w = largura_terminal()
    limpar_ecra()
    estado = negrito_verde("● online") if online else cinzento("○ offline")
    titulo = f"  💬 {negrito(outro)}  {estado}"
    print(_cor("▓" * w, CIANO))
    print(titulo)
    print(_cor("▓" * w, CIANO))
    print(cinzento("  /voltar para sair · /limpar para limpar · mensagem e Enter para enviar"))
    print(cinzento("─" * w))


def mostrar_mensagem_chat(
    direcao: str,   # "enviada" | "recebida"
    outro: str,
    texto: str,
    timestamp: float,
    meu_id: str,
    largura: int | None = None,
) -> None:
    """Imprime uma mensagem no estilo de balão (enviada à direita, recebida à esquerda)."""
    w = largura or largura_terminal()
    hora = _formatar_hora(timestamp)
    linhas = _quebrar_linhas(texto, _LARGURA_BALAO)

    if direcao == "enviada":
        # Balão à direita, fundo azul escuro
        for linha in linhas:
            conteudo = f" {linha} "
            pad = w - len(conteudo) - 2
            print(" " * max(0, pad) + _cor(conteudo, BOLD, AZUL) + "  ")
        hora_str = f"{'Eu':>8}  {hora} ✓"
        print(cinzento(hora_str.rjust(w)))
    else:
        # Balão à esquerda, fundo cinzento
        for linha in linhas:
            conteudo = f" {linha} "
            print("  " + _cor(conteudo, CIANO) + "")
        hora_str = f"  {outro}  {hora}"
        print(cinzento(hora_str))

    print()


def mostrar_historico_chat(
    historico: list[Any],
    outro: str,
    meu_id: str,
    max_msgs: int = 20,
) -> None:
    """Mostra as últimas `max_msgs` mensagens do histórico."""
    w = largura_terminal()
    recentes = historico[-max_msgs:]

    if not recentes:
        print()
        print(cinzento("  (sem mensagens — começa a conversa!)"))
        print()
        return

    # Separador de histórico antigo
    if len(historico) > max_msgs:
        omitidas = len(historico) - max_msgs
        print(cinzento(f"  ···  {omitidas} mensagens anteriores  ···"))
        print()

    for msg in recentes:
        mostrar_mensagem_chat(
            direcao=msg.direcao,
            outro=outro,
            texto=msg.texto,
            timestamp=msg.timestamp,
            meu_id=meu_id,
            largura=w,
        )


def prompt_chat(outro: str) -> str:
    """Prompt de input dentro do chat."""
    w = largura_terminal()
    print(cinzento("─" * w))
    try:
        return input(f"  {negrito('Eu')} → ").strip()
    except (EOFError, KeyboardInterrupt):
        return "/voltar"


# ---------------------------------------------------------------------------
# Mensagens de sistema / notificações
# ---------------------------------------------------------------------------

def notificar_push(remetente: str, texto: str) -> None:
    """Notificação de mensagem recebida fora do chat (no ecrã principal)."""
    print(f"\n  {_cor('⬤', VERDE)} {negrito(remetente)}: {texto}")
    print(f"  {cinzento('/chat ' + remetente + ' para responder')}")
    print("> ", end="", flush=True)


def ok(msg: str) -> None:
    print(f"  {verde('✓')} {msg}")


def aviso(msg: str) -> None:
    print(f"  {amarelo('⚠')}  {msg}")


def erro_ui(msg: str) -> None:
    print(f"  {vermelho('✗')} {msg}")


def erro_publico(msg: str | None, fallback: str) -> None:
    """Mostra erro apenas se for mensagem pública conhecida."""
    if isinstance(msg, str) and msg in _ERROS_PUBLICOS:
        erro_ui(msg)
    else:
        erro_ui(fallback)


def info(msg: str) -> None:
    print(f"  {cinzento('·')} {msg}")


def prompt_principal() -> None:
    """Imprime o prompt de input principal (> )."""
    print("> ", end="", flush=True)


from common import erros as _erros_publicos

_ERROS_PUBLICOS = {
    _erros_publicos.ERRO_PEDIDO_INVALIDO,
    _erros_publicos.ERRO_AUTENTICACAO_NECESSARIA,
    _erros_publicos.ERRO_CREDENCIAIS_INVALIDAS,
    _erros_publicos.ERRO_REGISTO_REJEITADO,
    _erros_publicos.ERRO_RECURSO_INDISPONIVEL,
    _erros_publicos.ERRO_OPERACAO_NAO_PERMITIDA,
    _erros_publicos.ERRO_MENSAGEM_INVALIDA,
    _erros_publicos.ERRO_IDENTIDADE_INVALIDA,
    _erros_publicos.ERRO_COMUNICACAO,
    _erros_publicos.ERRO_PROCESSAMENTO_MENSAGEM,
}
