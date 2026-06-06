"""Registo de todos os comandos disponíveis no cliente."""

from __future__ import annotations

from client import ui
from client.stub import StubServidor

from .auth import cmd_login, cmd_registar, cmd_rotacionar
from .chat_mode import cmd_chat
from .contacts import cmd_adicionar, cmd_ca_reset, cmd_cert, cmd_contactos, cmd_online, cmd_remover
from .groups import (
    cmd_gadicionar,
    cmd_gchat,
    cmd_gcriar,
    cmd_ginfo,
    cmd_gremover,
    cmd_grupos,
    cmd_grotacionar,
    cmd_gsair,
)
from .messages import cmd_historico, cmd_inbox, cmd_msg
from client.p2p.p2p_commands import (
    cmd_p2parrancar,
    cmd_p2pcancelar,
    cmd_p2pestado,
    cmd_p2pexportar,
    cmd_p2pimportar,
    cmd_p2pinbox,
    cmd_p2pligar,
    cmd_p2pmsg,
    cmd_p2pparar,
    cmd_p2ppendentes,
)
from .state import EstadoCliente, TipoComando


def cmd_sair(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    ui.ok("A fechar ligacao...")
    stub.fechar()
    return False


def cmd_ajuda(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    ui.cabecalho_secao("Comandos disponiveis")
    comandos = criar_comandos()
    for nome, (_, desc) in comandos.items():
        print(f"  {ui.negrito_ciano(nome):<32} {desc}")
    print()
    return True


def criar_comandos() -> dict[str, tuple[TipoComando, str]]:
    return {
        # ── Conta e sessão ───────────────────────────────────────────
        "/ajuda":      (cmd_ajuda,      "mostrar esta mensagem"),
        "/sair":       (cmd_sair,       "fechar ligacao e sair"),
        "/registar":   (cmd_registar,   "criar conta: /registar <utilizador>"),
        "/login":      (cmd_login,      "autenticar: /login <utilizador>"),
        "/rotacionar": (cmd_rotacionar, "rodar chaves do utilizador: /rotacionar"),
        # ── Contactos e mensagens (via servidor) ─────────────────────
        "/contactos":  (cmd_contactos,  "listar contactos com estado online/nao-lidas"),
        "/adicionar":  (cmd_adicionar,  "adicionar contacto: /adicionar <utilizador>"),
        "/remover":    (cmd_remover,    "remover contacto: /remover <utilizador>"),
        "/online":     (cmd_online,     "ver utilizadores online"),
        "/chat":       (cmd_chat,       "abrir conversa: /chat <utilizador|numero>"),
        "/msg":        (cmd_msg,        "mensagem rapida: /msg <dest> <texto>"),
        "/inbox":      (cmd_inbox,      "buscar mensagens offline"),
        "/historico":  (cmd_historico,  "ver historico: /historico <utilizador>"),
        "/cert":       (cmd_cert,       "certificado PKI: /cert [utilizador|ca]"),
        "/ca_reset":   (cmd_ca_reset,   "reset TOFU da CA: /ca_reset"),
        # ── Grupos ───────────────────────────────────────────────────
        "/grupos":     (cmd_grupos,     "listar grupos a que pertenco"),
        "/gcriar":     (cmd_gcriar,     "criar grupo: /gcriar <nome>"),
        "/gadicionar": (cmd_gadicionar, "adicionar membro: /gadicionar <group_id> <user>"),
        "/gremover":   (cmd_gremover,   "remover membro (admin): /gremover <group_id> <user>"),
        "/grotacionar": (cmd_grotacionar, "rodar chave do grupo (admin): /grotacionar <group_id>"),
        "/gsair":      (cmd_gsair,      "pedir saída segura: /gsair <group_id>"),
        "/ginfo":      (cmd_ginfo,      "info do grupo: /ginfo <group_id>"),
        "/gchat":      (cmd_gchat,      "chat de grupo: /gchat <group_id>"),
        # ── Modo descentralizado P2P (PGP-like) ──────────────────────
        "/p2parrancar":  (cmd_p2parrancar,  "arrancar no P2P: /p2parrancar [porto]"),
        "/p2pparar":     (cmd_p2pparar,     "parar no P2P"),
        "/p2pligar":     (cmd_p2pligar,     "registar peer: /p2pligar <user> <host> <porto>"),
        "/p2pmsg":       (cmd_p2pmsg,       "msg directa P2P: /p2pmsg <user> <texto>"),
        "/p2pinbox":     (cmd_p2pinbox,     "inbox offline + pendentes P2P"),
        "/p2pestado":    (cmd_p2pestado,    "estado do no P2P e peers conhecidos"),
        "/p2ppendentes": (cmd_p2ppendentes, "listar msgs P2P por entregar"),
        "/p2pexportar":  (cmd_p2pexportar,  "exportar cartao de identidade P2P"),
        "/p2pimportar":  (cmd_p2pimportar,  "importar chaves de peer: /p2pimportar <json|args>"),
        "/p2pcancelar":  (cmd_p2pcancelar,  "cancelar msg pendente: /p2pcancelar <peer> <id>"),
    }
