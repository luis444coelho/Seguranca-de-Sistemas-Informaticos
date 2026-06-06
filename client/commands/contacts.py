"""
Comandos de gestão de contactos e inspecção de certificados PKI.

Responsabilidade:
- Listar, adicionar e remover contactos locais.
- Mostrar utilizadores online.
- Inspecionar certificados PKI (próprio, CA, de outro utilizador).
"""

from __future__ import annotations

import json
from pathlib import Path

from client import ui
from client.contactos import (
    adicionar_contacto,
    carregar_contactos,
    conversas_com_nao_lidas,
    remover_contacto,
)
from client.stub import StubServidor
from common.config import DIR_CLIENTE
from common.erros import ERRO_COMUNICACAO, ERRO_IDENTIDADE_INVALIDA, ERRO_RECURSO_INDISPONIVEL
from common.pki import Certificate

from .shared import (
    _ca_pub_b64,
    _limpar_id,
    _obter_chaves_utilizador,
    _obter_online,
    _password_do_estado,
    _verificar_autenticado,
)
from .state import EstadoCliente


def cmd_contactos(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    _verificar_autenticado(estado)
    password = _password_do_estado(estado)
    contactos = carregar_contactos(estado.user_id, password=password)
    nao_lidas = conversas_com_nao_lidas(
        estado.user_id,
        password=password,
    )
    online = _obter_online(stub)
    ui.mostrar_contactos(contactos, nao_lidas, online)
    return True


def cmd_adicionar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) != 1:
        ui.erro_ui("Uso: /adicionar <utilizador>")
        return True
    _verificar_autenticado(estado)

    outro = args[0]
    if outro == estado.user_id:
        ui.erro_ui("Nao podes adicionar-te a ti mesmo.")
        return True

    try:
        _obter_chaves_utilizador(estado, stub, outro)
    except ValueError:
        ui.erro_ui(ERRO_IDENTIDADE_INVALIDA)
        return True
    except Exception:
        ui.erro_ui(ERRO_RECURSO_INDISPONIVEL)
        return True

    if adicionar_contacto(estado.user_id, outro, password=_password_do_estado(estado)):
        ui.ok(f"'{outro}' adicionado aos contactos.")
    else:
        ui.aviso(f"'{outro}' ja esta nos teus contactos.")
    return True


def cmd_remover(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) != 1:
        ui.erro_ui("Uso: /remover <utilizador>")
        return True
    _verificar_autenticado(estado)

    outro = args[0]
    if remover_contacto(estado.user_id, outro, password=_password_do_estado(estado)):
        ui.ok(f"'{outro}' removido dos contactos.")
    else:
        ui.aviso(f"'{outro}' nao esta nos teus contactos.")
    return True


def cmd_online(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    _verificar_autenticado(estado)
    utilizadores = _obter_online(stub)
    ui.cabecalho_secao("Utilizadores online")
    if not utilizadores:
        ui.info("Ninguem online de momento.")
    else:
        for u in utilizadores:
            marcador = (
                ui.negrito_verde("●") + " " + ui.negrito(u)
                if u == estado.user_id
                else ui.verde("●") + " " + u
            )
            print(f"  {marcador}")
    print()
    return True


def cmd_cert(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) == 0:
        return _cert_proprio(estado)
    if args[0] == "ca":
        return _cert_ca()
    return _cert_outro(estado, stub, args[0])


def cmd_ca_reset(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    _ = estado, stub
    path = Path(DIR_CLIENTE) / "ca_pub.b64"
    if not path.exists():
        ui.aviso("Chave da CA nao fixada ainda.")
        return True
    confirm = input("Confirmar reset da CA (escreve SIM): ").strip()
    if confirm != "SIM":
        ui.aviso("Operacao cancelada.")
        return True
    try:
        path.unlink()
        ui.ok("Chave da CA removida. Sera fixada de novo na proxima ligacao.")
    except OSError:
        ui.erro_ui("Falha ao remover a chave da CA.")
    return True


# ── Helpers privados ──────────────────────────────────────────────────────────


def _cert_proprio(estado: EstadoCliente) -> bool:
    if not estado.user_id:
        ui.erro_ui("Nao esta autenticado.")
        return True
    uid = _limpar_id(estado.user_id)
    caminho = Path(DIR_CLIENTE) / f"{uid}.cert.json"
    if not caminho.exists():
        ui.aviso("Certificado local nao encontrado. Tenta /registar.")
        return True
    cert_dict = json.loads(caminho.read_text(encoding="utf-8"))
    try:
        import datetime
        cert = Certificate.from_dict(cert_dict)
        ui.cabecalho_secao("O teu certificado PKI")
        ui.info(f"Sujeito  : {ui.negrito(cert.subject)}")
        ui.info(f"Emissor  : {cert.issuer}")
        ui.info(f"Emitido  : {datetime.datetime.utcfromtimestamp(cert.issued_at).isoformat()}Z")
        ui.info(f"Expira   : {datetime.datetime.utcfromtimestamp(cert.expires_at).isoformat()}Z")
        ui.info(f"sign_pub : {cert.sign_pub[:40]}...")
        ui.info(f"dh_pub   : {(cert.dh_pub or 'N/A')[:40]}...")
        print()
    except ValueError:
        ui.erro_ui(ERRO_IDENTIDADE_INVALIDA)
    return True


def _cert_ca() -> bool:
    ca_pub = _ca_pub_b64()
    if ca_pub:
        ui.cabecalho_secao("Chave publica da CA")
        ui.info(ca_pub)
        print()
    else:
        ui.aviso("Chave da CA nao fixada ainda.")
    return True


def _cert_outro(estado: EstadoCliente, stub: StubServidor, outro: str) -> bool:
    try:
        _obter_chaves_utilizador(estado, stub, outro)
        ui.ok(f"Certificado de '{outro}' verificado com sucesso pela CA.")
    except ValueError:
        ui.erro_ui(ERRO_IDENTIDADE_INVALIDA)
    except ConnectionError:
        ui.erro_ui(ERRO_COMUNICACAO)
    return True
