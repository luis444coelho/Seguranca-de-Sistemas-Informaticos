"""
Comandos de autenticação: /registar e /login.

Responsabilidade exclusiva:
- Criar conta no servidor e gravar keystore local.
- Autenticar localmente (keystore) e no servidor.
- Nunca gravar keystore se o servidor rejeitar ou o certificado PKI for inválido.
"""

from __future__ import annotations

import json
from getpass import getpass
from pathlib import Path

from client import ui
from client.contactos import conversas_com_nao_lidas
from client.keystore import (
    carregar_encrypted,
    guardar_encrypted,
    inicializar_novo_utilizador,
    materializar_chaves_privadas,
)
from client.stub import StubServidor
from common.config import DIR_CLIENTE
from common.crypto import b64_para_pub_ed25519
from common.erros import ERRO_COMUNICACAO, ERRO_IDENTIDADE_INVALIDA
from common.limites import validar_password_basica, validar_user_id
from common.pki import Certificate, RevocationList

from .shared import _limpar_id, caminho_keystore
from .state import EstadoCliente


def cmd_registar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) != 1:
        ui.erro_ui("Uso: /registar <utilizador>")
        return True

    user_id = args[0]
    motivo_user = validar_user_id(user_id)
    if motivo_user is not None:
        ui.erro_ui(motivo_user)
        return True
    password = getpass("  Password: ")
    motivo_pw = validar_password_basica(password)
    if motivo_pw is not None:
        ui.erro_ui(motivo_pw)
        return True

    ks_path = Path(caminho_keystore(user_id))
    if ks_path.exists():
        ui.erro_ui(
            "Ja existe um keystore local para esse utilizador. "
            "Registo abortado para nao sobrescrever chaves privadas."
        )
        return True

    chaves = inicializar_novo_utilizador(user_id)
    resposta = stub.registar(user_id, password, chaves.sign_pub_b64, chaves.dh_pub_b64)

    if resposta.get("tipo") == "ok":
        cert_dict = resposta.get("certificado")
        ca_pub_b64 = resposta.get("ca_pub")
        crl_dict = resposta.get("crl")
        if not isinstance(cert_dict, dict) or not isinstance(ca_pub_b64, str):
            ui.erro_ui("Servidor devolveu dados de identidade invalidos; keystore local nao gravado.")
            return True
        try:
            ca_pub = b64_para_pub_ed25519(ca_pub_b64)
            cert = Certificate.from_dict(cert_dict)
            cert.verificar(ca_pub)
            if isinstance(crl_dict, dict):
                crl = RevocationList.from_dict(crl_dict)
                crl.verificar(ca_pub)
                if crl.esta_revogado_cert(cert):
                    raise ValueError("Certificado revogado")
        except ValueError:
            ui.erro_ui("Falha na validacao da identidade do servidor; keystore local nao gravado.")
            return True

        guardar_encrypted(str(ks_path), chaves, password=password)
        cert_path = Path(DIR_CLIENTE) / f"{_limpar_id(user_id)}.cert.json"
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        cert_path.write_text(
            json.dumps(cert_dict, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        ui.ok("Certificado PKI emitido e guardado.")
        ui.ok(f"Registo bem sucedido! Usa /login {user_id} para entrar.")
    else:
        msg = resposta.get("msg")
        if not isinstance(msg, str):
            msg = "Operacao falhou."
        ui.erro_ui(msg)
    return True


def cmd_login(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) != 1:
        ui.erro_ui("Uso: /login <utilizador>")
        return True

    user_id = args[0]
    motivo_user = validar_user_id(user_id)
    if motivo_user is not None:
        ui.erro_ui(motivo_user)
        return True
    password = getpass("  Password: ")
    motivo_pw = validar_password_basica(password)
    if motivo_pw is not None:
        ui.erro_ui(motivo_pw)
        return True

    try:
        chaves = carregar_encrypted(caminho_keystore(user_id), password=password)
    except FileNotFoundError:
        ui.erro_ui(f"Keystore nao encontrado para '{user_id}'. Usa /registar primeiro.")
        return True
    except ValueError:
        ui.erro_ui(ERRO_IDENTIDADE_INVALIDA)
        return True

    priv = materializar_chaves_privadas(chaves)

    # Modo offline/P2P: autenticação local via keystore, sem servidor.
    if not stub.ligado:
        estado.user_id = user_id
        estado.chaves = chaves
        estado.priv = priv
        estado._password_cache = password  # type: ignore[attr-defined]
        estado.carregar_replay_persistido(user_id)
        ui.ok(f"Bem-vindo, {ui.negrito(user_id)}! (modo offline/P2P)")
        _mostrar_nao_lidas(user_id, password)
        return True

    resposta = stub.login(user_id, password)

    if resposta.get("tipo") == "ok":
        estado.user_id = user_id
        estado.chaves = chaves
        estado.priv = priv
        estado._password_cache = password  # type: ignore[attr-defined]
        estado.carregar_replay_persistido(user_id)
        ui.ok(f"Bem-vindo, {ui.negrito(user_id)}!")
        _mostrar_nao_lidas(user_id, password)
    else:
        msg = resposta.get("msg")
        if not isinstance(msg, str):
            msg = "Operacao falhou."
        ui.erro_ui(msg)
    return True


def cmd_rotacionar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Roda as chaves do utilizador e pede novo certificado ao servidor."""
    if args:
        ui.erro_ui("Uso: /rotacionar")
        return True
    if not estado.user_id or not estado.chaves or not estado.priv:
        ui.erro_ui("Nao esta autenticado.")
        return True
    if not stub.ligado:
        ui.erro_ui("Rotacao de chaves requer ligacao ao servidor.")
        return True

    password = getattr(estado, "_password_cache", None)
    if not isinstance(password, str) or not password:
        password = getpass("  Password: ")

    try:
        carregar_encrypted(caminho_keystore(estado.user_id), password=password)
    except Exception:
        ui.erro_ui("Password invalida para regravar o keystore.")
        return True

    novas = inicializar_novo_utilizador(estado.user_id)
    resposta = stub.rotacionar_chaves(novas.sign_pub_b64, novas.dh_pub_b64)
    if resposta.get("tipo") != "ok":
        msg = resposta.get("msg")
        if not isinstance(msg, str):
            msg = "Operacao falhou."
        ui.erro_ui(msg)
        return True

    cert_dict = resposta.get("certificado")
    ca_pub_b64 = resposta.get("ca_pub")
    crl_dict = resposta.get("crl")
    if not isinstance(cert_dict, dict) or not isinstance(ca_pub_b64, str):
        ui.erro_ui("Servidor devolveu dados de identidade invalidos.")
        return True

    try:
        ca_pub = b64_para_pub_ed25519(ca_pub_b64)
        cert = Certificate.from_dict(cert_dict)
        cert.verificar(ca_pub)
        if isinstance(crl_dict, dict):
            crl = RevocationList.from_dict(crl_dict)
            crl.verificar(ca_pub)
            if crl.esta_revogado_cert(cert):
                raise ValueError("Certificado revogado")
    except ValueError:
        ui.erro_ui("Falha na validacao do novo certificado.")
        return True

    ks_path = Path(caminho_keystore(estado.user_id))
    guardar_encrypted(str(ks_path), novas, password=password)
    cert_path = Path(DIR_CLIENTE) / f"{_limpar_id(estado.user_id)}.cert.json"
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_text(
        json.dumps(cert_dict, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    estado.chaves = novas
    estado.priv = materializar_chaves_privadas(novas)
    estado._password_cache = password  # type: ignore[attr-defined]
    ui.ok("Chaves rodadas e certificado atualizado.")
    return True


def _mostrar_nao_lidas(user_id: str, password: str) -> None:
    nao_lidas = conversas_com_nao_lidas(user_id, password=password)
    if nao_lidas:
        total = sum(nao_lidas.values())
        convs = ", ".join(f"{k}({v})" for k, v in nao_lidas.items())
        ui.aviso(f"{total} mensagens nao lidas: {convs}")
