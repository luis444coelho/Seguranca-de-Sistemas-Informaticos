"""
Execução:
    python3 -m unittest testes.testes_registo_cliente -v
    python3 testes/testes_registo_cliente.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from testes.utils import correr_testes, registar_grupo
from client.commands import auth
from client.commands import shared as shared_commands
from client.commands.state import EstadoCliente
from common.crypto import chave_publica_para_b64, gerar_par_assinatura
from common.pki import emitir_certificado

registar_grupo("TestRegistoCliente", "Registo cliente e keystore")


class StubRejeita:
    def __init__(self):
        self.chamadas = 0

    def registar(self, utilizador, password, chave_assinatura, chave_dh):
        self.chamadas += 1
        return {"tipo": "erro", "msg": "Password invalida"}


class StubFalhaSeChamado:
    def __init__(self):
        self.chamadas = 0

    def registar(self, utilizador, password, chave_assinatura, chave_dh):
        self.chamadas += 1
        raise AssertionError("registar nao devia ser chamado")


class StubOK:
    def __init__(self):
        self.ca_priv, self.ca_pub = gerar_par_assinatura()

    def registar(self, utilizador, password, chave_assinatura, chave_dh):
        cert = emitir_certificado(
            ca_priv=self.ca_priv,
            subject=utilizador,
            sign_pub=chave_assinatura,
            dh_pub=chave_dh,
        )
        return {
            "tipo": "ok",
            "certificado": cert.to_dict(),
            "ca_pub": chave_publica_para_b64(self.ca_pub),
        }


class TestRegistoCliente(unittest.TestCase):
    def test_registo_rejeitado_nao_grava_keystore(self):
        with tempfile.TemporaryDirectory() as td:
            stub = StubRejeita()
            with patch.object(shared_commands, "DIR_CLIENTE", td), patch.object(
                auth, "DIR_CLIENTE", td
            ), patch.object(auth, "getpass", return_value="segredo123"):
                auth.cmd_registar(EstadoCliente(), stub, ["alice"])

            self.assertEqual(stub.chamadas, 1)
            self.assertFalse((Path(td) / "alice.keystore.json").exists())

    def test_registo_nao_sobrescreve_keystore_existente(self):
        with tempfile.TemporaryDirectory() as td:
            caminho = Path(td) / "alice.keystore.json"
            caminho.write_text("sentinela", encoding="utf-8")
            stub = StubFalhaSeChamado()

            with patch.object(shared_commands, "DIR_CLIENTE", td), patch.object(
                auth, "DIR_CLIENTE", td
            ), patch.object(auth, "getpass", return_value="segredo123"):
                auth.cmd_registar(EstadoCliente(), stub, ["alice"])

            self.assertEqual(stub.chamadas, 0)
            self.assertEqual(caminho.read_text(encoding="utf-8"), "sentinela")

    def test_registo_ok_grava_keystore_apos_certificado_valido(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.object(shared_commands, "DIR_CLIENTE", td), patch.object(
                auth, "DIR_CLIENTE", td
            ), patch.object(auth, "getpass", return_value="segredo123"):
                auth.cmd_registar(EstadoCliente(), StubOK(), ["alice"])

            self.assertTrue((Path(td) / "alice.keystore.json").exists())
            self.assertTrue((Path(td) / "alice.cert.json").exists())


if __name__ == "__main__":
    correr_testes(__name__)
