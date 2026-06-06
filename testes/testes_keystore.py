"""
Execução:
    python3 -m unittest testes.testes_keystore -v
    python3 testes/testes_keystore.py
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import tempfile
import unittest
from pathlib import Path

from testes.utils import registar_grupo, correr_testes
from client.keystore import (
    inicializar_novo_utilizador,
    guardar_encrypted,
    carregar_encrypted,
    materializar_chaves_privadas,
)

registar_grupo("TestKeystore", "Keystore cifrado")


class TestKeystore(unittest.TestCase):

    def test_guardar_carregar_roundtrip(self):
        """Guardar e carregar devolve as mesmas chaves."""
        with tempfile.TemporaryDirectory() as td:
            caminho = str(Path(td) / "alice.keys")
            chaves = inicializar_novo_utilizador("alice")
            guardar_encrypted(caminho, chaves, password="pw")
            carregadas = carregar_encrypted(caminho, password="pw")

            self.assertEqual(carregadas.user_id,       chaves.user_id)
            self.assertEqual(carregadas.sign_priv_b64, chaves.sign_priv_b64)
            self.assertEqual(carregadas.dh_priv_b64,   chaves.dh_priv_b64)
            self.assertEqual(carregadas.sign_pub_b64,  chaves.sign_pub_b64)
            self.assertEqual(carregadas.dh_pub_b64,    chaves.dh_pub_b64)

            materializadas = materializar_chaves_privadas(carregadas)
            self.assertIn("sign_priv", materializadas)
            self.assertIn("dh_priv",   materializadas)

    def test_password_errada_falha(self):
        """Password errada deve falhar a decifração."""
        with tempfile.TemporaryDirectory() as td:
            caminho = str(Path(td) / "alice.keys")
            chaves = inicializar_novo_utilizador("alice")
            guardar_encrypted(caminho, chaves, password="pw")

            with self.assertRaises(Exception):
                carregar_encrypted(caminho, password="pw_errada")


if __name__ == "__main__":
    correr_testes(__name__)