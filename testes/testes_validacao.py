"""Testes de validação de user_id e password.

Execução:
    python3 -m unittest testes.testes_validacao -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common.config import LIMITE_USER_ID, MIN_PASSWORD_LEN, LIMITE_PASSWORD
from common.limites import validar_user_id, validar_password_basica
from testes.utils import registar_grupo, correr_testes

registar_grupo("TestValidacaoUserId", "Validação de user_id")
registar_grupo("TestValidacaoPassword", "Validação de password")


class TestValidacaoUserId(unittest.TestCase):
    def test_user_id_valido(self):
        """IDs alfanuméricos com _ . - são aceites."""
        for uid in ("alice", "bob_123", "user.name", "A-B"):
            self.assertIsNone(validar_user_id(uid), msg=uid)

    def test_user_id_vazio_rejeitado(self):
        self.assertIsNotNone(validar_user_id(""))
        self.assertIsNotNone(validar_user_id("   "))

    def test_user_id_demasiado_longo(self):
        self.assertIsNotNone(validar_user_id("a" * (LIMITE_USER_ID + 1)))

    def test_user_id_no_limite_aceite(self):
        self.assertIsNone(validar_user_id("a" * LIMITE_USER_ID))

    def test_user_id_caracteres_invalidos(self):
        for uid in ("al ice", "bob@mail", "user/name", "a\x00b", "olá"):
            self.assertIsNotNone(validar_user_id(uid), msg=uid)

    def test_user_id_tipo_invalido(self):
        self.assertIsNotNone(validar_user_id(None))  # type: ignore[arg-type]
        self.assertIsNotNone(validar_user_id(123))  # type: ignore[arg-type]


class TestValidacaoPassword(unittest.TestCase):
    def test_password_valida(self):
        """Password com letras e dígitos e comprimento suficiente é aceite."""
        self.assertIsNone(validar_password_basica("abc12345"))
        self.assertIsNone(validar_password_basica("Segredo1"))

    def test_password_curta_rejeitada(self):
        self.assertIsNotNone(validar_password_basica("ab1"))
        self.assertIsNotNone(validar_password_basica("a" * (MIN_PASSWORD_LEN - 2) + "1"))

    def test_password_no_limite_minimo_aceite(self):
        pw = "a" * (MIN_PASSWORD_LEN - 1) + "1"
        self.assertIsNone(validar_password_basica(pw))

    def test_password_demasiado_longa(self):
        self.assertIsNotNone(validar_password_basica("a1" * (LIMITE_PASSWORD + 1)))

    def test_password_so_digitos_rejeitada(self):
        self.assertIsNotNone(validar_password_basica("12345678"))

    def test_password_so_letras_rejeitada(self):
        self.assertIsNotNone(validar_password_basica("abcdefgh"))

    def test_password_tipo_invalido(self):
        self.assertIsNotNone(validar_password_basica(None))  # type: ignore[arg-type]
        self.assertIsNotNone(validar_password_basica(12345678))  # type: ignore[arg-type]


if __name__ == "__main__":
    correr_testes(__name__)
