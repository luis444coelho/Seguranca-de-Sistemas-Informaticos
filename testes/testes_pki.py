"""
Execução:
    python3 -m unittest testes.testes_pki -v
    python3 testes/testes_pki.py
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from testes.utils import registar_grupo, correr_testes
from common.crypto import gerar_par_assinatura, chave_publica_para_b64
from common.pki import Certificate, emitir_certificado

registar_grupo("TestPKI", "PKI e certificados negativos")


class TestPKI(unittest.TestCase):
    def setUp(self):
        self.ca_priv, self.ca_pub = gerar_par_assinatura()
        self.outra_ca_priv, self.outra_ca_pub = gerar_par_assinatura()
        self.user_priv, self.user_pub = gerar_par_assinatura()
        self.user_pub_b64 = chave_publica_para_b64(self.user_pub)

    def test_certificado_valido_verifica(self):
        cert = emitir_certificado(
            ca_priv=self.ca_priv,
            subject="alice",
            sign_pub=self.user_pub_b64,
            dh_pub=None,
        )
        cert.verificar(self.ca_pub)
        self.assertEqual(cert.subject, "alice")

    def test_certificado_adulterado_falha(self):
        cert = emitir_certificado(
            ca_priv=self.ca_priv,
            subject="alice",
            sign_pub=self.user_pub_b64,
            dh_pub=None,
        )
        dados = cert.to_dict()
        dados["subject"] = "mallory"
        adulterado = Certificate.from_dict(dados)

        with self.assertRaises(ValueError):
            adulterado.verificar(self.ca_pub)

    def test_ca_trocada_falha(self):
        cert = emitir_certificado(
            ca_priv=self.ca_priv,
            subject="alice",
            sign_pub=self.user_pub_b64,
            dh_pub=None,
        )

        with self.assertRaises(ValueError):
            cert.verificar(self.outra_ca_pub)

    def test_certificado_expirado_falha(self):
        cert = emitir_certificado(
            ca_priv=self.ca_priv,
            subject="alice",
            sign_pub=self.user_pub_b64,
            dh_pub=None,
            validade=-1,
        )
        time.sleep(0.01)

        with self.assertRaises(ValueError):
            cert.verificar(self.ca_pub)


if __name__ == "__main__":
    correr_testes(__name__)
