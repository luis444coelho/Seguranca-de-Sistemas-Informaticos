"""Testes da CRL (Certificate Revocation List).

Execução:
    python3 -m unittest testes.testes_crl -v
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common.crypto import gerar_par_assinatura, chave_publica_para_b64
from common.pki import emitir_certificado, emitir_crl, RevocationList
from server.ca import CA
from testes.utils import registar_grupo, correr_testes

registar_grupo("TestCRL", "CRL — emissão e verificação")
registar_grupo("TestCRLRevogacao", "CRL — revogação de certificados")


class TestCRL(unittest.TestCase):
    def setUp(self):
        self.ca_priv, self.ca_pub = gerar_par_assinatura()

    def test_crl_vazia_verifica(self):
        """CRL sem revogações é válida."""
        crl = emitir_crl(ca_priv=self.ca_priv, revoked=[])
        crl.verificar(self.ca_pub)
        self.assertEqual(crl.revoked, [])

    def test_crl_com_entradas_verifica(self):
        """CRL com entradas revogadas é válida."""
        crl = emitir_crl(
            ca_priv=self.ca_priv,
            revoked=[{"subject": "alice", "revoked_at": 1000}],
        )
        crl.verificar(self.ca_pub)
        self.assertTrue(crl.esta_revogado("alice"))
        self.assertFalse(crl.esta_revogado("bob"))

    def test_crl_adulterada_falha(self):
        """CRL com assinatura adulterada é rejeitada."""
        crl = emitir_crl(ca_priv=self.ca_priv, revoked=[])
        dados = crl.to_dict()
        dados["revoked"] = [{"subject": "injectado"}]
        adulterada = RevocationList.from_dict(dados)
        with self.assertRaises(ValueError):
            adulterada.verificar(self.ca_pub)

    def test_crl_ca_errada_falha(self):
        """CRL verificada com CA diferente é rejeitada."""
        crl = emitir_crl(ca_priv=self.ca_priv, revoked=[])
        _, outra_pub = gerar_par_assinatura()
        with self.assertRaises(ValueError):
            crl.verificar(outra_pub)

    def test_crl_serializa_e_restaura(self):
        """CRL serializada e restaurada mantém dados e verifica."""
        crl = emitir_crl(
            ca_priv=self.ca_priv,
            revoked=[{"subject": "bob", "revoked_at": 2000}],
        )
        restaurada = RevocationList.from_dict(crl.to_dict())
        restaurada.verificar(self.ca_pub)
        self.assertTrue(restaurada.esta_revogado("bob"))


class TestCRLRevogacao(unittest.TestCase):
    def test_ca_revoga_certificado(self):
        """CA.revogar() adiciona o subject à CRL."""
        with tempfile.TemporaryDirectory() as td:
            ca = CA(td)
            _, user_pub = gerar_par_assinatura()
            cert = ca.emitir("alice", chave_publica_para_b64(user_pub))
            self.assertEqual(cert.subject, "alice")

            ca.revogar("alice", motivo="comprometido")
            crl = RevocationList.from_dict(ca.crl_dict())
            crl.verificar(ca._pub)
            self.assertTrue(crl.esta_revogado("alice"))
            self.assertFalse(crl.esta_revogado("bob"))

    def test_ca_revoga_multiplos(self):
        """Revogar vários certificados acumula na CRL."""
        with tempfile.TemporaryDirectory() as td:
            ca = CA(td)
            ca.revogar("alice")
            ca.revogar("bob")
            crl = RevocationList.from_dict(ca.crl_dict())
            self.assertTrue(crl.esta_revogado("alice"))
            self.assertTrue(crl.esta_revogado("bob"))
            self.assertEqual(len(crl.revoked), 2)

    def test_crl_persiste_em_disco(self):
        """CRL é persistida e carregada correctamente ao reiniciar a CA."""
        with tempfile.TemporaryDirectory() as td:
            ca1 = CA(td)
            ca1.revogar("carol")

            ca2 = CA(td)
            crl = RevocationList.from_dict(ca2.crl_dict())
            self.assertTrue(crl.esta_revogado("carol"))


if __name__ == "__main__":
    correr_testes(__name__)
