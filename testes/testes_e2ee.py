"""
Execução:
    python3 -m unittest testes.testes_e2ee -v
    python3 testes/testes_e2ee.py
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest

from testes.utils import registar_grupo, correr_testes
from common.crypto import gerar_par_assinatura, gerar_par_diffie_hellman
from common.e2ee import criar_envelope, abrir_envelope

registar_grupo("TestE2EE", "E2EE envelope")


class TestE2EE(unittest.TestCase):

    def setUp(self):
        self.alice_sign_priv, self.alice_sign_pub = gerar_par_assinatura()
        self.bob_dh_priv, self.bob_dh_pub = gerar_par_diffie_hellman()

    def test_roundtrip(self):
        """criar_envelope -> abrir_envelope devolve o plaintext original."""
        plaintext = {"msg": "ola", "n": 1}
        envelope = criar_envelope(
            sender_id="alice",
            receiver_id="bob",
            sender_sign_priv=self.alice_sign_priv,
            receiver_dh_pub=self.bob_dh_pub,
            plaintext=plaintext,
        )
        aberto = abrir_envelope(
            envelope=envelope,
            receiver_dh_priv=self.bob_dh_priv,
            sender_sign_pub=self.alice_sign_pub,
            expected_sender="alice",
            expected_receiver="bob",
        )
        self.assertEqual(aberto, plaintext)

    def test_binding_sender_receiver_esperado(self):
        """Envelope válido é rejeitado se o contexto externo não corresponder."""
        envelope = criar_envelope(
            sender_id="alice",
            receiver_id="bob",
            sender_sign_priv=self.alice_sign_priv,
            receiver_dh_pub=self.bob_dh_pub,
            plaintext={"msg": "ola"},
        )

        with self.assertRaises(ValueError):
            abrir_envelope(
                envelope=envelope,
                receiver_dh_priv=self.bob_dh_priv,
                sender_sign_pub=self.alice_sign_pub,
                expected_sender="mallory",
                expected_receiver="bob",
            )

        with self.assertRaises(ValueError):
            abrir_envelope(
                envelope=envelope,
                receiver_dh_priv=self.bob_dh_priv,
                sender_sign_pub=self.alice_sign_pub,
                expected_sender="alice",
                expected_receiver="carol",
            )

    def test_assinatura_invalida(self):
        """Alterar 1 byte do ct quebra a assinatura."""
        plaintext = {"msg": "ola"}
        envelope = criar_envelope(
            sender_id="alice",
            receiver_id="bob",
            sender_sign_priv=self.alice_sign_priv,
            receiver_dh_pub=self.bob_dh_pub,
            plaintext=plaintext,
        )
        # adulterar ct (mantendo base64 válida)
        import base64

        ct = base64.b64decode(envelope["ct"].encode("utf-8"))
        ct2 = bytes([ct[0] ^ 0x01]) + ct[1:]
        envelope["ct"] = base64.b64encode(ct2).decode("utf-8")

        with self.assertRaises(ValueError):
            abrir_envelope(
                envelope=envelope,
                receiver_dh_priv=self.bob_dh_priv,
                sender_sign_pub=self.alice_sign_pub,
            )


if __name__ == "__main__":
    correr_testes(__name__)
