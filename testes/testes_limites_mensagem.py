"""
Execução:
    python3 -m unittest testes.testes_limites_mensagem -v
    python3 testes/testes_limites_mensagem.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common.config import LIMITE_BYTES_ENVELOPE_DIRETO, LIMITE_BYTES_MSG_GRUPO
from common.limites import (
    tamanho_json_bytes,
    validar_envelope_direto,
    validar_msg_grupo,
    validar_texto_comando,
)
from testes.utils import correr_testes, registar_grupo

registar_grupo("TestLimitesMensagem", "Limites de tamanho por comando")


class TestLimitesMensagem(unittest.TestCase):
    def test_texto_direto_no_limite_e_aceite(self):
        validar_texto_comando("/msg", "a" * 2000)

    def test_texto_direto_acima_do_limite_falha(self):
        with self.assertRaises(ValueError):
            validar_texto_comando("/msg", "a" * 2001)

    def test_texto_grupo_acima_do_limite_falha(self):
        with self.assertRaises(ValueError):
            validar_texto_comando("/gchat", "a" * 4001)

    def test_envelope_direto_grande_demais_falha(self):
        base = {"v": 1, "sender": "alice", "receiver": "bob", "ct": "a"}
        excesso = LIMITE_BYTES_ENVELOPE_DIRETO - tamanho_json_bytes(base) + len(base["ct"]) + 1
        base["ct"] = "a" * excesso
        self.assertGreater(tamanho_json_bytes(base), LIMITE_BYTES_ENVELOPE_DIRETO)
        with self.assertRaises(ValueError):
            validar_envelope_direto(base)

    def test_msg_grupo_grande_demais_falha(self):
        base = {"group_id": "g1", "sender": "alice", "ct": "a"}
        excesso = LIMITE_BYTES_MSG_GRUPO - tamanho_json_bytes(base) + len(base["ct"]) + 1
        base["ct"] = "a" * excesso
        self.assertGreater(tamanho_json_bytes(base), LIMITE_BYTES_MSG_GRUPO)
        with self.assertRaises(ValueError):
            validar_msg_grupo(base)


if __name__ == "__main__":
    correr_testes(__name__)