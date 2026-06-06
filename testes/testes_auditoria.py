"""Testes do módulo de auditoria (HistoricoEventos).

Execução:
    python3 -m unittest testes.testes_auditoria -v
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from server.historico import HistoricoEventos
from testes.utils import registar_grupo, correr_testes

registar_grupo("TestAuditoriaRegisto", "Auditoria — registo de eventos")
registar_grupo("TestAuditoriaSegredos", "Auditoria — ocultação de segredos")


class TestAuditoriaRegisto(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._path = Path(self._tmp.name) / "audit.log"
        self.hist = HistoricoEventos(str(self._path))

    def tearDown(self):
        self._tmp.cleanup()

    def test_regista_evento_basico(self):
        """Evento simples é escrito no ficheiro."""
        self.hist.registar("login_sucesso", utilizador="alice")
        linhas = self._ler_linhas()
        self.assertEqual(len(linhas), 1)
        self.assertEqual(linhas[0]["evento"], "login_sucesso")
        self.assertEqual(linhas[0]["utilizador"], "alice")

    def test_regista_com_origem_e_sucesso(self):
        """Campos opcionais origem e sucesso são registados."""
        self.hist.registar("login_falhado", utilizador="bob", origem="10.0.0.1", sucesso=False)
        linhas = self._ler_linhas()
        self.assertEqual(linhas[0]["origem"], "10.0.0.1")
        self.assertFalse(linhas[0]["sucesso"])

    def test_regista_com_detalhes(self):
        """Detalhes adicionais são incluídos no registo."""
        self.hist.registar("grupo_criado", detalhes={"group_id": "g1", "admin": "alice"})
        linhas = self._ler_linhas()
        self.assertEqual(linhas[0]["detalhes"]["group_id"], "g1")

    def test_multiplos_eventos_preservam_ordem(self):
        """Vários eventos são escritos na ordem correcta."""
        self.hist.registar("ev1")
        self.hist.registar("ev2")
        self.hist.registar("ev3")
        linhas = self._ler_linhas()
        self.assertEqual([l["evento"] for l in linhas], ["ev1", "ev2", "ev3"])

    def test_timestamp_presente(self):
        """Cada registo inclui timestamp ISO."""
        self.hist.registar("teste")
        linhas = self._ler_linhas()
        self.assertIn("ts", linhas[0])
        self.assertIn("T", linhas[0]["ts"])  # formato ISO

    def _ler_linhas(self):
        return [json.loads(l) for l in self._path.read_text(encoding="utf-8").splitlines()]


class TestAuditoriaSegredos(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._path = Path(self._tmp.name) / "audit.log"
        self.hist = HistoricoEventos(str(self._path))

    def tearDown(self):
        self._tmp.cleanup()

    def test_password_ocultada(self):
        """Campo 'password' nos detalhes é substituído por <oculto>."""
        self.hist.registar("registo", detalhes={"password": "segredo123"})
        texto = self._path.read_text(encoding="utf-8")
        self.assertNotIn("segredo123", texto)
        self.assertIn("<oculto>", texto)

    def test_envelope_ocultado(self):
        """Campo 'envelope' nos detalhes é substituído por <oculto>."""
        self.hist.registar("envio", detalhes={"envelope": {"ct": "dados_cifrados"}})
        texto = self._path.read_text(encoding="utf-8")
        self.assertNotIn("dados_cifrados", texto)
        self.assertIn("<oculto>", texto)

    def test_rekey_envelopes_ocultado(self):
        """Campo 'rekey_envelopes' é ocultado."""
        self.hist.registar("rotacao", detalhes={
            "rekey_envelopes": {"bob": {"ct": "chave_nova"}},
            "membros": ["alice", "bob"],
        })
        texto = self._path.read_text(encoding="utf-8")
        self.assertNotIn("chave_nova", texto)
        self.assertIn("alice", texto)  # membros não é sensível

    def test_campos_sensiveis_aninhados(self):
        """Campos sensíveis em dicts aninhados são ocultados."""
        self.hist.registar("teste", detalhes={
            "info": {"ct": "segredo", "nonce": "abc123", "publico": "visivel"}
        })
        texto = self._path.read_text(encoding="utf-8")
        self.assertNotIn("segredo", texto)
        self.assertNotIn("abc123", texto)
        self.assertIn("visivel", texto)

    def test_chave_privada_ocultada(self):
        """Campo 'chave_privada' e 'private_key' são ocultados."""
        self.hist.registar("teste", detalhes={
            "chave_privada": "AAAA==",
            "private_key": "BBBB==",
            "user_id": "alice",
        })
        texto = self._path.read_text(encoding="utf-8")
        self.assertNotIn("AAAA==", texto)
        self.assertNotIn("BBBB==", texto)
        self.assertIn("alice", texto)

    def test_sig_ocultada(self):
        """Campo 'sig' e 'assinatura' são ocultados."""
        self.hist.registar("teste", detalhes={"sig": "xyz", "assinatura": "abc"})
        texto = self._path.read_text(encoding="utf-8")
        linhas = [json.loads(l) for l in self._path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(linhas[0]["detalhes"]["sig"], "<oculto>")
        self.assertEqual(linhas[0]["detalhes"]["assinatura"], "<oculto>")


if __name__ == "__main__":
    correr_testes(__name__)
