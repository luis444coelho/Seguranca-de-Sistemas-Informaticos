"""
Execução:
    python3 -m unittest testes.testes_auth -v
    python3 testes/testes_auth.py
"""

import os
import json
import sys
import time
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from server import repositorio
from server.historico import HistoricoEventos
from server.auth import Auth
from testes.utils import registar_grupo, correr_testes

registar_grupo("TestAuth", "Autenticação e rate limiting")


class TestAuthRateLimit(unittest.TestCase):
    def setUp(self):
        self._dir_temp = tempfile.TemporaryDirectory()
        self._db_path = Path(self._dir_temp.name) / "auth_teste.db"
        repositorio.inicializar_bd(db_path=self._db_path)

        self.auth = Auth(
            path=self._dir_temp.name,
            ca=None,
            db_path=str(self._db_path),
            max_failed_attempts=3,
            lock_seconds=1,
            max_failed_attempts_por_origem=3,
            bloquear_por_origem=False,
            backoff_base_seconds=0.0,
            estado_ttl_seconds=300,
            max_entradas_user=200,
            max_entradas_origem=200,
        )
        ok, _ = self.auth.register("alice", "segredo123", "sign_pub", "dh_pub")
        self.assertTrue(ok)

    def tearDown(self):
        self._dir_temp.cleanup()

    def test_login_correto(self):
        self.assertTrue(self.auth.login("alice", "segredo123"))

    def test_bloqueio_temporario_apos_falhas(self):
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))

        # Mesmo com password certa, durante o bloqueio deve falhar.
        self.assertFalse(self.auth.login("alice", "segredo123", origem="127.0.0.1"))

        # Após expirar o bloqueio, deve voltar a aceitar.
        time.sleep(1.05)
        self.assertTrue(self.auth.login("alice", "segredo123", origem="127.0.0.1"))

    def test_login_sucesso_limpa_contador(self):
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))

        # Sucesso deve limpar falhas acumuladas.
        self.assertTrue(self.auth.login("alice", "segredo123", origem="127.0.0.1"))

        # Agora 2 falhas ainda não devem bloquear (limiar = 3).
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))
        self.assertFalse(self.auth.login("alice", "errada", origem="127.0.0.1"))
        self.assertTrue(self.auth.login("alice", "segredo123", origem="127.0.0.1"))

    def test_policy_password_minima(self):
        self.assertIsNotNone(Auth.validar_password("curta1"))
        self.assertIsNotNone(Auth.validar_password("12345678"))
        self.assertIsNotNone(Auth.validar_password("abcdefgh"))
        self.assertIsNone(Auth.validar_password("abc12345"))

    def test_registo_rejeita_password_fraca(self):
        ok, cert = self.auth.register("bob", "12345678", "sign_pub", "dh_pub")
        self.assertFalse(ok)
        self.assertIsNone(cert)

        ok2, cert2 = self.auth.register("bob", "forte123", "sign_pub", "dh_pub")
        self.assertTrue(ok2)
        self.assertIsNone(cert2)

    def test_bloqueio_por_origem(self):
        auth_src_lock = Auth(
            path=self._dir_temp.name,
            ca=None,
            db_path=str(self._db_path),
            max_failed_attempts=3,
            lock_seconds=1,
            max_failed_attempts_por_origem=3,
            bloquear_por_origem=True,
            backoff_base_seconds=0.0,
            estado_ttl_seconds=300,
            max_entradas_user=200,
            max_entradas_origem=200,
        )

        origem = "10.0.0.5"
        for _ in range(3):
            self.assertFalse(auth_src_lock.login("utilizador_inexistente", "errada", origem=origem))

        # Origem bloqueada deve falhar mesmo com password correcta.
        self.assertFalse(auth_src_lock.login("alice", "segredo123", origem=origem))

        # Outra origem não deve ser afectada.
        self.assertTrue(auth_src_lock.login("alice", "segredo123", origem="10.0.0.6"))

    def test_estado_rate_limit_limitado_em_memoria(self):
        auth = Auth(
            path=self._dir_temp.name,
            ca=None,
            db_path=str(self._db_path),
            max_failed_attempts=3,
            lock_seconds=1,
            max_failed_attempts_por_origem=3,
            bloquear_por_origem=False,
            backoff_base_seconds=0.0,
            estado_ttl_seconds=300,
            max_entradas_user=120,
            max_entradas_origem=80,
        )

        for i in range(300):
            origem = f"192.0.2.{i % 250}"
            user = f"user_{i}"
            auth.login(user, "errada", origem=origem)

        self.assertLessEqual(len(auth._falhas_por_user), 120)
        self.assertLessEqual(len(auth._atividade_user), 120)
        self.assertLessEqual(len(auth._falhas_por_origem), 80)
        self.assertLessEqual(len(auth._atividade_origem), 80)

    def test_historico_de_login_e_registo_nao_guarda_segredos(self):
        historico_path = Path(self._dir_temp.name) / "historico_auth.log"
        auth = Auth(
            path=self._dir_temp.name,
            ca=None,
            db_path=str(self._db_path),
            max_failed_attempts=3,
            lock_seconds=1,
            backoff_base_seconds=0.0,
            historico=HistoricoEventos(str(historico_path)),
        )

        self.assertTrue(auth.register("bob", "forte123", "sign_pub", "dh_pub")[0])
        self.assertFalse(auth.login("bob", "errada", origem="127.0.0.1"))
        self.assertTrue(auth.login("bob", "forte123", origem="127.0.0.1"))

        linhas = [json.loads(linha) for linha in historico_path.read_text(encoding="utf-8").splitlines()]
        eventos = [linha["evento"] for linha in linhas]
        self.assertIn("registo_sucesso", eventos)
        self.assertIn("login_falhado", eventos)
        self.assertIn("login_sucesso", eventos)

        texto_total = historico_path.read_text(encoding="utf-8")
        self.assertNotIn("forte123", texto_total)
        self.assertNotIn("errada", texto_total)


if __name__ == "__main__":
    correr_testes(__name__)
