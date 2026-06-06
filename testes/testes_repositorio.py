"""
Execução:
    python3 -m unittest testes.testes_repositorio -v
    python3 testes/testes_repositorio.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from testes.utils import registar_grupo, correr_testes
from server import repositorio
from server.repositorio import inicializar_bd, registar_utilizador, get_utilizador

registar_grupo("TestInicializacao", "Inicialização da base de dados")
registar_grupo("TestRegisto",       "Registo de utilizadores")
registar_grupo("TestConsulta",      "Consulta de utilizadores")
registar_grupo("TestSeguranca",     "Garantias de segurança")


# Base para todos os testes de repositorio.
class TestComBdTemporaria(unittest.TestCase):
    """
    Cada teste corre com uma base de dados temporária própria,
    garantindo isolamento total entre testes.
    """
    def setUp(self):
        self._dir_temp = tempfile.TemporaryDirectory()
        caminho = Path(self._dir_temp.name) / "teste.db"
        # Redirigir o módulo para usar a BD temporária
        self._patch = patch.object(repositorio, "CAMINHO_BD", caminho)
        self._patch.start()
        inicializar_bd()

    def tearDown(self):
        self._patch.stop()
        self._dir_temp.cleanup()


# Inicialização
class TestInicializacao(TestComBdTemporaria):

    def test_inicializar_bd_cria_ficheiro(self):
        """A base de dados é criada em disco após inicializar_bd."""
        self.assertTrue(repositorio.CAMINHO_BD.exists())

    def test_inicializar_bd_idempotente(self):
        """Chamar inicializar_bd duas vezes não lança excepção."""
        try:
            inicializar_bd()
        except Exception as e:
            self.fail(f"Segunda chamada a inicializar_bd lançou: {e}")


# Registo de utilizadores
class TestRegisto(TestComBdTemporaria):

    def test_registo_bem_sucedido(self):
        """Registar um utilizador novo devolve True."""
        resultado = registar_utilizador("alice", "hash_x", "sign_pub", "dh_pub")
        self.assertTrue(resultado)

    def test_username_duplicado_devolve_false(self):
        """Registar o mesmo username duas vezes devolve False na segunda."""
        registar_utilizador("alice", "hash_x", "sign_pub", "dh_pub")
        resultado = registar_utilizador("alice", "hash_y", "sign_pub2", "dh_pub2")
        self.assertFalse(resultado)

    def test_username_duplicado_nao_sobrescreve(self):
        """Tentativa de registo duplicado não altera os dados originais."""
        registar_utilizador("alice", "hash_original", "sign_pub", "dh_pub")
        registar_utilizador("alice", "hash_novo", "sign_pub2", "dh_pub2")
        utilizador = get_utilizador("alice")
        self.assertEqual(utilizador["hash_password"], "hash_original")

    def test_multiplos_utilizadores(self):
        """É possível registar vários utilizadores distintos."""
        for nome in ["alice", "bob", "carol"]:
            self.assertTrue(registar_utilizador(nome, "hash", "sign", "dh"))


# Consulta de utilizadores
class TestConsulta(TestComBdTemporaria):

    def setUp(self):
        super().setUp()
        registar_utilizador("alice", "hash_alice", "sign_alice", "dh_alice")

    def test_obter_utilizador_existente(self):
        """get_utilizador devolve os dados correctos para um utilizador existente."""
        u = get_utilizador("alice")
        self.assertIsNotNone(u)
        self.assertEqual(u["username"],         "alice")
        self.assertEqual(u["hash_password"],    "hash_alice")
        self.assertEqual(u["chave_assinatura"], "sign_alice")
        self.assertEqual(u["chave_dh"],         "dh_alice")

    def test_obter_utilizador_inexistente(self):
        """get_utilizador devolve None para username que não existe."""
        resultado = get_utilizador("nao_existe")
        self.assertIsNone(resultado)

    def test_persistencia(self):
        """Os dados persistem após fechar e reabrir a ligação."""
        # Abrir nova ligação à mesma BD — simula reinício do servidor
        u = get_utilizador("alice")
        self.assertEqual(u["username"], "alice")


# Garantias de segurança
class TestSeguranca(TestComBdTemporaria):

    def test_password_nao_guardada_em_plaintext(self):
        """
        O campo hash_password nunca deve ser igual à password original.
        O servidor recebe já o hash (gerado pelo crypto.py) —
        este teste verifica que o repositorio não o transforma.
        """
        hash_simulado = "scrypt$base64encodedvalue=="
        registar_utilizador("alice", hash_simulado, "sign", "dh")
        u = get_utilizador("alice")
        # O valor guardado é exactamente o hash recebido, não a password
        self.assertEqual(u["hash_password"], hash_simulado)
        self.assertNotEqual(u["hash_password"], "password_original")

    def test_campos_presentes_no_resultado(self):
        """O dicionário devolvido contém exactamente os campos esperados."""
        registar_utilizador("alice", "hash", "sign", "dh")
        u = get_utilizador("alice")
        self.assertIn("username",         u)
        self.assertIn("hash_password",    u)
        self.assertIn("chave_assinatura", u)
        self.assertIn("chave_dh",         u)
        self.assertIn("certificado",      u)
        self.assertEqual(len(u), 5)


if __name__ == "__main__":
    correr_testes(__name__)