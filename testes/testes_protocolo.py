"""
Execução:
    python3 -m unittest testes.testes_protocolo -v
    python3 testes/testes_protocolo.py
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import socket
import unittest

from testes.utils import registar_grupo, correr_testes
from common.protocolo import MAX_TAMANHO_MENSAGEM, enviar_mensagem, receber_mensagem

registar_grupo("TestFraming",    "Framing length-prefix")
registar_grupo("TestConteudo",   "Conteúdo das mensagens")
registar_grupo("TestLigacao",    "Fecho de ligação")


# Utilitário: par de sockets ligados em memória
def _par_de_sockets() -> tuple[socket.socket, socket.socket]:
    """
    Cria um par de sockets TCP ligados entre si, sem abrir portas reais.
    Usado para testar envio/recepção de forma isolada.
    """
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.bind(("127.0.0.1", 0))          # porta atribuída pelo SO
    servidor.listen(1)
    porto = servidor.getsockname()[1]

    cliente = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cliente.connect(("127.0.0.1", porto))

    ligacao, _ = servidor.accept()
    servidor.close()
    return cliente, ligacao


# Framing length-prefix
class TestFraming(unittest.TestCase):

    def setUp(self):
        self.lado_a, self.lado_b = _par_de_sockets()

    def tearDown(self):
        self.lado_a.close()
        self.lado_b.close()

    def test_roundtrip_simples(self):
        """Enviar e receber um dicionário simples devolve o original."""
        dados = {"tipo": "teste", "valor": 42}
        enviar_mensagem(self.lado_a, dados)
        recebido = receber_mensagem(self.lado_b)
        self.assertEqual(recebido, dados)

    def test_mensagem_vazia(self):
        """Dicionário vazio é enviado e recebido correctamente."""
        enviar_mensagem(self.lado_a, {})
        recebido = receber_mensagem(self.lado_b)
        self.assertEqual(recebido, {})

    def test_mensagens_consecutivas(self):
        """Múltiplas mensagens enviadas seguidas são recebidas na ordem correcta."""
        mensagens = [{"id": i} for i in range(5)]
        for m in mensagens:
            enviar_mensagem(self.lado_a, m)
        for esperado in mensagens:
            recebido = receber_mensagem(self.lado_b)
            self.assertEqual(recebido, esperado)

    def test_payload_grande_dentro_do_limite(self):
        """Funciona com payloads grandes dentro do limite global."""
        dados = {"conteudo": "x" * (MAX_TAMANHO_MENSAGEM - 100)}
        enviar_mensagem(self.lado_a, dados)
        recebido = receber_mensagem(self.lado_b)
        self.assertEqual(recebido, dados)

    def test_payload_acima_do_limite_falha(self):
        """Payloads acima do limite global são rejeitados."""
        dados = {"conteudo": "x" * (MAX_TAMANHO_MENSAGEM + 100)}
        enviar_mensagem(self.lado_a, dados)
        with self.assertRaises(ValueError):
            receber_mensagem(self.lado_b)


# Conteúdo das mensagens
class TestConteudo(unittest.TestCase):

    def setUp(self):
        self.lado_a, self.lado_b = _par_de_sockets()

    def tearDown(self):
        self.lado_a.close()
        self.lado_b.close()

    def test_tipos_de_valores(self):
        """Suporta os tipos JSON standard: str, int, float, bool, None, list, dict."""
        dados = {
            "texto":   "olá",
            "inteiro": 123,
            "decimal": 3.14,
            "booleano": True,
            "nulo":    None,
            "lista":   [1, 2, 3],
            "aninhado": {"chave": "valor"},
        }
        enviar_mensagem(self.lado_a, dados)
        recebido = receber_mensagem(self.lado_b)
        self.assertEqual(recebido, dados)

    def test_texto_unicode(self):
        """Texto com caracteres não-ASCII é preservado correctamente."""
        dados = {"mensagem": "Ola! Como esta?"}
        enviar_mensagem(self.lado_a, dados)
        recebido = receber_mensagem(self.lado_b)
        self.assertEqual(recebido["mensagem"], dados["mensagem"])

    def test_bidirecional(self):
        """A comunicação funciona nos dois sentidos no mesmo par de sockets."""
        enviar_mensagem(self.lado_a, {"de": "a", "para": "b"})
        enviar_mensagem(self.lado_b, {"de": "b", "para": "a"})
        self.assertEqual(receber_mensagem(self.lado_b)["de"], "a")
        self.assertEqual(receber_mensagem(self.lado_a)["de"], "b")


# Fecho de ligação
class TestLigacao(unittest.TestCase):

    def test_socket_fechado_devolve_none(self):
        """receber_mensagem devolve None quando o socket fecha."""
        lado_a, lado_b = _par_de_sockets()
        lado_a.close()
        resultado = receber_mensagem(lado_b)
        self.assertIsNone(resultado)
        lado_b.close()

    def test_fecho_a_meio_da_mensagem_devolve_none(self):
        """
        Se o socket fechar a meio do envio de uma mensagem,
        receber_mensagem devolve None em vez de dados parciais.
        """
        lado_a, lado_b = _par_de_sockets()

        # Enviar apenas o prefixo, sem o payload — simula fecho abrupto
        import struct
        prefixo_sem_payload = struct.pack(">I", 100)
        lado_a.sendall(prefixo_sem_payload)
        lado_a.close()

        resultado = receber_mensagem(lado_b)
        self.assertIsNone(resultado)
        lado_b.close()


if __name__ == "__main__":
    correr_testes(__name__)
