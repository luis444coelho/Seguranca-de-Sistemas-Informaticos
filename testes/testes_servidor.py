"""
Execução:
    python3 -m unittest testes.testes_servidor -v
    python3 testes/testes_servidor.py
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import socket
import threading
import time
import tempfile
import unittest

from testes.utils import registar_grupo, correr_testes
from common.protocolo import enviar_mensagem, receber_mensagem
from common.secure_channel.client import client_handshake
from server.handlers import runtime
from server.handlers.context import create_server_context
import common.secure_channel.utils as secure_utils

registar_grupo("TestLigacao",      "Ligação de clientes")
registar_grupo("TestConcorrencia", "Concorrência entre clientes")
registar_grupo("TestRobustez",     "Robustez e fecho")


class ServidorDeTeste:
    """Inicia o servidor numa thread com porto livre atribuído pelo SO."""

    def iniciar(self) -> None:
        self._dir_servidor = tempfile.TemporaryDirectory()
        self._dir_cliente = tempfile.TemporaryDirectory()
        self._dir_cliente_original = secure_utils.DIR_CLIENTE
        self._ctx = create_server_context(self._dir_servidor.name)
        secure_utils.DIR_CLIENTE = self._dir_cliente.name

        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(10)
        self._socket.settimeout(2)
        self.porto = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._correr, daemon=True)
        self._thread.start()

    def _correr(self) -> None:
        while True:
            try:
                ligacao, endereco = self._socket.accept()
                threading.Thread(
                    target=runtime.handle_cliente,
                    args=(ligacao, endereco),
                    kwargs={"ctx": self._ctx},
                    daemon=True,
                ).start()
            except (socket.timeout, OSError):
                break

    def parar(self) -> None:
        self._socket.close()
        secure_utils.DIR_CLIENTE = self._dir_cliente_original
        self._dir_cliente.cleanup()
        self._dir_servidor.cleanup()

    def ligar_socket_raw(self) -> socket.socket:
        cliente = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cliente.connect(("127.0.0.1", self.porto))
        cliente.settimeout(3)
        return cliente

    def ligar_cliente(self):
        """Cria uma sessão de canal seguro ligada a este servidor."""
        cliente = self.ligar_socket_raw()
        return client_handshake(cliente, user_id="teste")


class TestLigacao(unittest.TestCase):

    def setUp(self):
        self.srv = ServidorDeTeste()
        self.srv.iniciar()

    def tearDown(self):
        self.srv.parar()

    def test_cliente_conecta(self):
        """Um cliente consegue ligar-se ao servidor com canal seguro."""
        sessao = self.srv.ligar_cliente()
        self.assertTrue(sessao.is_secure)
        sessao.close()

    def test_plaintext_legacy_rejeitado(self):
        """O servidor rejeita mensagens que não começam por handshake seguro."""
        cliente = self.srv.ligar_socket_raw()
        enviar_mensagem(cliente, {"tipo": "ping"})
        try:
            resposta = receber_mensagem(cliente)
        except OSError:
            resposta = None
        self.assertIsNone(resposta)
        cliente.close()

    def test_tipo_desconhecido_responde_erro(self):
        """Mensagens de tipo desconhecido devem receber erro explícito."""
        cliente = self.srv.ligar_cliente()
        cliente.send_message({"tipo": "ping"})
        resposta = cliente.recv_message()
        self.assertIsNotNone(resposta)
        self.assertEqual(resposta["tipo"], "erro")
        cliente.close()

    def test_multiplas_mensagens_desconhecidas(self):
        """Múltiplas mensagens desconhecidas recebem erro e preservam o seq."""
        cliente = self.srv.ligar_cliente()
        for i in range(3):
            cliente.send_message({"seq": i, "tipo": f"desconhecido_{i}"})
            resposta = cliente.recv_message()
            self.assertEqual(resposta["tipo"], "erro")
            self.assertEqual(resposta.get("seq"), i)
        cliente.close()


class TestConcorrencia(unittest.TestCase):

    def setUp(self):
        self.srv = ServidorDeTeste()
        self.srv.iniciar()

    def tearDown(self):
        self.srv.parar()

    def test_dois_clientes_simultaneos(self):
        """Dois clientes ligados ao mesmo tempo recebem as suas respostas correctas."""
        cliente_a = self.srv.ligar_cliente()
        cliente_b = self.srv.ligar_cliente()

        cliente_a.send_message({"tipo": "x_a", "de": "a"})
        cliente_b.send_message({"tipo": "x_b", "de": "b"})

        resposta_a = cliente_a.recv_message()
        resposta_b = cliente_b.recv_message()

        self.assertEqual(resposta_a["tipo"], "erro")
        self.assertEqual(resposta_b["tipo"], "erro")

        cliente_a.close()
        cliente_b.close()

    def test_desligar_um_nao_afecta_outro(self):
        """Fechar um cliente não interrompe a sessão do outro."""
        cliente_a = self.srv.ligar_cliente()
        cliente_b = self.srv.ligar_cliente()

        cliente_a.close()
        time.sleep(0.1)

        cliente_b.send_message({"tipo": "x_b", "mensagem": "ainda aqui"})
        resposta = cliente_b.recv_message()
        self.assertEqual(resposta["tipo"], "erro")

        cliente_b.close()


class TestRobustez(unittest.TestCase):

    def setUp(self):
        self.srv = ServidorDeTeste()
        self.srv.iniciar()

    def tearDown(self):
        self.srv.parar()

    def test_fecho_abrupto_do_cliente(self):
        """O servidor não crasha quando um cliente fecha a ligação abruptamente."""
        cliente = self.srv.ligar_cliente()
        cliente.close()
        time.sleep(0.1)

        novo_cliente = self.srv.ligar_cliente()
        novo_cliente.send_message({"tipo": "ping"})
        resposta = novo_cliente.recv_message()
        self.assertIsNotNone(resposta)
        novo_cliente.close()

    def test_servidor_aceita_apos_desligamento(self):
        """O servidor continua disponível após vários clientes se desligarem."""
        for _ in range(5):
            c = self.srv.ligar_cliente()
            c.send_message({"tipo": "ping"})
            c.recv_message()
            c.close()
            time.sleep(0.05)

        ultimo = self.srv.ligar_cliente()
        ultimo.send_message({"tipo": "ping"})
        self.assertIsNotNone(ultimo.recv_message())
        ultimo.close()


if __name__ == "__main__":
    correr_testes(__name__)
