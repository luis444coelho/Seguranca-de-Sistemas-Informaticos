"""Testes de concorrência e stress do servidor.

Execução:
    python3 -m unittest testes.testes_concorrencia -v
"""

import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common.crypto import chave_publica_para_b64, gerar_par_assinatura, gerar_par_diffie_hellman
from common.mensagens import ENVIAR, LOGIN, REGISTAR, BUSCAR_OFFLINE
from common.secure_channel.client import client_handshake
from server.handlers import runtime
from server.handlers.context import create_server_context
import common.secure_channel.utils as secure_utils
from testes.utils import registar_grupo, correr_testes

registar_grupo("TestConcorrenciaRegistos", "Concorrência — registos simultâneos")
registar_grupo("TestConcorrenciaMensagens", "Concorrência — mensagens simultâneas")
registar_grupo("TestStressLigacoes", "Stress — múltiplas ligações rápidas")


class _ServidorTeste:
    def iniciar(self):
        self._dir_srv = tempfile.TemporaryDirectory()
        self._dir_cli = tempfile.TemporaryDirectory()
        self._dir_cli_orig = secure_utils.DIR_CLIENTE
        self._ctx = create_server_context(self._dir_srv.name)
        secure_utils.DIR_CLIENTE = self._dir_cli.name

        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(50)
        self._socket.settimeout(5)
        self.porto = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while True:
            try:
                lig, end = self._socket.accept()
            except (socket.timeout, OSError):
                break
            threading.Thread(
                target=runtime.handle_cliente,
                args=(lig, end),
                kwargs={"ctx": self._ctx},
                daemon=True,
            ).start()

    def ligar(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.porto))
        s.settimeout(5)
        return client_handshake(s, user_id="teste")

    def parar(self):
        self._socket.close()
        secure_utils.DIR_CLIENTE = self._dir_cli_orig
        self._dir_cli.cleanup()
        self._dir_srv.cleanup()


def _rpc(sess, msg):
    sess.send_message(msg)
    return sess.recv_message()


def _identidade():
    _, sign_pub = gerar_par_assinatura()
    _, dh_pub = gerar_par_diffie_hellman()
    return chave_publica_para_b64(sign_pub), chave_publica_para_b64(dh_pub)


class TestConcorrenciaRegistos(unittest.TestCase):
    def setUp(self):
        self.srv = _ServidorTeste()
        self.srv.iniciar()

    def tearDown(self):
        self.srv.parar()

    def test_registos_simultaneos_sem_colisao(self):
        """10 utilizadores registados em paralelo não colidem."""
        resultados = [None] * 10
        erros = []

        def registar(i):
            try:
                sess = self.srv.ligar()
                sign_pub, dh_pub = _identidade()
                resp = _rpc(sess, {
                    "tipo": REGISTAR,
                    "utilizador": f"user{i}",
                    "password": f"segredo{i}1",
                    "chave_assinatura": sign_pub,
                    "chave_dh": dh_pub,
                })
                resultados[i] = resp["tipo"]
                sess.close()
            except Exception as e:
                erros.append(e)

        threads = [threading.Thread(target=registar, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(erros, [])
        self.assertTrue(all(r == "ok" for r in resultados), resultados)

    def test_registo_duplicado_concorrente_so_um_ganha(self):
        """Dois registos do mesmo user em paralelo: apenas um tem sucesso."""
        resultados = [None, None]

        def registar(i):
            sess = self.srv.ligar()
            sign_pub, dh_pub = _identidade()
            resp = _rpc(sess, {
                "tipo": REGISTAR,
                "utilizador": "duplicado",
                "password": "segredo123",
                "chave_assinatura": sign_pub,
                "chave_dh": dh_pub,
            })
            resultados[i] = resp["tipo"]
            sess.close()

        t1 = threading.Thread(target=registar, args=(0,))
        t2 = threading.Thread(target=registar, args=(1,))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(sorted(resultados), ["erro", "ok"])


class TestConcorrenciaMensagens(unittest.TestCase):
    def setUp(self):
        self.srv = _ServidorTeste()
        self.srv.iniciar()
        # Registar alice e bob
        sess = self.srv.ligar()
        for user in ("alice", "bob"):
            sign_pub, dh_pub = _identidade()
            _rpc(sess, {
                "tipo": REGISTAR,
                "utilizador": user,
                "password": "segredo123",
                "chave_assinatura": sign_pub,
                "chave_dh": dh_pub,
            })
        sess.close()

    def tearDown(self):
        self.srv.parar()

    def test_envios_simultaneos_para_mailbox(self):
        """Múltiplos envios simultâneos de remetentes distintos para bob offline."""
        n_msgs = 5
        resultados = [None] * n_msgs

        # Registar remetentes distintos
        sess = self.srv.ligar()
        for i in range(n_msgs):
            sign_pub, dh_pub = _identidade()
            _rpc(sess, {
                "tipo": REGISTAR,
                "utilizador": f"sender{i}",
                "password": "segredo123",
                "chave_assinatura": sign_pub,
                "chave_dh": dh_pub,
            })
        sess.close()

        def enviar(i):
            s = self.srv.ligar()
            _rpc(s, {"tipo": LOGIN, "utilizador": f"sender{i}", "password": "segredo123"})
            resp = _rpc(s, {
                "tipo": ENVIAR,
                "destinatario": "bob",
                "envelope": {"v": 1, "sender": f"sender{i}", "receiver": "bob", "ct": f"msg{i}"},
            })
            resultados[i] = resp.get("tipo")
            s.close()

        threads = [threading.Thread(target=enviar, args=(i,)) for i in range(n_msgs)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertTrue(all(r == "ok" for r in resultados), resultados)

        # Bob busca offline e deve ter todas
        bob = self.srv.ligar()
        _rpc(bob, {"tipo": LOGIN, "utilizador": "bob", "password": "segredo123"})
        resp = _rpc(bob, {"tipo": BUSCAR_OFFLINE})
        bob.close()
        self.assertEqual(len(resp["envelopes"]), n_msgs)


class TestStressLigacoes(unittest.TestCase):
    def setUp(self):
        self.srv = _ServidorTeste()
        self.srv.iniciar()

    def tearDown(self):
        self.srv.parar()

    def test_20_ligacoes_rapidas(self):
        """20 ligações rápidas consecutivas não crasham o servidor."""
        for _ in range(20):
            sess = self.srv.ligar()
            sess.send_message({"tipo": "ping"})
            resp = sess.recv_message()
            self.assertEqual(resp["tipo"], "erro")
            sess.close()

    def test_ligacoes_paralelas_com_fecho_abrupto(self):
        """10 ligações paralelas com fecho abrupto não afectam o servidor."""
        def ligar_e_fechar():
            try:
                sess = self.srv.ligar()
                sess.close()
            except Exception:
                pass

        threads = [threading.Thread(target=ligar_e_fechar) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        # Servidor ainda funciona
        sess = self.srv.ligar()
        sess.send_message({"tipo": "ping"})
        resp = sess.recv_message()
        self.assertIsNotNone(resp)
        sess.close()


if __name__ == "__main__":
    correr_testes(__name__)
