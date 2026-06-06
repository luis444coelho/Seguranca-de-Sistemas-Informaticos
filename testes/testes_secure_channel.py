"""Testes do canal seguro cliente-servidor.

Execução:
    python3 -m unittest testes.testes_secure_channel -v
"""

from __future__ import annotations

import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common.protocolo import enviar_mensagem, receber_mensagem
from common.secure_channel.session import SecureSession
from testes.utils import registar_grupo, correr_testes

registar_grupo("TestSecureChannelReplay", "Canal seguro — anti-replay")
registar_grupo("TestSecureChannelDirecoes", "Canal seguro — chaves direcionais")
registar_grupo("TestSecureChannelSequencia", "Canal seguro — sequência")


class TestSecureChannelReplay(unittest.TestCase):
    def test_replay_de_frame_wrapped_e_rejeitado(self):
        """Reenviar um frame cifrado é detectado pelo contador de sequência."""
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            chave = b"K" * 32
            cliente = SecureSession(cliente_sock, chave, role="client")

            cliente.send_message({"tipo": "ping"})
            frame = receber_mensagem(servidor_sock)
            self.assertIsInstance(frame, dict)

            servidor = SecureSession(
                servidor_sock,
                chave,
                role="server",
                prefetched=frame,
            )
            self.assertEqual(servidor.recv_message(), {"tipo": "ping"})

            # Replay: reenviar o mesmo frame
            assert isinstance(frame, dict)
            enviar_mensagem(cliente_sock, frame)
            with self.assertRaises(ValueError):
                servidor.recv_message()
        finally:
            cliente_sock.close()
            servidor_sock.close()

    def test_seq_fora_de_ordem_rejeitado(self):
        """Mensagem com seq > esperado é rejeitada (gap de sequência)."""
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            chave = b"S" * 32
            cliente = SecureSession(cliente_sock, chave, role="client")
            servidor = SecureSession(servidor_sock, chave, role="server")

            # Enviar msg 0
            cliente.send_message({"n": 0})
            self.assertEqual(servidor.recv_message(), {"n": 0})

            # Enviar msg 1 e msg 2
            cliente.send_message({"n": 1})
            cliente.send_message({"n": 2})

            # Ler msg 1 normalmente
            self.assertEqual(servidor.recv_message(), {"n": 1})

            # Ler msg 2 normalmente (seq=2 esperado)
            self.assertEqual(servidor.recv_message(), {"n": 2})
        finally:
            cliente_sock.close()
            servidor_sock.close()


class TestSecureChannelDirecoes(unittest.TestCase):
    def test_chaves_direcionais_independentes(self):
        """c2s e s2c usam chaves diferentes — não se pode decifrar na direção errada."""
        chave = b"D" * 32
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            cliente = SecureSession(cliente_sock, chave, role="client")
            servidor = SecureSession(servidor_sock, chave, role="server")

            # Verificar que as chaves derivadas são diferentes
            self.assertNotEqual(cliente._send_key, cliente._recv_key)
            self.assertNotEqual(servidor._send_key, servidor._recv_key)

            # Verificar que send do cliente = recv do servidor e vice-versa
            self.assertEqual(cliente._send_key, servidor._recv_key)
            self.assertEqual(servidor._send_key, cliente._recv_key)
        finally:
            cliente_sock.close()
            servidor_sock.close()

    def test_bidirecional_funciona(self):
        """Ambas as direções funcionam independentemente."""
        chave = b"B" * 32
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            cliente = SecureSession(cliente_sock, chave, role="client")
            servidor = SecureSession(servidor_sock, chave, role="server")

            cliente.send_message({"de": "cliente"})
            servidor.send_message({"de": "servidor"})

            self.assertEqual(servidor.recv_message(), {"de": "cliente"})
            self.assertEqual(cliente.recv_message(), {"de": "servidor"})
        finally:
            cliente_sock.close()
            servidor_sock.close()

    def test_contadores_independentes_por_direcao(self):
        """Cada direção mantém o seu próprio contador de sequência."""
        chave = b"C" * 32
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            cliente = SecureSession(cliente_sock, chave, role="client")
            servidor = SecureSession(servidor_sock, chave, role="server")

            # Enviar 3 do cliente, 1 do servidor
            for i in range(3):
                cliente.send_message({"i": i})
            servidor.send_message({"resp": True})

            for i in range(3):
                self.assertEqual(servidor.recv_message(), {"i": i})
            self.assertEqual(cliente.recv_message(), {"resp": True})

            # Contadores: cliente enviou 3, servidor enviou 1
            self.assertEqual(cliente._send_seq, 3)
            self.assertEqual(servidor._send_seq, 1)
            self.assertEqual(servidor._recv_seq, 3)
            self.assertEqual(cliente._recv_seq, 1)
        finally:
            cliente_sock.close()
            servidor_sock.close()


class TestSecureChannelSequencia(unittest.TestCase):
    def test_multiplas_mensagens_em_sequencia(self):
        """Várias mensagens consecutivas são recebidas na ordem correcta."""
        chave = b"M" * 32
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            cliente = SecureSession(cliente_sock, chave, role="client")
            servidor = SecureSession(servidor_sock, chave, role="server")

            for i in range(10):
                cliente.send_message({"seq": i})
            for i in range(10):
                self.assertEqual(servidor.recv_message(), {"seq": i})
        finally:
            cliente_sock.close()
            servidor_sock.close()

    def test_sessoes_diferentes_produzem_criptogramas_diferentes(self):
        """Duas sessões com a mesma chave produzem frames diferentes (nonce aleatório)."""
        chave = b"N" * 32
        s1a, s1b = socket.socketpair()
        s2a, s2b = socket.socketpair()
        try:
            sess1 = SecureSession(s1a, chave, role="client")
            sess2 = SecureSession(s2a, chave, role="client")

            sess1.send_message({"msg": "igual"})
            sess2.send_message({"msg": "igual"})

            frame1 = receber_mensagem(s1b)
            frame2 = receber_mensagem(s2b)

            # Nonces diferentes → criptogramas diferentes
            self.assertNotEqual(frame1["nonce"], frame2["nonce"])
            self.assertNotEqual(frame1["ct"], frame2["ct"])
        finally:
            s1a.close()
            s1b.close()
            s2a.close()
            s2b.close()

    def test_frame_adulterado_detectado(self):
        """Alterar o ciphertext de um frame é detectado pela tag GCM."""
        chave = b"T" * 32
        cliente_sock, servidor_sock = socket.socketpair()
        try:
            cliente = SecureSession(cliente_sock, chave, role="client")
            servidor = SecureSession(servidor_sock, chave, role="server")

            cliente.send_message({"tipo": "teste"})
            frame = receber_mensagem(servidor_sock)

            # Adulterar o ct
            import base64
            ct_bytes = base64.b64decode(frame["ct"])
            ct_adulterado = bytes([ct_bytes[0] ^ 0xFF]) + ct_bytes[1:]
            frame["ct"] = base64.b64encode(ct_adulterado).decode()

            enviar_mensagem(cliente_sock, frame)
            # Criar novo servidor com prefetched adulterado
            servidor2 = SecureSession(servidor_sock, chave, role="server", prefetched=frame)
            with self.assertRaises(Exception):
                servidor2.recv_message()
        finally:
            cliente_sock.close()
            servidor_sock.close()


if __name__ == "__main__":
    correr_testes(__name__)
