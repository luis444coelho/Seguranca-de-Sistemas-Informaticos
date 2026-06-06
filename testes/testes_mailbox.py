"""
Execução:
    python3 -m unittest testes.testes_mailbox -v
    python3 testes/testes_mailbox.py
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from server.mailbox import Mailbox
from testes.utils import correr_testes, registar_grupo

registar_grupo("TestMailbox", "Mailbox offline com TTL")


class TestMailboxTTL(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._agora = [1_700_000_000]
        self.mailbox = Mailbox(
            str(Path(self._tmp.name) / "mailbox.json"),
            ttl_seconds=60,
            time_fn=lambda: self._agora[0],
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_mensagem_expirada_nao_e_devolvida(self):
        self.mailbox.put("bob", {"msg_id": "m1", "envelope": {"ct": "opaco"}})
        self._agora[0] += 61

        mensagens = self.mailbox.list_all("bob")
        self.assertEqual(mensagens, [])

    def test_limpeza_expirada_persiste_em_disco(self):
        self.mailbox.put("bob", {"msg_id": "m1", "envelope": {"ct": "opaco"}})
        self._agora[0] += 61

        _ = self.mailbox.list_all("bob")

        mailbox2 = Mailbox(
            str(Path(self._tmp.name) / "mailbox.json"),
            ttl_seconds=60,
            time_fn=lambda: self._agora[0],
        )
        self.assertEqual(mailbox2.list_all("bob"), [])

    def test_mensagem_legada_sem_timestamp_nao_expira_retroativamente(self):
        path = Path(self._tmp.name) / "mailbox_legada.json"
        path.write_text('{"bob":[{"msg_id":"m1","envelope":{"ct":"opaco"}}]}', encoding="utf-8")

        mailbox = Mailbox(str(path), ttl_seconds=60, time_fn=lambda: self._agora[0] + 10_000)
        mensagens = mailbox.list_all("bob")

        self.assertEqual(len(mensagens), 1)
        self.assertEqual(mensagens[0]["msg_id"], "m1")


if __name__ == "__main__":
    correr_testes(__name__)