"""
Execucao:
    python3 -m unittest testes.testes_historico_cifrado -v
"""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client import contactos, grupos_cliente
from client.contactos import (
    MensagemLocal,
    adicionar_contacto,
    carregar_contactos,
    carregar_historico,
    registar_mensagem_enviada,
)
from client.grupos_cliente import MensagemGrupo, carregar_hist_grupo, guardar_msg_grupo
from testes.utils import correr_testes, registar_grupo

registar_grupo("TestHistoricoCifrado", "Historico local cifrado")


class TestHistoricoCifrado(unittest.TestCase):
    def test_historico_direto_fica_cifrado_em_disco(self):
        with tempfile.TemporaryDirectory() as td, patch.object(contactos, "DIR_CLIENTE", td):
            registar_mensagem_enviada("alice", "bob", "segredo direto", password="pw123456")

            paths = list((Path(td) / "alice").glob("hist_*.json"))
            self.assertEqual(len(paths), 1)
            path = paths[0]
            self.assertNotIn("bob", path.name)
            conteudo = path.read_text(encoding="utf-8")
            self.assertNotIn("segredo direto", conteudo)
            self.assertIn('"ct"', conteudo)

            historico = carregar_historico("alice", "bob", password="pw123456")
            self.assertEqual(len(historico), 1)
            self.assertEqual(historico[0].texto, "segredo direto")

    def test_contactos_ficam_cifrados_em_disco(self):
        with tempfile.TemporaryDirectory() as td, patch.object(contactos, "DIR_CLIENTE", td):
            adicionar_contacto("alice", "bob", password="pw123456")

            path = Path(td) / "alice" / "contactos.json"
            conteudo = path.read_text(encoding="utf-8")
            self.assertNotIn("bob", conteudo)
            self.assertIn('"ct"', conteudo)
            self.assertEqual(carregar_contactos("alice", password="pw123456"), ["bob"])

    def test_marcador_lido_nao_expoe_nome_contacto(self):
        with tempfile.TemporaryDirectory() as td, patch.object(contactos, "DIR_CLIENTE", td):
            registar_mensagem_enviada("alice", "bob", "ola", password="pw123456")
            contactos.marcar_conversa_lida("alice", "bob")

            paths = list((Path(td) / "alice").glob("lido_*.txt"))
            self.assertEqual(len(paths), 1)
            self.assertNotIn("bob", paths[0].name)

    def test_historico_grupo_fica_cifrado_em_disco(self):
        with tempfile.TemporaryDirectory() as td, patch.object(grupos_cliente, "DIR_CLIENTE", td):
            msg = MensagemGrupo(
                group_id="grupo1",
                remetente="alice",
                texto="segredo de grupo",
                timestamp=time.time(),
            )
            guardar_msg_grupo("alice", msg, password="pw123456")

            path = Path(td) / "alice" / "grupos" / "hist_grupo1.json"
            conteudo = path.read_text(encoding="utf-8")
            self.assertNotIn("segredo de grupo", conteudo)
            self.assertIn('"ct"', conteudo)

            historico = carregar_hist_grupo("alice", "grupo1", password="pw123456")
            self.assertEqual(len(historico), 1)
            self.assertEqual(historico[0].texto, "segredo de grupo")

    def test_historico_direto_legacy_em_json_simples_e_ignorado(self):
        with tempfile.TemporaryDirectory() as td, patch.object(contactos, "DIR_CLIENTE", td):
            path = Path(td) / "alice" / "hist_bob.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps([
                    MensagemLocal(
                        direcao="recebida",
                        outro="bob",
                        texto="plaintext antigo",
                    ).to_dict()
                ]),
                encoding="utf-8",
            )

            historico = carregar_historico("alice", "bob", password="pw123456")
            self.assertEqual(historico, [])
            self.assertIn("plaintext antigo", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    correr_testes(__name__)
