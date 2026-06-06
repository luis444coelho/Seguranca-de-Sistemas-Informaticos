"""
Execução:
    python3 -m unittest testes.testes_grupos -v
    python3 testes/testes_grupos.py
"""

import os
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client import grupos_cliente
from client.commands.group_keys import validar_group_key_recebida
from client.commands.groups import _sincronizar_chave_epoch_grupo
from client.commands.state import EstadoCliente
from client.grupos_cliente import carregar_chave_grupo, guardar_chave_grupo
from testes.utils import registar_grupo, correr_testes
from common.crypto import chave_publica_para_b64, gerar_par_assinatura, gerar_par_diffie_hellman
from common.grupo import (
    abrir_mensagem_grupo,
    cifrar_chave_para_membro,
    criar_mensagem_grupo,
    decifrar_chave_de_envelope,
    derivar_chave_mensagem_grupo,
    gerar_chave_grupo,
)
from common.mensagens import (
    ADICIONAR_MEMBRO,
    ENVIAR_GRUPO,
    PEDIR_SAIDA_GRUPO,
    REMOVER_MEMBRO,
    ROTACIONAR_GRUPO,
)
from server.grupos import Grupos
from server.handlers.context import create_server_context
from server.handlers.groups import handle_groups

registar_grupo("TestMensagensGrupo", "Mensagens de grupo")
registar_grupo("TestChavesGrupoCliente", "Chaves de grupo locais")
registar_grupo("TestGestaoGrupos", "Gestão de grupos")


class TestMensagensGrupo(unittest.TestCase):
    def setUp(self):
        self.alice_sign_priv, self.alice_sign_pub = gerar_par_assinatura()
        self.bob_dh_priv, self.bob_dh_pub = gerar_par_diffie_hellman()

    def test_mensagem_grupo_roundtrip(self):
        chave = gerar_chave_grupo()
        msg = criar_mensagem_grupo(
            grupo_id="g1",
            sender_id="alice",
            chave_grupo=chave,
            sender_sign_priv=self.alice_sign_priv,
            texto="ola grupo",
        )

        texto = abrir_mensagem_grupo(
            msg=msg,
            chave_grupo=chave,
            sender_sign_pub=self.alice_sign_pub,
            expected_group_id="g1",
            expected_sender="alice",
        )
        self.assertEqual(texto, "ola grupo")
        self.assertEqual(msg["epoch"], 1)
        self.assertIsInstance(msg["msg_id"], str)
        self.assertTrue(msg["msg_id"])

    def test_mensagens_grupo_derivam_chaves_independentes_por_msg_id(self):
        chave = gerar_chave_grupo()
        chave_a = derivar_chave_mensagem_grupo(
            chave,
            grupo_id="g1",
            epoch=1,
            sender_id="alice",
            msg_id="m1",
        )
        chave_b = derivar_chave_mensagem_grupo(
            chave,
            grupo_id="g1",
            epoch=1,
            sender_id="alice",
            msg_id="m2",
        )
        chave_c = derivar_chave_mensagem_grupo(
            chave,
            grupo_id="g1",
            epoch=1,
            sender_id="bob",
            msg_id="m1",
        )

        self.assertNotEqual(chave_a, chave_b)
        self.assertNotEqual(chave_a, chave_c)
        self.assertEqual(len(chave_a), 32)

    def test_mensagens_grupo_decifram_fora_de_ordem(self):
        bob_sign_priv, bob_sign_pub = gerar_par_assinatura()
        chave = gerar_chave_grupo()
        msg_alice = criar_mensagem_grupo(
            grupo_id="g1",
            sender_id="alice",
            chave_grupo=chave,
            sender_sign_priv=self.alice_sign_priv,
            texto="primeira",
            epoch=3,
            msg_id="alice-1",
        )
        msg_bob = criar_mensagem_grupo(
            grupo_id="g1",
            sender_id="bob",
            chave_grupo=chave,
            sender_sign_priv=bob_sign_priv,
            texto="segunda",
            epoch=3,
            msg_id="bob-1",
        )

        texto_bob = abrir_mensagem_grupo(
            msg=msg_bob,
            chave_grupo=chave,
            sender_sign_pub=bob_sign_pub,
            expected_group_id="g1",
            expected_sender="bob",
        )
        texto_alice = abrir_mensagem_grupo(
            msg=msg_alice,
            chave_grupo=chave,
            sender_sign_pub=self.alice_sign_pub,
            expected_group_id="g1",
            expected_sender="alice",
        )

        self.assertEqual(texto_bob, "segunda")
        self.assertEqual(texto_alice, "primeira")

    def test_binding_mensagem_grupo_esperado(self):
        chave = gerar_chave_grupo()
        msg = criar_mensagem_grupo(
            grupo_id="g1",
            sender_id="alice",
            chave_grupo=chave,
            sender_sign_priv=self.alice_sign_priv,
            texto="ola grupo",
        )

        with self.assertRaises(ValueError):
            abrir_mensagem_grupo(
                msg=msg,
                chave_grupo=chave,
                sender_sign_pub=self.alice_sign_pub,
                expected_group_id="g2",
                expected_sender="alice",
            )

        with self.assertRaises(ValueError):
            abrir_mensagem_grupo(
                msg=msg,
                chave_grupo=chave,
                sender_sign_pub=self.alice_sign_pub,
                expected_group_id="g1",
                expected_sender="mallory",
            )

    def test_assinatura_grupo_adulterada_falha(self):
        chave = gerar_chave_grupo()
        msg = criar_mensagem_grupo(
            grupo_id="g1",
            sender_id="alice",
            chave_grupo=chave,
            sender_sign_priv=self.alice_sign_priv,
            texto="ola grupo",
        )
        msg["ct"] = msg["ct"][:-2] + "AA"

        with self.assertRaises(ValueError):
            abrir_mensagem_grupo(
                msg=msg,
                chave_grupo=chave,
                sender_sign_pub=self.alice_sign_pub,
            )

    def test_distribuicao_de_chave_por_e2ee(self):
        chave = gerar_chave_grupo()
        envelope = cifrar_chave_para_membro(
            grupo_id="g1",
            chave_grupo=chave,
            sender_id="alice",
            sender_sign_priv=self.alice_sign_priv,
            membro_id="bob",
            membro_dh_pub=self.bob_dh_pub,
        )

        grupo_id, epoch, chave_decifrada = decifrar_chave_de_envelope(
            envelope=envelope,
            receiver_dh_priv=self.bob_dh_priv,
            sender_sign_pub=self.alice_sign_pub,
            expected_sender="alice",
            expected_receiver="bob",
        )
        self.assertEqual(grupo_id, "g1")
        self.assertEqual(epoch, 1)
        self.assertEqual(chave_decifrada, chave)

    def test_rekey_impede_decifra_com_chave_antiga(self):
        chave_antiga = gerar_chave_grupo()
        chave_nova = gerar_chave_grupo()
        msg = criar_mensagem_grupo(
            grupo_id="g1",
            sender_id="alice",
            chave_grupo=chave_nova,
            sender_sign_priv=self.alice_sign_priv,
            texto="mensagem apos rekey",
        )

        with self.assertRaises(ValueError):
            abrir_mensagem_grupo(
                msg=msg,
                chave_grupo=chave_antiga,
                sender_sign_pub=self.alice_sign_pub,
            )


class TestChavesGrupoCliente(unittest.TestCase):
    def test_group_key_local_guarda_epoch(self):
        with tempfile.TemporaryDirectory() as td, patch.object(grupos_cliente, "DIR_CLIENTE", td):
            chave = gerar_chave_grupo()
            guardar_chave_grupo("bob", "g1", chave, "segredo123", epoch=4)

            carregada = carregar_chave_grupo("bob", "g1", "segredo123")
            self.assertIsNotNone(carregada)
            chave_lida, epoch_lida = carregada
            self.assertEqual(chave_lida, chave)
            self.assertEqual(epoch_lida, 4)

    def test_group_key_recebida_exige_admin_epoch_atual_e_membro(self):
        estado = EstadoCliente(user_id="bob")
        stub = _StubInfoGrupo({"tipo": "ok", "admin": "alice", "membros": ["alice", "bob"], "key_epoch": 2})

        validar_group_key_recebida(
            estado,
            stub,  # type: ignore[arg-type]
            group_id="g1",
            epoch=2,
            remetente="alice",
        )

        with self.assertRaises(ValueError):
            validar_group_key_recebida(
                estado,
                stub,  # type: ignore[arg-type]
                group_id="g1",
                epoch=2,
                remetente="mallory",
            )
        with self.assertRaises(ValueError):
            validar_group_key_recebida(
                estado,
                stub,  # type: ignore[arg-type]
                group_id="g1",
                epoch=1,
                remetente="alice",
            )
        estado.user_id = "carol"
        with self.assertRaises(ValueError):
            validar_group_key_recebida(
                estado,
                stub,  # type: ignore[arg-type]
                group_id="g1",
                epoch=2,
                remetente="alice",
            )

    def test_gchat_sincroniza_chave_quando_epoch_muda(self):
        with tempfile.TemporaryDirectory() as td, patch.object(grupos_cliente, "DIR_CLIENTE", td):
            estado = EstadoCliente(user_id="bob")
            chave = gerar_chave_grupo()
            guardar_chave_grupo("bob", "g1", chave, "segredo123", epoch=2)

            sincronizada = _sincronizar_chave_epoch_grupo(
                estado,
                group_id="g1",
                password="segredo123",
                epoch_chat=1,
                epoch_servidor=2,
            )
            self.assertIsNotNone(sincronizada)
            chave_lida, epoch_lida = sincronizada
            self.assertEqual(chave_lida, chave)
            self.assertEqual(epoch_lida, 2)

            self.assertIsNone(
                _sincronizar_chave_epoch_grupo(
                    estado,
                    group_id="g1",
                    password="segredo123",
                    epoch_chat=2,
                    epoch_servidor=3,
                )
            )


class _StubInfoGrupo:
    def __init__(self, resposta):
        self.resposta = resposta

    def info_grupo(self, group_id):
        return dict(self.resposta, group_id=group_id)


class TestGestaoGrupos(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.grupos = Grupos(str(Path(self._tmp.name) / "grupos.json"))

    def tearDown(self):
        self._tmp.cleanup()

    def test_admin_adiciona_e_remove_membros(self):
        gid = self.grupos.criar("equipa", "alice")
        self.assertEqual(self.grupos.get(gid)["key_epoch"], 1)
        self.assertTrue(self.grupos.adicionar_membro(gid, "bob", "alice"))
        self.assertIn("bob", self.grupos.membros(gid))

        self.assertTrue(self.grupos.remover_membro(gid, "bob", "alice"))
        self.assertNotIn("bob", self.grupos.membros(gid))
        self.assertEqual(self.grupos.get(gid)["key_epoch"], 2)

    def test_nao_admin_nao_adiciona_membro(self):
        gid = self.grupos.criar("equipa", "alice")
        self.assertFalse(self.grupos.adicionar_membro(gid, "carol", "bob"))
        self.assertNotIn("carol", self.grupos.membros(gid))

    def test_membro_nao_pode_sair_sem_admin(self):
        gid = self.grupos.criar("equipa", "alice")
        self.grupos.adicionar_membro(gid, "bob", "alice")

        self.assertFalse(self.grupos.remover_membro(gid, "bob", "bob"))
        self.assertIn("bob", self.grupos.membros(gid))

    def test_admin_nao_pode_remover_se_a_si_mesmo(self):
        gid = self.grupos.criar("equipa", "alice")
        self.grupos.adicionar_membro(gid, "bob", "alice")

        self.assertFalse(self.grupos.remover_membro(gid, "alice", "alice"))
        self.assertEqual(self.grupos.get(gid)["admin"], "alice")
        self.assertIn("alice", self.grupos.membros(gid))

    def test_transferir_admin_para_membro_existente(self):
        gid = self.grupos.criar("equipa", "alice")
        self.grupos.adicionar_membro(gid, "bob", "alice")

        self.assertTrue(self.grupos.transferir_admin(gid, "alice", "bob"))
        self.assertEqual(self.grupos.get(gid)["admin"], "bob")

    def test_rpc_remocao_exige_rekey_para_restantes(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        ctx.grupos.adicionar_membro(gid, "bob", "alice")
        ctx.grupos.adicionar_membro(gid, "carol", "alice")

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {"tipo": REMOVER_MEMBRO, "group_id": gid, "membro": "bob"},
            REMOVER_MEMBRO,
        )
        self.assertEqual(resposta["tipo"], "erro")
        self.assertIn("bob", ctx.grupos.membros(gid))

        envelope_carol = {"sender": "alice", "receiver": "carol", "ct": "opaco"}
        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {
                "tipo": REMOVER_MEMBRO,
                "group_id": gid,
                "membro": "bob",
                "key_epoch": 2,
                "rekey_envelopes": {"carol": envelope_carol},
            },
            REMOVER_MEMBRO,
        )
        self.assertEqual(resposta["tipo"], "ok")
        self.assertNotIn("bob", ctx.grupos.membros(gid))
        self.assertEqual(ctx.grupos.get(gid)["key_epoch"], 2)
        self.assertEqual(resposta["key_epoch"], 2)
        self.assertEqual(ctx.mailbox.list_all("carol")[0]["envelope"], envelope_carol)

    def test_rpc_remocao_rejeita_epoch_incorreta(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        ctx.grupos.adicionar_membro(gid, "bob", "alice")
        ctx.grupos.adicionar_membro(gid, "carol", "alice")

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {
                "tipo": REMOVER_MEMBRO,
                "group_id": gid,
                "membro": "bob",
                "key_epoch": 3,
                "rekey_envelopes": {
                    "carol": {"sender": "alice", "receiver": "carol", "ct": "opaco"}
                },
            },
            REMOVER_MEMBRO,
        )

        self.assertEqual(resposta["tipo"], "erro")
        self.assertIn("bob", ctx.grupos.membros(gid))
        self.assertEqual(ctx.grupos.get(gid)["key_epoch"], 1)

    def test_rpc_rotacionar_chave_incrementa_epoch_e_distribui_rekey(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        ctx.grupos.adicionar_membro(gid, "bob", "alice")
        ctx.grupos.adicionar_membro(gid, "carol", "alice")
        env_bob = {"sender": "alice", "receiver": "bob", "ct": "bob"}
        env_carol = {"sender": "alice", "receiver": "carol", "ct": "carol"}

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {
                "tipo": ROTACIONAR_GRUPO,
                "group_id": gid,
                "key_epoch": 2,
                "rekey_envelopes": {"bob": env_bob, "carol": env_carol},
            },
            ROTACIONAR_GRUPO,
        )

        self.assertEqual(resposta["tipo"], "ok")
        self.assertEqual(resposta["key_epoch"], 2)
        self.assertEqual(ctx.grupos.get(gid)["key_epoch"], 2)
        self.assertEqual(ctx.mailbox.list_all("bob")[0]["envelope"], env_bob)
        self.assertEqual(ctx.mailbox.list_all("carol")[0]["envelope"], env_carol)

    def test_rpc_gsair_membro_notifica_admin_sem_remover(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("bob", ligacao)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        ctx.grupos.adicionar_membro(gid, "bob", "alice")

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {"tipo": PEDIR_SAIDA_GRUPO, "group_id": gid},
            PEDIR_SAIDA_GRUPO,
        )

        self.assertEqual(resposta["tipo"], "ok")
        self.assertFalse(resposta["admin_transferido"])
        self.assertEqual(ctx.grupos.get(gid)["admin"], "alice")
        self.assertIn("bob", ctx.grupos.membros(gid))
        notificacoes = ctx.mailbox.list_all("alice")
        self.assertEqual(notificacoes[0]["tipo"], "grupo_saida_pedida")
        self.assertEqual(notificacoes[0]["membro"], "bob")

    def test_rpc_gsair_admin_transfere_para_membro_mais_antigo(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        ctx.grupos.adicionar_membro(gid, "bob", "alice")
        ctx.grupos.adicionar_membro(gid, "carol", "alice")

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {"tipo": PEDIR_SAIDA_GRUPO, "group_id": gid},
            PEDIR_SAIDA_GRUPO,
        )

        self.assertEqual(resposta["tipo"], "ok")
        self.assertTrue(resposta["admin_transferido"])
        self.assertEqual(resposta["novo_admin"], "bob")
        self.assertEqual(ctx.grupos.get(gid)["admin"], "bob")
        self.assertIn("alice", ctx.grupos.membros(gid))
        notificacoes = ctx.mailbox.list_all("bob")
        self.assertEqual(notificacoes[0]["tipo"], "grupo_saida_pedida")
        self.assertTrue(notificacoes[0]["admin_transferido"])

    def test_novo_admin_finaliza_saida_do_admin_antigo_com_rekey(self):
        ctx = create_server_context(self._tmp.name)
        ligacao_alice = object()
        ligacao_bob = object()
        ctx.sessions.bind("alice", ligacao_alice)  # type: ignore[arg-type]
        ctx.sessions.bind("bob", ligacao_bob)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        ctx.grupos.adicionar_membro(gid, "bob", "alice")
        ctx.grupos.adicionar_membro(gid, "carol", "alice")

        handle_groups(
            ctx,
            ligacao_alice,  # type: ignore[arg-type]
            {"tipo": PEDIR_SAIDA_GRUPO, "group_id": gid},
            PEDIR_SAIDA_GRUPO,
        )

        envelope_carol = {"sender": "bob", "receiver": "carol", "ct": "nova_chave"}
        _, resposta = handle_groups(
            ctx,
            ligacao_bob,  # type: ignore[arg-type]
            {
                "tipo": REMOVER_MEMBRO,
                "group_id": gid,
                "membro": "alice",
                "key_epoch": 2,
                "rekey_envelopes": {"carol": envelope_carol},
            },
            REMOVER_MEMBRO,
        )

        self.assertEqual(resposta["tipo"], "ok")
        self.assertNotIn("alice", ctx.grupos.membros(gid))
        self.assertEqual(ctx.grupos.get(gid)["admin"], "bob")
        self.assertEqual(ctx.grupos.get(gid)["key_epoch"], 2)

    def test_rpc_enviar_grupo_exige_epoch_atual(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        gid = ctx.grupos.criar("equipa", "alice")
        chave = gerar_chave_grupo()
        msg_epoch_1 = criar_mensagem_grupo(
            grupo_id=gid,
            sender_id="alice",
            chave_grupo=chave,
            sender_sign_priv=self._sign_priv(),
            texto="ola",
            epoch=1,
        )
        msg_epoch_2 = criar_mensagem_grupo(
            grupo_id=gid,
            sender_id="alice",
            chave_grupo=chave,
            sender_sign_priv=self._sign_priv(),
            texto="ola",
            epoch=2,
        )

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {"tipo": ENVIAR_GRUPO, "group_id": gid, "msg_cifrada": msg_epoch_1},
            ENVIAR_GRUPO,
        )
        self.assertEqual(resposta["tipo"], "ok")

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {"tipo": ENVIAR_GRUPO, "group_id": gid, "msg_cifrada": msg_epoch_2},
            ENVIAR_GRUPO,
        )
        self.assertEqual(resposta["tipo"], "erro")

    def test_rpc_adicao_exige_key_envelope_antes_de_adicionar(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        self._registar_utilizador(ctx, "bob")
        gid = ctx.grupos.criar("equipa", "alice")

        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {"tipo": ADICIONAR_MEMBRO, "group_id": gid, "membro": "bob"},
            ADICIONAR_MEMBRO,
        )
        self.assertEqual(resposta["tipo"], "erro")
        self.assertNotIn("bob", ctx.grupos.membros(gid))

        envelope_bob = {"sender": "alice", "receiver": "bob", "ct": "opaco"}
        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {
                "tipo": ADICIONAR_MEMBRO,
                "group_id": gid,
                "membro": "bob",
                "key_envelope": envelope_bob,
            },
            ADICIONAR_MEMBRO,
        )
        self.assertEqual(resposta["tipo"], "ok")
        self.assertIn("bob", ctx.grupos.membros(gid))
        self.assertEqual(ctx.mailbox.list_all("bob")[1]["envelope"], envelope_bob)

    def test_historico_de_grupos_oculta_envelopes_sensiveis(self):
        ctx = create_server_context(self._tmp.name)
        ligacao = object()
        ctx.sessions.bind("alice", ligacao)  # type: ignore[arg-type]
        self._registar_utilizador(ctx, "bob")
        self._registar_utilizador(ctx, "carol")

        gid = ctx.grupos.criar("equipa", "alice")
        envelope_bob = {"sender": "alice", "receiver": "bob", "ct": "segredo_bob"}
        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {
                "tipo": ADICIONAR_MEMBRO,
                "group_id": gid,
                "membro": "bob",
                "key_envelope": envelope_bob,
            },
            ADICIONAR_MEMBRO,
        )
        self.assertEqual(resposta["tipo"], "ok")

        ctx.grupos.adicionar_membro(gid, "carol", "alice")
        rekey_envelopes = {
            "carol": {"sender": "alice", "receiver": "carol", "ct": "segredo_carol"}
        }
        _, resposta = handle_groups(
            ctx,
            ligacao,  # type: ignore[arg-type]
            {
                "tipo": REMOVER_MEMBRO,
                "group_id": gid,
                "membro": "bob",
                "key_epoch": 2,
                "rekey_envelopes": rekey_envelopes,
            },
            REMOVER_MEMBRO,
        )
        self.assertEqual(resposta["tipo"], "ok")

        historico_path = Path(self._tmp.name) / "historico.log"
        linhas = [json.loads(linha) for linha in historico_path.read_text(encoding="utf-8").splitlines()]
        eventos = [linha["evento"] for linha in linhas]
        self.assertIn("grupo_membro_adicionado", eventos)
        self.assertIn("grupo_membro_removido", eventos)

        texto_total = historico_path.read_text(encoding="utf-8")
        self.assertNotIn("segredo_bob", texto_total)
        self.assertNotIn("segredo_carol", texto_total)
        self.assertNotIn("rekey_envelopes", texto_total)
        removido = next(linha for linha in linhas if linha["evento"] == "grupo_membro_removido")
        self.assertEqual(removido["detalhes"]["rekey_destinatarios"], 1)
        self.assertEqual(removido["detalhes"]["rekey_destinatarios_ids"], ["carol"])

    def _registar_utilizador(self, ctx, user_id: str) -> None:
        sign_priv, sign_pub = gerar_par_assinatura()
        dh_priv, dh_pub = gerar_par_diffie_hellman()
        self.assertTrue(
            ctx.auth.register(
                user_id,
                "segredo123",
                chave_publica_para_b64(sign_pub),
                chave_publica_para_b64(dh_pub),
            )[0]
        )
        _ = (sign_priv, dh_priv)

    def _sign_priv(self):
        sign_priv, _ = gerar_par_assinatura()
        return sign_priv


if __name__ == "__main__":
    correr_testes(__name__)
