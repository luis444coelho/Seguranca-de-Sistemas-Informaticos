"""Stub do cliente — RPC síncrono sobre o servidor."""

from __future__ import annotations

import socket
from concurrent.futures import CancelledError, TimeoutError as TimeoutFuture
from typing import Callable

from common.config import HOST_PADRAO, PORTO_PADRAO
from common.mensagens import (
    REGISTAR, LOGIN, OBTER_CHAVES,
    ENVIAR, BUSCAR_OFFLINE, ENTREGAR, ACK_ENTREGA,
    LISTAR_UTILIZADORES, ROTACIONAR_CHAVES,
    CRIAR_GRUPO, ADICIONAR_MEMBRO, REMOVER_MEMBRO,
    ROTACIONAR_GRUPO, PEDIR_SAIDA_GRUPO, LISTAR_GRUPOS, INFO_GRUPO, ENVIAR_GRUPO,
    ENTREGAR_GRUPO,
)
from common.secure_channel.client import client_handshake
from client.demux import ClientConnection

TIMEOUT_RPC = 10


class StubServidor:
    def __init__(self, host: str = HOST_PADRAO, porto: int = PORTO_PADRAO):
        self._host  = host
        self._porto = porto
        self._conn: ClientConnection | None = None
        self._ao_receber_push: Callable[[dict], None] | None = None
        self._ao_receber_grupo: Callable[[dict], None] | None = None

    def ligar(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self._host, self._porto))
        sessao = client_handshake(sock, user_id="anon")
        self._conn = ClientConnection(sessao)
        self._conn.registar_callback(ENTREGAR,       self._tratar_push)
        self._conn.registar_callback(ENTREGAR_GRUPO, self._tratar_push_grupo)
        self._conn.registar_callback("grupo_adicionado", self._tratar_grupo_adicionado)
        self._conn.registar_callback("grupo_saida_pedida", self._tratar_grupo_saida_pedida)

    def fechar(self) -> None:
        if self._conn:
            self._conn.fechar()
            self._conn = None

    def registar_handler_push(self, fn: Callable[[dict], None]) -> None:
        self._ao_receber_push = fn

    def registar_handler_grupo(self, fn: Callable[[dict], None]) -> None:
        self._ao_receber_grupo = fn

    @property
    def ligado(self) -> bool:
        return self._conn is not None and not self._conn.encerrado

    # ── RPCs directos ─────────────────────────────────────────────────

    def registar(self, utilizador, password, chave_assinatura, chave_dh):
        return self._pedido(REGISTAR, {"utilizador": utilizador, "password": password,
            "chave_assinatura": chave_assinatura, "chave_dh": chave_dh})

    def login(self, utilizador, password):
        return self._pedido(LOGIN, {"utilizador": utilizador, "password": password})

    def obter_chaves(self, utilizador):
        return self._pedido(OBTER_CHAVES, {"utilizador": utilizador})

    def enviar_envelope(self, destinatario, envelope):
        return self._pedido(ENVIAR, {"destinatario": destinatario, "envelope": envelope})

    def buscar_offline(self):
        return self._pedido(BUSCAR_OFFLINE)

    def listar_utilizadores(self):
        return self._pedido(LISTAR_UTILIZADORES)

    def rotacionar_chaves(self, chave_assinatura: str, chave_dh: str) -> dict:
        return self._pedido(
            ROTACIONAR_CHAVES,
            {"chave_assinatura": chave_assinatura, "chave_dh": chave_dh},
        )

    def ack_entrega(self, msg_id: str) -> None:
        """Confirma tratamento local de uma mensagem durável."""
        if self._conn and not self._conn.encerrado and msg_id:
            self._conn.enviar_sem_resposta({"tipo": ACK_ENTREGA, "msg_id": msg_id})

    # ── RPCs de grupos ────────────────────────────────────────────────

    def criar_grupo(self, nome: str) -> dict:
        return self._pedido(CRIAR_GRUPO, {"nome": nome})

    def adicionar_membro_grupo(
        self,
        group_id: str,
        membro: str,
        key_envelope: dict | None = None,
    ) -> dict:
        corpo = {"group_id": group_id, "membro": membro}
        if key_envelope is not None:
            corpo["key_envelope"] = key_envelope
        return self._pedido(ADICIONAR_MEMBRO, corpo)

    def remover_membro_grupo(
        self,
        group_id: str,
        membro: str,
        key_epoch: int | None = None,
        rekey_envelopes: dict | None = None,
    ) -> dict:
        corpo = {"group_id": group_id, "membro": membro}
        if key_epoch is not None:
            corpo["key_epoch"] = key_epoch
        if rekey_envelopes is not None:
            corpo["rekey_envelopes"] = rekey_envelopes
        return self._pedido(REMOVER_MEMBRO, corpo)

    def rotacionar_chave_grupo(
        self,
        group_id: str,
        key_epoch: int,
        rekey_envelopes: dict | None = None,
    ) -> dict:
        corpo = {"group_id": group_id, "key_epoch": key_epoch}
        if rekey_envelopes is not None:
            corpo["rekey_envelopes"] = rekey_envelopes
        return self._pedido(ROTACIONAR_GRUPO, corpo)

    def pedir_saida_grupo(self, group_id: str) -> dict:
        return self._pedido(PEDIR_SAIDA_GRUPO, {"group_id": group_id})

    def listar_grupos(self) -> dict:
        return self._pedido(LISTAR_GRUPOS)

    def info_grupo(self, group_id: str) -> dict:
        return self._pedido(INFO_GRUPO, {"group_id": group_id})

    def enviar_grupo(self, group_id: str, msg_cifrada: dict) -> dict:
        return self._pedido(ENVIAR_GRUPO, {"group_id": group_id, "msg_cifrada": msg_cifrada})

    # ── Internos ──────────────────────────────────────────────────────

    def _pedido(self, tipo, corpo=None):
        if not self._conn or self._conn.encerrado:
            raise ConnectionError("Não está ligado ao servidor")
        mensagem = {"tipo": tipo}
        if corpo:
            mensagem.update(corpo)
        future = self._conn.enviar_pedido(mensagem)
        try:
            return future.result(timeout=TIMEOUT_RPC)
        except TimeoutFuture:
            raise ConnectionError(f"Timeout ao aguardar '{tipo}'")
        except CancelledError:
            raise ConnectionError("Pedido cancelado")

    def _tratar_push(self, mensagem: dict) -> None:
        if self._ao_receber_push:
            self._ao_receber_push(mensagem)
        else:
            print(f"\n[{mensagem.get('remetente','?')}]: {mensagem.get('envelope', mensagem)}")
            print("> ", end="", flush=True)

    def _tratar_push_grupo(self, mensagem: dict) -> None:
        if self._ao_receber_grupo:
            self._ao_receber_grupo(mensagem)
        elif self._ao_receber_push:
            # Fallback: tratar como push normal se não houver handler de grupo
            self._ao_receber_push(mensagem)

    def _tratar_grupo_adicionado(self, mensagem: dict) -> None:
        """Notificação de que fomos adicionados a um grupo."""
        if self._ao_receber_push:
            self._ao_receber_push({"tipo": "grupo_adicionado", **mensagem})

    def _tratar_grupo_saida_pedida(self, mensagem: dict) -> None:
        """Notificação para o admin finalizar uma saída com rekey."""
        if self._ao_receber_push:
            self._ao_receber_push({"tipo": "grupo_saida_pedida", **mensagem})
