"""Autenticação no servidor.

Responsabilidade:
- Registar utilizadores (emite certificado PKI via CA)
- Validar credenciais no login
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

from common.crypto import hash_password, verificar_password
from common.limites import validar_password_basica, validar_user_id
from common.pki import Certificate
from server.historico import HistoricoEventos
from server import repositorio


class Auth:
    def __init__(
        self,
        path: str,
        ca=None,
        *,
        db_path: str | None = None,
        max_failed_attempts: int = 5,
        lock_seconds: int = 60,
        max_failed_attempts_por_origem: int = 20,
        bloquear_por_origem: bool = False,
        backoff_base_seconds: float = 0.05,
        backoff_max_seconds: float = 1.0,
        estado_ttl_seconds: int = 3600,
        max_entradas_user: int = 10_000,
        max_entradas_origem: int = 10_000,
        historico: HistoricoEventos | None = None,
    ):
        """
        Args:
            path: directório base do servidor.
            ca:   instância de CA para emissão de certificados.
                  Se None, o registo não emite certificado (modo legado).
            db_path: caminho da BD SQLite. Se None, usa <path>/servidor.db.
            max_failed_attempts: nº de falhas consecutivas até bloquear login.
            lock_seconds: duração do bloqueio temporário.
            max_failed_attempts_por_origem: limite de falhas por origem (IP).
            bloquear_por_origem: quando True, activa bloqueio temporário por origem.
            backoff_base_seconds: atraso base por falhas consecutivas da mesma origem.
            backoff_max_seconds: atraso máximo por tentativa.
            estado_ttl_seconds: idade máxima de entradas inactivas de rate-limit.
            max_entradas_user: limite máximo de entradas de utilizador em memória.
            max_entradas_origem: limite máximo de entradas de origem em memória.
        """
        self._ca = ca
        self._db_path = str(Path(db_path) if db_path else Path(path) / "servidor.db")
        self._max_failed_attempts = max(1, int(max_failed_attempts))
        self._lock_seconds = max(1, int(lock_seconds))
        self._max_failed_attempts_por_origem = max(1, int(max_failed_attempts_por_origem))
        self._bloquear_por_origem = bool(bloquear_por_origem)
        self._backoff_base_seconds = max(0.0, float(backoff_base_seconds))
        self._backoff_max_seconds = max(self._backoff_base_seconds, float(backoff_max_seconds))
        self._estado_ttl_seconds = max(60, int(estado_ttl_seconds))
        self._max_entradas_user = max(10, int(max_entradas_user))
        self._max_entradas_origem = max(10, int(max_entradas_origem))
        self._historico = historico

        # Estado de rate limiting por utilizador (em memória).
        self._rl_lock = threading.Lock()
        self._falhas_por_user: dict[str, int] = {}
        self._bloqueado_ate: dict[str, float] = {}
        self._atividade_user: dict[str, float] = {}

        # Estado de rate limiting por origem (IP).
        self._falhas_por_origem: dict[str, int] = {}
        self._origem_bloqueada_ate: dict[str, float] = {}
        self._atividade_origem: dict[str, float] = {}

        repositorio.inicializar_bd(db_path=self._db_path)

    def _registar_historico(
        self,
        evento: str,
        *,
        utilizador: str | None,
        origem: str | None = None,
        sucesso: bool | None = None,
        detalhes: dict | None = None,
    ) -> None:
        if self._historico is None:
            return
        self._historico.registar(
            evento,
            utilizador=utilizador,
            origem=self._normalizar_origem(origem) if origem is not None else None,
            sucesso=sucesso,
            detalhes=detalhes,
        )

    @staticmethod
    def _normalizar_origem(origem: str | None) -> str:
        if not origem:
            return "desconhecida"
        return origem.strip() or "desconhecida"

    @staticmethod
    def _podar_por_capacidade(
        atividade: dict[str, float],
        max_entradas: int,
        *estruturas: dict,
    ) -> None:
        excesso = len(atividade) - max_entradas
        if excesso <= 0:
            return
        antigos = sorted(atividade.items(), key=lambda kv: kv[1])[:excesso]
        for chave, _ in antigos:
            atividade.pop(chave, None)
            for d in estruturas:
                d.pop(chave, None)

    def _limpar_estado_rate_limit(self, agora: float) -> None:
        # Limpar bloqueios expirados
        for user_id, ts in list(self._bloqueado_ate.items()):
            if ts <= agora:
                self._bloqueado_ate.pop(user_id, None)

        for origem, ts in list(self._origem_bloqueada_ate.items()):
            if ts <= agora:
                self._origem_bloqueada_ate.pop(origem, None)

        # Limpar entradas inactivas por TTL
        ttl = self._estado_ttl_seconds

        for user_id, ts in list(self._atividade_user.items()):
            if (agora - ts) > ttl:
                self._atividade_user.pop(user_id, None)
                self._falhas_por_user.pop(user_id, None)
                self._bloqueado_ate.pop(user_id, None)

        for origem, ts in list(self._atividade_origem.items()):
            if (agora - ts) > ttl:
                self._atividade_origem.pop(origem, None)
                self._falhas_por_origem.pop(origem, None)
                self._origem_bloqueada_ate.pop(origem, None)

        # Limitar dimensão total em memória
        self._podar_por_capacidade(
            self._atividade_user,
            self._max_entradas_user,
            self._falhas_por_user,
            self._bloqueado_ate,
        )
        self._podar_por_capacidade(
            self._atividade_origem,
            self._max_entradas_origem,
            self._falhas_por_origem,
            self._origem_bloqueada_ate,
        )

    def _esta_bloqueado(self, user_id: str, origem: str | None) -> bool:
        origem_norm = self._normalizar_origem(origem)
        agora = time.time()
        with self._rl_lock:
            self._limpar_estado_rate_limit(agora)

            ts = self._bloqueado_ate.get(user_id, 0.0)
            ts_origem = self._origem_bloqueada_ate.get(origem_norm, 0.0)
            if ts > agora:
                return True
            if self._bloquear_por_origem and ts_origem > agora:
                return True

            self._atividade_user[user_id] = agora
            self._atividade_origem[origem_norm] = agora

            return False

    def _registar_falha(self, user_id: str, origem: str | None) -> float:
        origem_norm = self._normalizar_origem(origem)
        agora = time.time()
        with self._rl_lock:
            self._limpar_estado_rate_limit(agora)

            falhas_user = self._falhas_por_user.get(user_id, 0) + 1
            if falhas_user >= self._max_failed_attempts:
                self._bloqueado_ate[user_id] = agora + self._lock_seconds
                self._falhas_por_user[user_id] = 0
            else:
                self._falhas_por_user[user_id] = falhas_user
            self._atividade_user[user_id] = agora

            falhas_origem = self._falhas_por_origem.get(origem_norm, 0) + 1
            if self._bloquear_por_origem and falhas_origem >= self._max_failed_attempts_por_origem:
                self._origem_bloqueada_ate[origem_norm] = agora + self._lock_seconds
                self._falhas_por_origem[origem_norm] = 0
            else:
                self._falhas_por_origem[origem_norm] = falhas_origem
            self._atividade_origem[origem_norm] = agora

            self._podar_por_capacidade(
                self._atividade_user,
                self._max_entradas_user,
                self._falhas_por_user,
                self._bloqueado_ate,
            )
            self._podar_por_capacidade(
                self._atividade_origem,
                self._max_entradas_origem,
                self._falhas_por_origem,
                self._origem_bloqueada_ate,
            )

        if self._backoff_base_seconds <= 0:
            return 0.0
        atraso = min(
            self._backoff_max_seconds,
            self._backoff_base_seconds * (2 ** max(0, falhas_origem - 1)),
        )
        return atraso

    def _registar_sucesso(self, user_id: str, origem: str | None) -> None:
        origem_norm = self._normalizar_origem(origem)
        with self._rl_lock:
            agora = time.time()
            self._limpar_estado_rate_limit(agora)

            self._falhas_por_user.pop(user_id, None)
            self._bloqueado_ate.pop(user_id, None)
            self._atividade_user[user_id] = agora

            # Não limpar falhas por origem em sucesso para evitar que um atacante
            # esconda o padrão num endpoint partilhado (NAT/proxy).
            self._atividade_origem[origem_norm] = agora

    @staticmethod
    def validar_password(password: str) -> str | None:
        """Valida política mínima de password."""
        return validar_password_basica(password)

    def register(
        self,
        user_id: str,
        password: str,
        sign_pub: str,
        dh_pub: str,
    ) -> tuple[bool, Certificate | None]:
        """Regista utilizador, emite certificado PKI e guarda na BD.

        Devolve (sucesso, certificado_ou_None).
        """
        motivo_user = validar_user_id(user_id)
        if motivo_user is not None:
            self._registar_historico(
                "registo_rejeitado",
                utilizador=user_id,
                sucesso=False,
                detalhes={"motivo": motivo_user},
            )
            return False, None

        motivo_password = self.validar_password(password)
        if motivo_password is not None:
            self._registar_historico(
                "registo_rejeitado",
                utilizador=user_id,
                sucesso=False,
                detalhes={"motivo": motivo_password},
            )
            return False, None

        cert: Certificate | None = None
        if self._ca is not None:
            cert = self._ca.emitir(user_id, sign_pub, dh_pub)

        ok = repositorio.registar_utilizador(
            user_id,
            hash_password(password),
            sign_pub,
            dh_pub,
            certificado=cert.to_dict() if cert is not None else None,
            db_path=self._db_path,
        )
        if not ok:
            self._registar_historico(
                "registo_rejeitado",
                utilizador=user_id,
                sucesso=False,
                detalhes={"motivo": "utilizador_existente_ou_invalido"},
            )
            return False, None
        self._registar_historico(
            "registo_sucesso",
            utilizador=user_id,
            sucesso=True,
            detalhes={"tem_certificado": cert is not None},
        )
        return True, cert

    def login(self, user_id: str, password: str, *, origem: str | None = None) -> bool:
        """Valida credenciais no login."""
        if self._esta_bloqueado(user_id, origem):
            self._registar_historico(
                "login_bloqueado",
                utilizador=user_id,
                origem=origem,
                sucesso=False,
            )
            return False

        utilizador = repositorio.get_utilizador(user_id, db_path=self._db_path)
        if utilizador is None:
            atraso = self._registar_falha(user_id, origem)
            self._registar_historico(
                "login_falhado",
                utilizador=user_id,
                origem=origem,
                sucesso=False,
                detalhes={"motivo": "utilizador_inexistente", "atraso": atraso},
            )
            if atraso > 0:
                time.sleep(atraso)
            return False

        hash_guardado = utilizador["hash_password"]
        if verificar_password(password, hash_guardado):
            self._registar_sucesso(user_id, origem)
            self._registar_historico(
                "login_sucesso",
                utilizador=user_id,
                origem=origem,
                sucesso=True,
            )
            return True

        atraso = self._registar_falha(user_id, origem)
        self._registar_historico(
            "login_falhado",
            utilizador=user_id,
            origem=origem,
            sucesso=False,
            detalhes={"motivo": "password_invalida", "atraso": atraso},
        )
        if atraso > 0:
            time.sleep(atraso)
        return False

    def atualizar_chaves(
        self,
        user_id: str,
        sign_pub: str,
        dh_pub: str,
        certificado: dict,
    ) -> bool:
        return repositorio.atualizar_chaves(
            user_id,
            sign_pub,
            dh_pub,
            certificado=certificado,
            db_path=self._db_path,
        )