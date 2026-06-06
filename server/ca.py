"""
CA (Certification Authority) do servidor.
"""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from common.crypto import (
    gerar_par_assinatura,
    chave_privada_para_b64,
    chave_publica_para_b64,
    b64_para_priv_ed25519,
)
import json

from common.pki import Certificate, RevocationList, emitir_certificado, emitir_crl


_CA_PRIV_FICHEIRO = "ca_priv.b64"
_CA_PUB_FICHEIRO  = "ca_pub.b64"
_CRL_FICHEIRO     = "crl.json"


class CA:
    """Autoridade de Certificação self-signed do servidor."""

    def __init__(self, dir_servidor: str):
        self._dir = Path(dir_servidor)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._priv, self._pub = self._carregar_ou_criar()
        self._crl = self._carregar_ou_criar_crl()

    # ------------------------------------------------------------------
    # API pública
    # ------------------------------------------------------------------

    @property
    def pub_b64(self) -> str:
        """Chave pública da CA em base64 (para distribuir a clientes)."""
        return chave_publica_para_b64(self._pub)

    def emitir(
        self,
        subject: str,
        sign_pub_b64: str,
        dh_pub_b64: str | None = None,
    ) -> Certificate:
        """Emite um certificado para `subject`.

        Usado no registo de utilizadores e para o próprio servidor.
        """
        return emitir_certificado(
            ca_priv=self._priv,
            subject=subject,
            sign_pub=sign_pub_b64,
            dh_pub=dh_pub_b64,
        )

    def emitir_cert_servidor(self, server_sign_pub_b64: str) -> Certificate:
        """Emite o certificado do servidor (sem chave DH)."""
        return emitir_certificado(
            ca_priv=self._priv,
            subject="server",
            sign_pub=server_sign_pub_b64,
            dh_pub=None,
        )

    def crl_dict(self) -> dict:
        """CRL actual assinada (para enviar aos clientes)."""
        return self._crl.to_dict()

    def revogar(
        self,
        subject: str,
        motivo: str | None = None,
        issued_at: int | None = None,
        sign_pub: str | None = None,
        dh_pub: str | None = None,
    ) -> None:
        """Revoga um certificado por subject e actualiza a CRL."""
        entrada = {
            "subject": subject,
            "revoked_at": int(time.time()),
        }
        if issued_at is not None:
            entrada["issued_at"] = int(issued_at)
        if sign_pub:
            entrada["sign_pub"] = sign_pub
        if dh_pub:
            entrada["dh_pub"] = dh_pub
        if motivo:
            entrada["motivo"] = motivo

        revogados = list(self._crl.revoked)
        revogados.append(entrada)
        self._crl = emitir_crl(ca_priv=self._priv, revoked=revogados)
        self._guardar_crl(self._crl)

    # ------------------------------------------------------------------
    # Persistência da chave da CA
    # ------------------------------------------------------------------

    def _carregar_ou_criar(self) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        priv_path = self._dir / _CA_PRIV_FICHEIRO
        pub_path  = self._dir / _CA_PUB_FICHEIRO

        if priv_path.exists():
            priv = b64_para_priv_ed25519(priv_path.read_text(encoding="utf-8").strip())
            pub  = priv.public_key()
            return priv, pub

        # Primeira execução: gerar e persistir
        priv, pub = gerar_par_assinatura()

        priv_path.write_text(chave_privada_para_b64(priv), encoding="utf-8")
        pub_path.write_text(chave_publica_para_b64(pub),   encoding="utf-8")

        # Restringir permissões da chave privada (apenas owner pode ler)
        try:
            os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass  # Windows ou sistemas de ficheiros sem suporte a chmod

        print(f"[CA] Chave da CA gerada e guardada em '{self._dir}'")
        print(f"[CA] Chave pública da CA: {chave_publica_para_b64(pub)}")
        return priv, pub

    def _carregar_ou_criar_crl(self) -> RevocationList:
        path = self._dir / _CRL_FICHEIRO
        if path.exists():
            try:
                crl = RevocationList.from_dict(
                    json.loads(path.read_text(encoding="utf-8"))
                )
                crl.verificar(self._pub)
                return crl
            except Exception:
                pass
        crl = emitir_crl(ca_priv=self._priv, revoked=[])
        self._guardar_crl(crl)
        return crl

    def _guardar_crl(self, crl: RevocationList) -> None:
        path = self._dir / _CRL_FICHEIRO
        path.write_text(
            json.dumps(crl.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
