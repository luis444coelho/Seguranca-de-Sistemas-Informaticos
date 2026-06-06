"""Diretório de chaves públicas e certificados PKI.

Responsabilidade:
- Devolver as chaves públicas e o certificado de um utilizador.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common.pki import Certificate
from server import repositorio


@dataclass(frozen=True, slots=True)
class PublicKeys:
    sign_pub: str
    dh_pub: str
    certificado: Certificate | None = None  # None em registos legados sem PKI


class Directory:
    def __init__(self, path: str, *, db_path: str | None = None):
        self._db_path = str(Path(db_path) if db_path else Path(path) / "servidor.db")
        repositorio.inicializar_bd(db_path=self._db_path)

    def get(self, user_id: str) -> PublicKeys | None:
        """Devolve as chaves públicas e certificado de um utilizador, ou None."""
        utilizador = repositorio.get_utilizador(user_id, db_path=self._db_path)
        if utilizador is None:
            return None

        cert: Certificate | None = None
        cert_dict: dict[str, Any] | None = utilizador.get("certificado")
        if cert_dict is not None:
            try:
                cert = Certificate.from_dict(cert_dict)
            except (ValueError, KeyError):
                cert = None

        return PublicKeys(
            sign_pub=utilizador["chave_assinatura"],
            dh_pub=utilizador["chave_dh"],
            certificado=cert,
        )
