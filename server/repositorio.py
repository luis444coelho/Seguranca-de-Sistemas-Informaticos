"""
Repositório de dados do servidor (SQLite).

Nunca são guardados: chaves privadas, passwords em plaintext ou conteúdo de mensagens.

O servidor guarda apenas:
    - username
    - hash da password (Scrypt)
    - chave pública Ed25519 (assinatura)
    - chave pública X25519 (troca de chaves)
    - certificado PKI emitido pela CA (JSON serializado)
"""

import json
import sqlite3
from pathlib import Path
from typing import Any

CAMINHO_BD = Path("dados_servidor") / "servidor.db"


def _resolver_caminho_bd(db_path: str | Path | None = None) -> Path:
    if db_path is None:
        return CAMINHO_BD
    return Path(db_path)


def _ligacao(db_path: str | Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(_resolver_caminho_bd(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def inicializar_bd(db_path: str | Path | None = None) -> None:
    """Cria a base de dados e as tabelas se ainda não existirem."""
    caminho = _resolver_caminho_bd(db_path)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    with _ligacao(caminho) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS utilizadores (
                username          TEXT PRIMARY KEY,
                hash_password     TEXT NOT NULL,
                chave_assinatura  TEXT NOT NULL,
                chave_dh          TEXT NOT NULL,
                certificado       TEXT
            )
            """
        )
        # Migração não destrutiva: adicionar coluna se não existir (BD antiga)
        try:
            conn.execute("ALTER TABLE utilizadores ADD COLUMN certificado TEXT")
        except sqlite3.OperationalError:
            pass  # Coluna já existe


def registar_utilizador(
    username: str,
    hash_password: str,
    chave_assinatura: str,
    chave_dh: str,
    certificado: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> bool:
    """Regista um novo utilizador. Devolve False se o username já existe."""
    inicializar_bd(db_path=db_path)
    cert_json = json.dumps(certificado, ensure_ascii=False, separators=(",", ":")) if certificado else None
    try:
        with _ligacao(db_path) as conn:
            conn.execute(
                "INSERT INTO utilizadores VALUES (?, ?, ?, ?, ?)",
                (username, hash_password, chave_assinatura, chave_dh, cert_json),
            )
        return True
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            inicializar_bd(db_path=db_path)
            with _ligacao(db_path) as conn:
                conn.execute(
                    "INSERT INTO utilizadores VALUES (?, ?, ?, ?, ?)",
                    (username, hash_password, chave_assinatura, chave_dh, cert_json),
                )
            return True
        raise
    except sqlite3.IntegrityError:
        return False


def get_utilizador(username: str, db_path: str | Path | None = None) -> dict | None:
    """Devolve os dados do utilizador, ou None se não existir."""
    inicializar_bd(db_path=db_path)
    try:
        with _ligacao(db_path) as conn:
            linha = conn.execute(
                "SELECT username, hash_password, chave_assinatura, chave_dh, certificado "
                "FROM utilizadores WHERE username = ?",
                (username,),
            ).fetchone()
    except sqlite3.OperationalError as exc:
        if "no such table" not in str(exc).lower():
            raise
        inicializar_bd(db_path=db_path)
        with _ligacao(db_path) as conn:
            linha = conn.execute(
                "SELECT username, hash_password, chave_assinatura, chave_dh, certificado "
                "FROM utilizadores WHERE username = ?",
                (username,),
            ).fetchone()

    if linha is None:
        return None

    cert = None
    if linha[4]:
        try:
            cert = json.loads(linha[4])
        except (json.JSONDecodeError, TypeError):
            cert = None

    return {
        "username":         linha[0],
        "hash_password":    linha[1],
        "chave_assinatura": linha[2],
        "chave_dh":         linha[3],
        "certificado":      cert,
    }


def atualizar_chaves(
    username: str,
    chave_assinatura: str,
    chave_dh: str,
    certificado: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> bool:
    """Actualiza as chaves públicas e certificado de um utilizador."""
    inicializar_bd(db_path=db_path)
    cert_json = json.dumps(certificado, ensure_ascii=False, separators=(",", ":")) if certificado else None
    with _ligacao(db_path) as conn:
        cur = conn.execute(
            "UPDATE utilizadores SET chave_assinatura = ?, chave_dh = ?, certificado = ? WHERE username = ?",
            (chave_assinatura, chave_dh, cert_json, username),
        )
        return cur.rowcount > 0