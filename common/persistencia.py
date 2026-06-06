"""
    Persistência JSON em disco.

Responsabilidade:
- Leitura/escrita de estado local (keystore do cliente, mailbox do servidor).
- Garantir que uma escrita interrompida não corrompe o ficheiro anterior.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def carregar_json(caminho: str, omissao: Any) -> Any:
    """Lê JSON de `caminho`.
    
    Devolve `omissao` se o ficheiro não existir — não lança excepção.
    Propaga json.JSONDecodeError se o ficheiro existir mas estiver corrompido,
    porque corrupção silenciosa é mais perigosa do que um erro explícito.
    """
    try:
        return json.loads(Path(caminho).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return omissao


def guardar_json(caminho: str, dados: Any) -> None:
    """Guarda JSON de forma atómica.

    Escreve para `caminho.tmp` e faz os.replace() no final.
    os.replace() é atómico em POSIX: ou o ficheiro antigo se mantém
    ou o novo substitui — nunca um estado intermédio corrompido.
    """
    destino = Path(caminho)
    destino.parent.mkdir(parents=True, exist_ok=True)
    _tentar_permissoes_dir(destino.parent)

    temporario = destino.with_suffix(destino.suffix + ".tmp")
    temporario.write_text(
        json.dumps(dados, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    # rename atómico — substitui destino se já existir
    os.replace(temporario, destino)
    _tentar_permissoes_ficheiro(destino)


def _tentar_permissoes_dir(path: Path) -> None:
    """Tenta aplicar permissões restritas à pasta (700)."""
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _tentar_permissoes_ficheiro(path: Path) -> None:
    """Tenta aplicar permissões restritas ao ficheiro (600)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass