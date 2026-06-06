"""
utilitários partilhados por todos os ficheiros de testes.
"""

import sys
import os
import unittest

# Garante que a raiz do projecto está no path,
# independentemente de onde o ficheiro de testes é importado.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Mapeamento classe de teste → descrição legível.
# Cada ficheiro de testes regista os seus grupos aqui ao importar o módulo.
_GRUPOS: dict[str, str] = {}

def registar_grupo(classe: str, descricao: str) -> None:
    """Associa o nome de uma classe de teste a uma descrição legível."""
    _GRUPOS[classe] = descricao

def _imprimir_sumario(resultado: unittest.TestResult) -> None:
    """Imprime um sumário por grupo de testes após a execução."""

    total  = resultado.testsRun
    falhas = len(resultado.failures)
    erros  = len(resultado.errors)
    passou = total - falhas - erros

    # Recolher testes que falharam ou deram erro, por classe
    problemas: dict[str, list[str]] = {}
    for caso, _ in resultado.failures + resultado.errors:
        classe = type(caso).__name__
        problemas.setdefault(classe, []).append(caso._testMethodName)

    print()
    print("=" * 60)
    print("  SUMARIO")
    print("=" * 60)
    for classe, descricao in _GRUPOS.items():
        falhas_classe = problemas.get(classe, [])
        estado = "FALHOU" if falhas_classe else "ok"
        print(f"  {descricao:<30}  {estado}")
        for nome in falhas_classe:
            print(f"      . {nome}")
    print("-" * 60)
    print(f"  Total: {total}  |  Passou: {passou}  |  Falhou: {falhas + erros}")
    print("=" * 60)

class _RunnerComSumario(unittest.TextTestRunner):
    """TextTestRunner que imprime o sumário por grupo no fim."""
    def run(self, test):
        resultado = super().run(test)
        _imprimir_sumario(resultado)
        return resultado


def correr_testes(nome_modulo: str) -> None:
    """
    Corre todos os testes do módulo com output detalhado e sumário por grupo.
    """
    modulo = sys.modules[nome_modulo]
    suite = unittest.TestLoader().loadTestsFromModule(modulo)
    _RunnerComSumario(verbosity=2).run(suite)