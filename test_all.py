"""Entrypoint para `python -m unittest` com a convenção `testes_*.py`."""

from __future__ import annotations

import importlib
import pkgutil
import unittest


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str) -> unittest.TestSuite:
    suite = unittest.TestSuite()

    import testes

    for mod in pkgutil.iter_modules(testes.__path__):
        nome = mod.name
        if not nome.startswith("testes_"):
            continue
        modulo = importlib.import_module(f"testes.{nome}")
        suite.addTests(loader.loadTestsFromModule(modulo))

    return suite
