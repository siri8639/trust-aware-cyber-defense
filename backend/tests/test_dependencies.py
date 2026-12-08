"""Dependency hygiene: runtime requirements match what the code imports.

- Every third-party package imported by app/, migrations/ or evaluation/ is declared in
  requirements.txt (or arrives through a declared package, listed below).
- requirements.txt contains no package the code does not use.
"""

from __future__ import annotations

import ast
import re
import sys
from importlib.metadata import packages_distributions
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
CODE_DIRS = (BACKEND / "app", BACKEND / "migrations", BACKEND / "evaluation")
# Imported directly, but installed and version-constrained by a declared package.
PROVIDED_BY = {"starlette": "fastapi"}
# Declared without being imported: needed at runtime by another declared package.
RUNTIME_ONLY = {"python-multipart": "FastAPI form parsing for the login endpoint",
                "uvicorn": "ASGI server that runs the app",
                "psycopg": "PostgreSQL driver SQLAlchemy loads from the postgresql+psycopg URL"}


def _requirement_names(path: Path) -> set[str]:
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(re.split(r"[\[=<>!~ ]", line, maxsplit=1)[0].lower().replace("_", "-"))
    return names


def _imported_top_level_modules() -> set[str]:
    modules: set[str] = set()
    for folder in CODE_DIRS:
        for file in folder.rglob("*.py"):
            for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    modules.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    modules.add(node.module.split(".")[0])
    return {m for m in modules if m not in sys.stdlib_module_names and m not in {"app", "evaluation", "__future__"}}


def _distributions_for(module: str) -> set[str]:
    """All distributions that install this import name (a namespace can be shared, e.g. langgraph)."""
    return {d.lower().replace("_", "-") for d in packages_distributions().get(module, [module])}


def _distribution_for(module: str, declared: set[str] | None = None) -> str:
    names = _distributions_for(module)
    matching = sorted(names & (declared or set()))
    return matching[0] if matching else sorted(names)[0]


def test_every_imported_package_is_declared() -> None:
    declared = _requirement_names(BACKEND / "requirements.txt")
    missing = []
    for module in sorted(_imported_top_level_modules()):
        if module in PROVIDED_BY:
            assert PROVIDED_BY[module] in declared, f"{module} relies on {PROVIDED_BY[module]}"
            continue
        if not (_distributions_for(module) & declared):
            missing.append(f"{module} ({_distribution_for(module)})")
    assert not missing, f"imported but not in requirements.txt: {missing}"


def test_requirements_contain_only_used_packages() -> None:
    declared = _requirement_names(BACKEND / "requirements.txt")
    used = {_distribution_for(m, declared) for m in _imported_top_level_modules()} | set(PROVIDED_BY.values())
    unused = declared - used - set(RUNTIME_ONLY)
    assert not unused, f"declared in requirements.txt but never imported: {sorted(unused)}"
