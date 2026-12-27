"""Packaging guards for things that only break on a fresh install."""
import re
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def _runtime_dependencies() -> list[str]:
    text = PYPROJECT.read_text(encoding="utf-8")
    block = re.search(r"^dependencies\s*=\s*\[(.*?)^\]", text, re.S | re.M)
    assert block, "could not find [project] dependencies in pyproject.toml"
    return re.findall(r'"([^"]+)"', block.group(1))


def test_tzdata_is_a_runtime_dependency():
    """DuckDB resolves its UTC time zone through Python's zoneinfo. Windows ships no IANA database, so a
    fresh `pip install -e .` without tzdata fails every entity write with
    "Time zone 'UTC' is not available to Python's zoneinfo" (18 tests fail, the README quick-start breaks).
    Declared unconditionally because the slim Docker base is not guaranteed to carry a system database either."""
    names = {re.split(r"[<>=!~\[; ]", dep, maxsplit=1)[0].lower() for dep in _runtime_dependencies()}
    assert "tzdata" in names
