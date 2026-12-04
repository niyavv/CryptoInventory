"""Shared pytest fixtures and helpers."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from cryptoinventory.analyzer import FileAnalysis, analyze_source
from cryptoinventory.models import Finding, Usage
from cryptoinventory.risk import RiskEngine

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_REPO = FIXTURES / "sample_repo"


def analyze(code: str) -> FileAnalysis:
    """Analyse a dedented code snippet."""
    return analyze_source(textwrap.dedent(code), "snippet.py")


def usages(code: str) -> list[Usage]:
    """Return usages detected in ``code``."""
    return analyze(code).usages


def findings(code: str, engine: RiskEngine | None = None) -> list[Finding]:
    """Return findings for ``code`` using the default (or given) engine."""
    return (engine or RiskEngine()).evaluate(usages(code))


def rule_ids(code: str, engine: RiskEngine | None = None) -> set[str]:
    """Return the set of rule IDs that fire for ``code``."""
    return {f.rule_id for f in findings(code, engine)}


@pytest.fixture
def sample_repo() -> Path:
    return SAMPLE_REPO
