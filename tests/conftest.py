"""Pytest test isolation helpers."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_env_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent a developer's local .env GEMINI_API_KEY from affecting unit tests."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
