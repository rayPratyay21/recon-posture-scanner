"""Pytest test isolation helpers."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_env_keys(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Prevent local .env keys and disk HSTS preload caches from affecting unit tests."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("SECURITYTRAILS_API_KEY", raising=False)
    monkeypatch.setenv("HSTS_PRELOAD_CACHE_DIR", str(tmp_path / "hsts_preload_cache"))
