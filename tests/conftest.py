"""Shared pytest fixtures."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def load_fixture(relative_path: str) -> dict:
    """Load a JSON fixture from tests/fixtures/<relative_path>."""
    with (FIXTURES_DIR / relative_path).open() as fp:
        return json.load(fp)


@pytest.fixture(autouse=True)
def block_real_http(monkeypatch):
    """Require each HTTP test to supply its own transport double."""
    def reject_request(session, method, url, **kwargs):
        pytest.fail(f"Unexpected outbound HTTP ({method}); supply a mock transport")

    monkeypatch.setattr(requests.Session, "request", reject_request)


@pytest.fixture
def mock_session() -> MagicMock:
    """A MagicMock(spec=requests.Session) with sane defaults.

    Tests override the .get/.post side effects per case.
    """
    session = MagicMock(spec=requests.Session)
    session.get.return_value.status_code = 200
    session.post.return_value.status_code = 200
    session.headers = {}
    return session
