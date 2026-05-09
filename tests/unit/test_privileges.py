from __future__ import annotations

import pytest

from gitlab_dap_vuln_orchestrator.workflows.privileges import resolve


def test_resolve_standard_returns_full_set():
    assert resolve("standard") == [1, 2, 3, 4, 5]


def test_resolve_minimal_returns_least_privilege():
    assert resolve("minimal") == [1, 5]


def test_resolve_unknown_raises():
    with pytest.raises(ValueError, match="unknown"):
        resolve("nonexistent")
