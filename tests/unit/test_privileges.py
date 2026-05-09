from __future__ import annotations

import pytest

from gitlab_dap_vuln_orchestrator.workflows.privileges import resolve


def test_resolve_standard_returns_full_set():
    assert resolve("standard") == [1, 2, 3, 4, 5]


def test_resolve_least_privilege_returns_gitlab_only():
    # READ_ONLY_GITLAB + READ_WRITE_GITLAB. SAST FP flow's theoretical minimum
    # per DWS tool-registry mapping; not smoke-validated yet (see privileges.py).
    assert resolve("least_privilege") == [2, 3]


def test_resolve_unknown_raises():
    with pytest.raises(ValueError, match="unknown"):
        resolve("nonexistent")
