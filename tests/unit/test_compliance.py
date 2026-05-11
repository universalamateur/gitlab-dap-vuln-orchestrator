"""Unit tests for the v0.2 M3 separation-of-duties (SoD) check.

Anchored to `DAP-AUTH-CONSTRAINTS.md` §3.8.1: when auto-dismiss is attested,
the attesting human MUST be different from the PAT-bound execution identity.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from gitlab_dap_vuln_orchestrator.compliance import check_separation_of_duties
from gitlab_dap_vuln_orchestrator.config import AutoDismissFP


def _client_returning(user: dict) -> MagicMock:
    """Build a fake GitlabClient.current_user() that returns the given dict."""
    client = MagicMock()
    client.current_user.return_value = user
    return client


def test_mode_never_is_noop_does_not_call_api():
    """When auto_dismiss_fp.mode != 'attested', SoD check is a no-op — no
    `/api/v4/user` round-trip required. Saves a startup API call on the
    99% path where operators never enable auto-dismiss."""
    adf = AutoDismissFP(mode="never")
    client = MagicMock()
    check_separation_of_duties(adf, client)
    client.current_user.assert_not_called()


def test_attested_with_distinct_identities_passes():
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="compliance-officer-jane",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({"username": "orchestrator-pat-bot", "bot": False})
    check_separation_of_duties(adf, client)  # no SystemExit


def test_attested_with_same_identity_exits_6():
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="orchestrator-pat-bot",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({"username": "orchestrator-pat-bot"})
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 6


def test_attested_with_same_identity_case_insensitive_exits_6():
    """Case-insensitive comparison — operator can't sneak past with a casing trick."""
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="Jane.Doe",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({"username": "jane.doe"})
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 6


def test_user_lookup_failure_exits_5():
    """If /api/v4/user itself fails when mode=attested, refuse to start (exit 5).
    Cannot verify SoD = cannot guarantee compliance posture."""
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="jane",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = MagicMock()
    client.current_user.side_effect = RuntimeError("/api/v4/user lookup failed")
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 5


def test_empty_username_response_exits_5():
    """An API success with an empty username body is still unverifiable."""
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="jane",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({"username": ""})
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 5


# ----------------------------------------------------------------------
# v0.2 M3 review corrections: NFKC normalization + match on (username, name, email)
# ----------------------------------------------------------------------


def test_sod_matches_on_name():
    """Reviewer-Compliance finding #1: SoD compares attested_by against the
    PAT user's name AND email AND username — not just username. Shared
    service-account scenario where the human attesting is named jane but
    the PAT is `orchestrator-bot` no longer bypasses the gate."""
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="Jane Doe",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({
        "username": "orchestrator-bot",
        "name": "Jane Doe",
        "email": "jane@example.com",
    })
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 6


def test_sod_matches_on_email():
    """Same as above — email match also trips SoD."""
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="jane@example.com",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({
        "username": "orchestrator-bot",
        "name": "Jane Doe",
        "email": "jane@example.com",
    })
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 6


def test_sod_full_width_attack_caught_via_nfkc():
    """NFKC normalizes full-width Latin (U+FF21..U+FF5A) to standard ASCII.
    A user typing full-width 'jane' into attested_by cannot bypass a 'jane'
    PAT username. Constructed via chr() so the test source stays ASCII."""
    full_width_jane = chr(0xFF4A) + chr(0xFF41) + chr(0xFF4E) + chr(0xFF45)
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by=full_width_jane,
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({"username": "jane", "name": "Jane Doe"})
    with pytest.raises(SystemExit) as exc_info:
        check_separation_of_duties(adf, client)
    assert exc_info.value.code == 6


def test_sod_violation_message_does_not_echo_pat_username(capsys):
    """Reviewer-Privacy finding #3: the SoD violation stderr message MUST NOT
    echo the PAT-bound user's username (or name / email) — GDPR Art. 5(c)
    data-minimization on CI job logs."""
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="janedoe-private",
        attested_at="2026-05-15T10:00:00Z",
    )
    client = _client_returning({
        "username": "janedoe-private",
        "name": "Jane Doe Private",
        "email": "jane.private@example.com",
    })
    with pytest.raises(SystemExit):
        check_separation_of_duties(adf, client)
    captured = capsys.readouterr()
    # attested_by is operator-supplied so it's fine to echo back.
    assert "janedoe-private" in captured.err  # attested_by echoed (operator-supplied)
    # But name + email of the PAT user must not appear.
    assert "Jane Doe Private" not in captured.err
    assert "jane.private@example.com" not in captured.err
