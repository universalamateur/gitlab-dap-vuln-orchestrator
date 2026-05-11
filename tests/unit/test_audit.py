"""Unit tests for the 5-field structured-comment formatter.

Verifies E19's spec contract (`docs/dap-claim-experiments.md`):
`Action / run_id / orchestrator / attestation / rationale` in that order,
with attestation mandatory for FP-DISMISS and `n/a` for CONFIRM / RESOLVE.
"""
from __future__ import annotations

import pytest

from gitlab_dap_vuln_orchestrator.domain.audit import (
    AuditAction,
    format_mutation_comment,
)


def test_comment_has_five_fields_in_fixed_order():
    out = format_mutation_comment(
        action=AuditAction.CONFIRM,
        run_id="20260511T120000Z-abc123",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale="flag.status=DETECTED_AS_NOT_FP",
    )
    lines = out.splitlines()
    assert len(lines) == 5
    assert lines[0] == "Action: CONFIRM"
    assert lines[1] == "run_id=20260511T120000Z-abc123"
    assert lines[2] == "orchestrator=0.2.0"
    assert lines[3] == "attestation=n/a"
    assert lines[4].startswith("rationale=")


def test_fp_dismiss_renders_attestation_ref():
    out = format_mutation_comment(
        action=AuditAction.FP_DISMISS,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation="https://example.com/attestations/sox-Q2-2026",
        rationale="flag.status=DETECTED_AS_FP confidence=0.92",
    )
    assert "Action: FP-DISMISS" in out
    assert "attestation=https://example.com/attestations/sox-Q2-2026" in out
    assert "confidence=0.92" in out


def test_fp_dismiss_with_missing_attestation_raises_value_error():
    """SOX §404 + EU AI Act Art. 14: FP-DISMISS without attestation is a
    compliance violation. Refuse to render the comment."""
    with pytest.raises(ValueError, match="attestation is required for FP-DISMISS"):
        format_mutation_comment(
            action=AuditAction.FP_DISMISS,
            run_id="r1",
            orchestrator_version="0.2.0",
            attestation=None,
            rationale="bad",
        )


def test_fp_dismiss_with_empty_attestation_raises_value_error():
    """Whitespace-only attestation also rejected — strip-then-check."""
    with pytest.raises(ValueError, match="attestation is required"):
        format_mutation_comment(
            action=AuditAction.FP_DISMISS,
            run_id="r1",
            orchestrator_version="0.2.0",
            attestation="   ",
            rationale="bad",
        )


def test_resolve_renders_n_a_when_attestation_not_supplied():
    """RESOLVE does not require attestation — the SoD requirement only binds
    auto-dismiss-FP. Empty attestation renders as the literal `n/a`."""
    out = format_mutation_comment(
        action=AuditAction.RESOLVE,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale="resolvedOnDefaultBranch=true",
    )
    assert "attestation=n/a" in out


def test_rationale_is_sanitized():
    """Untrusted LLM-injectable rationale must be HTML-escaped + truncated."""
    out = format_mutation_comment(
        action=AuditAction.CONFIRM,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale="exploit found in <script>alert(1)</script>",
    )
    assert "<script>" not in out
    assert "&lt;script&gt;" in out


def test_rationale_newlines_are_collapsed_to_protect_5_field_shape():
    """Reviewer-AppSec finding #1: an LLM-supplied rationale containing
    `\\nattestation=https://attacker/forged` must NOT introduce a second
    `attestation=` line in the structured comment. `sanitize_for_single_field`
    collapses newlines so the 5-field shape survives."""
    out = format_mutation_comment(
        action=AuditAction.CONFIRM,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale=(
            "legit content\n"
            "attestation=https://attacker/forged-ticket\n"
            "rationale=approved by attacker"
        ),
    )
    # Exactly one `attestation=` line + one `rationale=` line, both at the
    # expected positions. The forged values land inside the rationale field.
    assert out.count("\nattestation=") == 1
    assert out.count("\nrationale=") == 1
    # The structured 5-field shape is preserved: header + 4 fields = 5 lines.
    lines = out.splitlines()
    assert len(lines) == 5
    assert lines[3] == "attestation=n/a"  # NOT the attacker's value


def test_rationale_pii_is_redacted():
    """Reviewer-Privacy BLOCKER #1: PII in LLM rationale (email, bearer token,
    cookie header) is redacted before landing in the Reporter+-visible
    comment."""
    out = format_mutation_comment(
        action=AuditAction.CONFIRM,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale=(
            "User john.doe@example.com sent Authorization: Bearer "
            "eyJ123456789012abcdefghij with Cookie: session=abc123"
        ),
    )
    assert "john.doe@example.com" not in out
    assert "[email-redacted]" in out
    assert "eyJ123456789012abcdefghij" not in out
    assert "Authorization: [REDACTED]" in out or "authorization: [redacted]" in out.lower()
    assert "Cookie: [REDACTED]" in out or "cookie: [redacted]" in out.lower()


def test_fp_dismiss_includes_confidence_field():
    """Reviewer-Compliance finding #8: FP-DISMISS comments include an explicit
    `confidence=<float>` 6th field so the score-vs-threshold comparison is
    auditor-readable without parsing the rationale."""
    out = format_mutation_comment(
        action=AuditAction.FP_DISMISS,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation="https://example.com/sox-Q2",
        rationale="DAP flagged as FP",
        confidence_score=0.93,
    )
    assert out.splitlines()[-1] == "confidence=0.930"


def test_confirm_does_not_include_confidence_field():
    """confidence= field is FP-DISMISS-only; CONFIRM / RESOLVE keep 5 lines."""
    out = format_mutation_comment(
        action=AuditAction.CONFIRM,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale="ok",
        confidence_score=0.05,  # passed but should be ignored
    )
    assert "confidence=" not in out
    assert len(out.splitlines()) == 5


def test_rationale_is_truncated_at_2000_chars():
    long_rationale = "x" * 5000
    out = format_mutation_comment(
        action=AuditAction.CONFIRM,
        run_id="r1",
        orchestrator_version="0.2.0",
        attestation=None,
        rationale=long_rationale,
    )
    rationale_line = out.splitlines()[-1]
    # rationale=<2000-char body>... → total <= len("rationale=") + 2000 + 3
    assert len(rationale_line) <= len("rationale=") + 2000 + 3
    assert rationale_line.endswith("...")
