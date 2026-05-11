"""Unit tests for the v0.2 M3 state-transition mutation strings.

These are syntax + variable-shape smoke tests; the live-call verification
of E3/E4/E5/E6 is in `docs/dap-claim-experiments.md`.
"""
from __future__ import annotations

from gitlab_dap_vuln_orchestrator.api.mutations import (
    CONFIRM_VULN,
    DISMISS_VULN_FP,
    RESOLVE_VULN,
)


def test_confirm_vuln_mutation_has_required_variables():
    assert "$id: VulnerabilityID!" in CONFIRM_VULN
    assert "$comment: String!" in CONFIRM_VULN
    assert "vulnerabilityConfirm" in CONFIRM_VULN
    # Caller reads state + confirmedAt off the response without an extra query.
    assert "state" in CONFIRM_VULN
    assert "confirmedAt" in CONFIRM_VULN
    assert "errors" in CONFIRM_VULN


def test_dismiss_vuln_fp_mutation_hardcodes_false_positive_reason():
    """The mutation MUST hardcode `dismissalReason: FALSE_POSITIVE` — the
    orchestrator never drives a generic dismiss; FP-dismiss is its only
    dismissal action (per the always-trigger-flow-then-dismiss contract that
    avoids bug #524669)."""
    assert "$id: VulnerabilityID!" in DISMISS_VULN_FP
    assert "$comment: String!" in DISMISS_VULN_FP
    assert "vulnerabilityDismiss" in DISMISS_VULN_FP
    assert "dismissalReason: FALSE_POSITIVE" in DISMISS_VULN_FP
    assert "state" in DISMISS_VULN_FP
    assert "dismissalReason" in DISMISS_VULN_FP
    assert "dismissedAt" in DISMISS_VULN_FP
    assert "errors" in DISMISS_VULN_FP


def test_resolve_vuln_mutation_has_required_variables():
    assert "$id: VulnerabilityID!" in RESOLVE_VULN
    assert "$comment: String!" in RESOLVE_VULN
    assert "vulnerabilityResolve" in RESOLVE_VULN
    assert "state" in RESOLVE_VULN
    assert "resolvedAt" in RESOLVE_VULN
    assert "errors" in RESOLVE_VULN
