"""5-field structured-comment formatter for state-mutation audit trail.

Every `vulnerabilityConfirm` / `vulnerabilityDismiss` / `vulnerabilityResolve`
call by the orchestrator writes a comment of the shape:

    Action: <FP-DISMISS|CONFIRM|RESOLVE>
    run_id=<orchestrator run uuid>
    orchestrator=<semver, e.g. 0.2.0>
    attestation=<URL or ticket ref; required for FP-DISMISS, "n/a" otherwise>
    rationale=<short prose, sanitized; FP-DISMISS includes flag.confidenceScore>

This format is the SSOT for SOX §404 ICFR audit-trail evidence and SOC 2 CC6.3
separation-of-duties cross-reference. The `run_id` cross-references
`runs/<run_id>/run-report.json` (the verbatim LLM-reasoning audit record per
SPEC §3.6 dual-storage). See `docs/dap-fp-flow-behavior.md` §10.1.

Verification: E19 in `docs/dap-claim-experiments.md`.
"""
from __future__ import annotations

from enum import Enum

from .sanitize import sanitize_for_single_field

_MAX_RATIONALE_LEN = 2000


class AuditAction(str, Enum):
    """The three actions the orchestrator records on a state-mutation comment.

    Matches `PartitionAction.{DISMISS_VIA_FP_FLAG, CONFIRM_AND_REMEDIATE,
    RESOLVE_DETECTED_GONE}` but uses the audit-trail shorthand the format
    string expects.
    """

    FP_DISMISS = "FP-DISMISS"
    CONFIRM = "CONFIRM"
    RESOLVE = "RESOLVE"


def format_mutation_comment(
    *,
    action: AuditAction,
    run_id: str,
    orchestrator_version: str,
    attestation: str | None,
    rationale: str,
    confidence_score: float | None = None,
) -> str:
    """Render the 5-field comment (6 fields for FP-DISMISS with confidence).

    Fields, in order:
      Action: <FP-DISMISS|CONFIRM|RESOLVE>
      run_id=<run uuid>
      orchestrator=<semver>
      attestation=<ref or "n/a">
      rationale=<sanitized + newline-collapsed + PII-redacted prose>
      confidence=<float>     (only present when action == FP_DISMISS)

    Sanitization:
    - `rationale` goes through `sanitize_for_single_field` — PII-redacted,
      newline-collapsed (defends 5-field shape against `\\nattestation=...`
      injection per Reviewer-AppSec finding #1), HTML-escaped, truncated to
      2000 chars.
    - `attestation` MUST be a non-empty string for `FP_DISMISS`; the function
      raises `ValueError` if missing (SOX §404 / EU AI Act Art. 14). For
      CONFIRM / RESOLVE, missing/empty renders as `"n/a"`.
    - `confidence_score` is rendered as a 6th line only for FP_DISMISS. The
      explicit score makes the threshold-vs-decision comparison
      auditor-readable without parsing the rationale string
      (Reviewer-Compliance finding #8).
    """
    if action == AuditAction.FP_DISMISS and not (attestation or "").strip():
        raise ValueError(
            "attestation is required for FP-DISMISS actions (SOX §404 / "
            "EU AI Act Art. 14 documented-change-management)"
        )
    attestation_value = (attestation or "").strip() or "n/a"
    sanitized_rationale = sanitize_for_single_field(rationale, max_len=_MAX_RATIONALE_LEN)
    lines = [
        f"Action: {action.value}",
        f"run_id={run_id}",
        f"orchestrator={orchestrator_version}",
        f"attestation={attestation_value}",
        f"rationale={sanitized_rationale}",
    ]
    if action == AuditAction.FP_DISMISS and confidence_score is not None:
        lines.append(f"confidence={confidence_score:.3f}")
    return "\n".join(lines)
