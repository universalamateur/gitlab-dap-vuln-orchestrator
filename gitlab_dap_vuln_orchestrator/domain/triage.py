"""Partition routing — pure function, no I/O.

The v0.2 M3 rewrite drops the v0.1.x `mode in (conservative, aggressive)`
ValueError guards (those behaviors are gated by `auto_dismiss_fp` now) and
adds phase-aware routing to the new per-vuln state-machine actions
(`DISMISS_VIA_FP_FLAG`, `CONFIRM_AND_REMEDIATE`, `RESOLVE_DETECTED_GONE`).

Old action enum values (`DISMISS_AS_FP`, `CREATE_ISSUE`, `TRIGGER_RESOLVE`,
`HUMAN_REVIEW`) are kept as deprecated values on the enum so v0.1.4
carry-over callers that construct `PartitionDecision` directly (e.g.
`tests/integration/test_resolve.py`) keep working; the orchestrator's
`resolve()` stage routes both old and new actions until M4 lands.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..config import AutoDismissFP
from . import Classification, PartitionAction
from .confidence import Confidence


class _VulnLike(Protocol):
    @property
    def gid(self) -> str: ...
    @property
    def state(self) -> str: ...
    @property
    def location_file(self) -> str: ...
    @property
    def primary_cwe(self) -> str | None: ...
    @property
    def resolved_on_default_branch(self) -> bool: ...


@dataclass(frozen=True)
class PartitionDecision:
    vuln_gid: str
    action: PartitionAction
    batch_key: str | None
    reason: str


def partition(
    vuln: _VulnLike,
    conf: Confidence,
    *,
    auto_dismiss_fp: AutoDismissFP,
    phase: str = "all",
    supports_v2: bool = False,
) -> PartitionDecision:
    """Route one vuln to its action under the v0.2 state machine.

    Routing precedence:
    1. **Resolve sweep** (phase in {resolve, all}): CONFIRMED + resolved-on-
       default-branch → `RESOLVE_DETECTED_GONE`. Wins over other branches
       because a resolved-fixed vuln does not benefit from re-classification.
    2. **Remediate** (phase in {remediate, all}): CONFIRMED + classification
       TP and no resolve match → `CONFIRM_AND_REMEDIATE` (M4 attaches the
       issue + developer-flow step). UNDETERMINED → `HUMAN_REVIEW`.
    3. **FP triage** (phase in {fp-only, all}): DETECTED → classification
       table:
        - FP + auto-dismiss attested + score >= threshold → `DISMISS_VIA_FP_FLAG`
        - FP otherwise → `HUMAN_REVIEW`
        - TP → `CONFIRM_AND_REMEDIATE`
        - UNDETERMINED → `HUMAN_REVIEW`

    Off-phase vulns (e.g. a CONFIRMED vuln seen in phase=fp-only) → HUMAN_REVIEW
    with a reason that names the phase mismatch so the run-report explains why.
    The `supports_v2` kwarg is accepted for backward compat with v0.1.x
    test callers; the new state machine does not route through `TRIGGER_RESOLVE`.
    """
    del supports_v2  # accepted for backward compat; new state machine ignores it
    state = (vuln.state or "").upper()

    # Branch 1: resolve sweep.
    if phase in ("resolve", "all"):
        if state == "CONFIRMED" and vuln.resolved_on_default_branch:
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.RESOLVE_DETECTED_GONE,
                batch_key=None,
                reason="state=CONFIRMED + resolvedOnDefaultBranch=true; sweep to RESOLVED",
            )
        if phase == "resolve":
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.HUMAN_REVIEW,
                batch_key=None,
                reason=(
                    f"phase=resolve; vuln state={state} "
                    "and resolved_on_default_branch=False — skip"
                ),
            )

    # Branch 2: remediate.
    if phase in ("remediate", "all"):
        if state == "CONFIRMED":
            if conf.classification == Classification.TP:
                return PartitionDecision(
                    vuln_gid=vuln.gid,
                    action=PartitionAction.CONFIRM_AND_REMEDIATE,
                    batch_key=None,
                    reason=(
                        "state=CONFIRMED + TP; remediate via "
                        "developer/v1 (M4 attaches issue body)"
                    ),
                )
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.HUMAN_REVIEW,
                batch_key=None,
                reason=(
                    "state=CONFIRMED but classification is "
                    f"{conf.classification.value}; defer to human"
                ),
            )
        if phase == "remediate":
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.HUMAN_REVIEW,
                batch_key=None,
                reason=f"phase=remediate; vuln state={state} — skip",
            )

    # Branch 3: FP triage (DETECTED).
    if state != "DETECTED":
        return PartitionDecision(
            vuln_gid=vuln.gid,
            action=PartitionAction.HUMAN_REVIEW,
            batch_key=None,
            reason=f"phase={phase}; vuln state={state} not eligible — skip",
        )
    if conf.classification == Classification.FP:
        if (
            auto_dismiss_fp.mode == "attested"
            and conf.confidence_score is not None
            and conf.confidence_score >= auto_dismiss_fp.threshold
        ):
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.DISMISS_VIA_FP_FLAG,
                batch_key=None,
                reason=(
                    f"FP confidence={conf.confidence_score:.2f} "
                    f">= threshold={auto_dismiss_fp.threshold:.2f}; "
                    f"attestation_ref={auto_dismiss_fp.attestation_ref}"
                ),
            )
        return PartitionDecision(
            vuln_gid=vuln.gid,
            action=PartitionAction.HUMAN_REVIEW,
            batch_key=None,
            reason=(
                f"FP; auto_dismiss_fp.mode={auto_dismiss_fp.mode} "
                "or confidence below threshold — defer to human"
            ),
        )
    if conf.classification == Classification.TP:
        return PartitionDecision(
            vuln_gid=vuln.gid,
            action=PartitionAction.CONFIRM_AND_REMEDIATE,
            batch_key=None,
            reason="TP from DAP flow; confirm + remediate (M4 attaches issue)",
        )
    return PartitionDecision(
        vuln_gid=vuln.gid,
        action=PartitionAction.HUMAN_REVIEW,
        batch_key=None,
        reason=f"classification={conf.classification.value}; defer to human review",
    )
