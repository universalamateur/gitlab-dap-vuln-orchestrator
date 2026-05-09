"""Partition routing — pure function, no I/O."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from . import Classification, PartitionAction
from .confidence import Confidence


class _VulnLike(Protocol):
    @property
    def gid(self) -> str: ...
    @property
    def location_file(self) -> str: ...
    @property
    def primary_cwe(self) -> str | None: ...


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
    mode: str,
    supports_v2: bool,
) -> PartitionDecision:
    """Route one vuln to its action.

    mode: 'never' | 'conservative' | 'aggressive' (aggressive disabled in v0.1).
    """
    if conf.classification == Classification.FP:
        if mode == "never":
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.HUMAN_REVIEW,
                batch_key=None,
                reason="auto_dismiss=never; FP recorded but not actioned",
            )
        if mode in ("conservative", "aggressive"):
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.DISMISS_AS_FP,
                batch_key=None,
                reason=f"FP with marker '{conf.evidence_text}' (mode={mode})",
            )
    if conf.classification == Classification.TP:
        if supports_v2:
            return PartitionDecision(
                vuln_gid=vuln.gid,
                action=PartitionAction.TRIGGER_RESOLVE,
                batch_key=None,
                reason="TP confirmed; V2 path triggers aiAction(resolveVulnerability)",
            )
        return PartitionDecision(
            vuln_gid=vuln.gid,
            action=PartitionAction.CREATE_ISSUE,
            batch_key=vuln.location_file,
            reason="TP confirmed; V1 path creates file-grouped issue",
        )
    return PartitionDecision(
        vuln_gid=vuln.gid,
        action=PartitionAction.HUMAN_REVIEW,
        batch_key=None,
        reason="UNDETERMINED; defer to human review",
    )
