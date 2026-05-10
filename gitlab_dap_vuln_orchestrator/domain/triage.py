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

    mode: only 'never' is supported in v0.1.x. Passing 'conservative' or
    'aggressive' raises ValueError — defense in depth in case a caller bypasses
    the CLI/config validation layer. Both modes are gated behind an attestation
    flow that lands in v0.2.
    """
    if mode in ("conservative", "aggressive"):
        raise ValueError(
            "v0.1.x supports auto_dismiss=never only — "
            "conservative + aggressive land in v0.2"
        )
    if conf.classification == Classification.FP and mode == "never":
        return PartitionDecision(
            vuln_gid=vuln.gid,
            action=PartitionAction.HUMAN_REVIEW,
            batch_key=None,
            reason="auto_dismiss=never; FP recorded but not actioned",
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
