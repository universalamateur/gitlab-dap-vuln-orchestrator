"""Stage 3: PARTITION — pure function over (vuln, triage_result) → decision."""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..domain.confidence import parse_reasoning
from ..domain.triage import PartitionDecision
from ..domain.triage import partition as partition_one
from ..domain.vulnerability import Vulnerability

if TYPE_CHECKING:
    from ..orchestrator import Orchestrator, TriageResult


def partition(
    orch: Orchestrator,
    vulns: list[Vulnerability],
    triage_results: list[TriageResult],
) -> list[PartitionDecision]:
    """Stage 3: PARTITION (pure)."""
    ctx = orch.ctx
    by_gid = {v.gid: v for v in vulns}
    decisions: list[PartitionDecision] = []
    for tr in triage_results:
        v = by_gid.get(tr.vuln_gid)
        if v is None:
            continue
        conf = parse_reasoning(
            tr.reasoning_text,
            false_positive_flag=v.false_positive_flag,
            markers=ctx.confidence_markers,
            flag_status=tr.flag_status,
            flag_confidence_score=tr.flag_confidence_score,
        )
        decisions.append(
            partition_one(
                v,
                conf,
                auto_dismiss_fp=ctx.auto_dismiss_fp,
                phase=ctx.phase,
                supports_v2=ctx.version.capabilities.supports_aiaction_resolve,
            )
        )
    return decisions
