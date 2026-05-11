"""Stage 5: VALIDATE — re-query state for outcomes that require post-action confirmation.

In the v0.2 M3 state machine, terminal-state outcomes (`DISMISSED`,
`CONFIRMED`, `RESOLVED`) are already authoritative — the GraphQL mutation
response carried the new state. Re-querying via GraphQL is only useful for
`ISSUE_LINKED` / `MR_CREATED` outcomes whose terminal state depends on a
downstream event (scanner re-run, MR merge). M4 re-introduces `ISSUE_LINKED`;
until then `validate()` is effectively a no-op against production input.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..api.queries import VULN_STATE_QUERY
from ..domain import ResolutionKind

if TYPE_CHECKING:
    from ..orchestrator import Orchestrator, ResolutionOutcome, ValidationResult


def validate(
    orch: Orchestrator,
    outcomes: list[ResolutionOutcome],
    *,
    skip: bool = False,
) -> list[ValidationResult]:
    """Stage 5: VALIDATE."""
    from ..orchestrator import ValidationResult  # lazy import for cycle break

    if skip:
        return []
    results: list[ValidationResult] = []
    for o in outcomes:
        if o.kind not in (ResolutionKind.ISSUE_LINKED, ResolutionKind.MR_CREATED):
            continue
        data = orch.ctx.client.graphql(VULN_STATE_QUERY, {"id": o.vuln_gid})
        vrec = (data or {}).get("vulnerability") or {}
        post_state = vrec.get("state") or "UNKNOWN"
        auto_resolved = post_state == "RESOLVED"
        note = (
            "VMP auto_resolve closed the loop"
            if auto_resolved
            else f"vuln still {post_state}; awaiting fix merge + scanner re-run"
        )
        results.append(
            ValidationResult(
                vuln_gid=o.vuln_gid,
                post_state=post_state,
                auto_resolved=auto_resolved,
                pipeline_url=None,
                notes=note,
            )
        )
    return results
