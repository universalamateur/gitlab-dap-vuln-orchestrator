"""Stage 1: SELECT — walk Project.vulnerabilities with phase-aware filters."""
from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING
from urllib.parse import quote

from ..api.queries import VULNERABILITIES_QUERY
from ..domain.vulnerability import Vulnerability

if TYPE_CHECKING:
    from ..orchestrator import Orchestrator

LOG = logging.getLogger(__name__)

_PROJECT_GID_RE = re.compile(r"^gid://gitlab/Project/(\d+)$")

# v0.2 M1: phase → (state filter, hasIssues, hasMergeRequest). Used by select()
# to scope what enters the pipeline. "all" maps to the FP phase for the
# single-select-call path; M6 will fan out and call select() once per phase.
_PHASE_SELECT_FILTERS: dict[str, tuple[list[str], bool | None, bool | None]] = {
    "fp-only":   (["DETECTED"], False, False),
    "remediate": (["CONFIRMED"], False, False),
    "resolve":   (["CONFIRMED"], None, None),
    "all":       (["DETECTED"], False, False),
}


def parse_project_gid(gid: str | None) -> int | None:
    """Extract the numeric project id from a `gid://gitlab/Project/<n>` GID."""
    if not gid:
        return None
    m = _PROJECT_GID_RE.match(gid)
    return int(m.group(1)) if m else None


def select(orch: Orchestrator) -> list[Vulnerability]:
    """Stage 1: SELECT.

    Walks `Project.vulnerabilities` with server-side filters; paginates via
    endCursor. Caps at `ctx.max_vulns`. Side effect: caches project numeric
    id on the orchestrator from the first response's `project.id` GID
    (errata E3).
    """
    ctx = orch.ctx
    out: list[Vulnerability] = []
    cursor: str | None = None
    if ctx.phase not in _PHASE_SELECT_FILTERS:
        LOG.warning(
            "Unknown --phase %r; falling back to 'all' filter. "
            "Supported phases: %s",
            ctx.phase,
            sorted(_PHASE_SELECT_FILTERS),
        )
    state_filter, has_issues, has_mr = _PHASE_SELECT_FILTERS.get(
        ctx.phase, _PHASE_SELECT_FILTERS["all"]
    )
    while True:
        data = ctx.client.graphql(
            VULNERABILITIES_QUERY,
            {
                "fullPath": ctx.project_path,
                "state": state_filter,
                "severity": ctx.severity,
                "reportType": ctx.report_types,
                "hasIssues": has_issues,
                "hasMergeRequest": has_mr,
                "first": min(100, ctx.max_vulns - len(out)),
                "after": cursor,
            },
        )
        project = (data or {}).get("project") or {}
        if orch._project_id_cache is None:
            orch._project_id_cache = parse_project_gid(project.get("id"))
        connection = project.get("vulnerabilities") or {}
        for node in connection.get("nodes") or []:
            out.append(Vulnerability.from_graphql_node(node))
            if len(out) >= ctx.max_vulns:
                return out
        page_info = connection.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")
        if not cursor:
            # Defensive guard: a misbehaving server can return
            # hasNextPage=true with endCursor=null. Without this guard
            # we would loop forever issuing the same after:null query.
            break
    return out


def resolve_project_id(orch: Orchestrator) -> int:
    """Return the project's numeric id; REST fallback if select() not yet run."""
    if orch._project_id_cache is not None:
        return orch._project_id_cache
    encoded = quote(orch.ctx.project_path, safe="")
    resp = orch.ctx.client.rest_get(f"/api/v4/projects/{encoded}")
    if resp.status_code != 200:
        raise RuntimeError(
            f"Project id lookup failed for {orch.ctx.project_path!r}: "
            f"HTTP {resp.status_code}"
        )
    body = resp.json()
    pid = int(body["id"])
    orch._project_id_cache = pid
    return pid
