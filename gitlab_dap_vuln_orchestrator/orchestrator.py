"""Orchestrator: 6-stage pipeline. Stages added incrementally; M2 covers 1-4."""
from __future__ import annotations

import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from urllib.parse import quote

from .api.client import GitlabClient
from .api.queries import VULNERABILITIES_QUERY
from .api.version import GitlabVersion
from .api.workflows import WorkflowTrigger
from .domain import Classification
from .domain.vulnerability import Vulnerability

LOG = logging.getLogger(__name__)

_PROJECT_GID_RE = re.compile(r"^gid://gitlab/Project/(\d+)$")


@dataclass(frozen=True)
class TriageResult:
    vuln_gid: str
    classification: Classification | None  # None until parsed in Stage 3
    reasoning_text: str
    ai_session_url: str
    latency_seconds: float


_VULN_POLL_QUERY = """
query Poll($id: VulnerabilityID!) {
  vulnerability(id: $id) {
    id
    falsePositive
    aiReasoningText
  }
}
"""


@dataclass
class OrchestratorContext:
    """DI container — passed to every stage method.

    Errata E2: severity / report_types use field(default_factory) instead of
    None + __post_init__ guard. poll_timeout_seconds is declared here so
    Stage 2 TRIAGE (M2.T8) reads it from a single source of truth.
    """

    client: GitlabClient
    version: GitlabVersion
    project_path: str
    max_vulns: int = 100
    severity: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])
    report_types: list[str] = field(default_factory=lambda: ["SAST"])
    dap_concurrency: int = 3
    poll_timeout_seconds: int = 120
    auto_dismiss_mode: str = "never"


class Orchestrator:
    """Six-stage pipeline. Each stage method is independently invocable.

    `_project_id_cache` is populated as a side effect of select() (parsed from
    the GraphQL `project.id` GID). resolve_project_id() falls back to a REST
    probe when select() has not yet run. M2.T4 (DAP trigger) and M2.T9 (bulk
    mutations) consume the numeric id; this is the canonical source.
    """

    def __init__(self, ctx: OrchestratorContext) -> None:
        self.ctx = ctx
        self._project_id_cache: int | None = None

    # ------------------------------------------------------------------
    # Errata E3 — project numeric id resolution
    # ------------------------------------------------------------------

    def resolve_project_id(self) -> int:
        """Return the project's numeric id.

        Cached after the first call. If select() has run, the cache is already
        populated from the GraphQL project.id GID. Otherwise, falls back to a
        REST GET /api/v4/projects/<url-encoded path>.
        """
        if self._project_id_cache is not None:
            return self._project_id_cache
        encoded = quote(self.ctx.project_path, safe="")
        resp = self.ctx.client.rest_get(f"/api/v4/projects/{encoded}")
        if resp.status_code != 200:
            raise RuntimeError(
                f"Project id lookup failed for {self.ctx.project_path!r}: "
                f"HTTP {resp.status_code}"
            )
        body = resp.json()
        pid = int(body["id"])
        self._project_id_cache = pid
        return pid

    @staticmethod
    def _parse_project_gid(gid: str | None) -> int | None:
        if not gid:
            return None
        m = _PROJECT_GID_RE.match(gid)
        return int(m.group(1)) if m else None

    # ------------------------------------------------------------------
    # Stage 1 — SELECT
    # ------------------------------------------------------------------

    def select(self) -> list[Vulnerability]:
        """Stage 1: SELECT.

        Walks Project.vulnerabilities with server-side filters; paginates via
        endCursor. Caps at ctx.max_vulns. Side effect: caches project numeric
        id from the first response's project.id GID (errata E3).
        """
        out: list[Vulnerability] = []
        cursor: str | None = None
        while True:
            data = self.ctx.client.graphql(
                VULNERABILITIES_QUERY,
                {
                    "fullPath": self.ctx.project_path,
                    "severity": self.ctx.severity,
                    "reportType": self.ctx.report_types,
                    "first": min(100, self.ctx.max_vulns - len(out)),
                    "after": cursor,
                },
            )
            project = (data or {}).get("project") or {}
            # Errata E3: cache numeric id on first response.
            if self._project_id_cache is None:
                self._project_id_cache = self._parse_project_gid(project.get("id"))
            connection = project.get("vulnerabilities") or {}
            for node in connection.get("nodes") or []:
                out.append(Vulnerability.from_graphql_node(node))
                if len(out) >= self.ctx.max_vulns:
                    return out
            page_info = connection.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")
        return out

    # ------------------------------------------------------------------
    # Stage 2 — TRIAGE
    # ------------------------------------------------------------------

    def triage(
        self, vulns: list[Vulnerability], *, project_id: int
    ) -> list[TriageResult]:
        """Stage 2: TRIAGE.

        Per-vuln DAP trigger + poll, parallelized via ThreadPoolExecutor capped
        at ctx.dap_concurrency (default 3). Per SPEC §5, each trigger costs
        1 credit and runs 30-120s.
        """
        trig = WorkflowTrigger(client=self.ctx.client, agent_privileges_set="standard")

        def _one(v: Vulnerability) -> TriageResult:
            t0 = time.time()
            session = trig.trigger_sast_fp(v.gid, project_id=project_id)
            session_url = session.get("session_url", "")
            # Poll the vuln record for reasoning text. v0.1: simple loop.
            # v0.2 will add backoff per V0.2-PUNCHLIST item #7.
            reasoning = ""
            for _ in range(int(self.ctx.poll_timeout_seconds / 5)):
                time.sleep(5)
                data = self.ctx.client.graphql(_VULN_POLL_QUERY, {"id": v.gid})
                vrec = (data or {}).get("vulnerability") or {}
                reasoning = vrec.get("aiReasoningText") or ""
                if reasoning:
                    break
            return TriageResult(
                vuln_gid=v.gid,
                classification=None,
                reasoning_text=reasoning,
                ai_session_url=session_url,
                latency_seconds=time.time() - t0,
            )

        results: list[TriageResult] = []
        with ThreadPoolExecutor(max_workers=self.ctx.dap_concurrency) as pool:
            futures = {pool.submit(_one, v): v for v in vulns}
            for fut in as_completed(futures):
                results.append(fut.result())
        return results
