"""Orchestrator: 6-stage pipeline. Stages added incrementally; M2 covers 1-4."""
from __future__ import annotations

import datetime
import logging
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from urllib.parse import quote

from .api.client import GitlabClient
from .api.mutations import CREATE_ISSUE_FROM_VULNS, DISMISS_VULNS_BULK
from .api.queries import VULN_POLL_QUERY, VULN_STATE_QUERY, VULNERABILITIES_QUERY
from .api.version import GitlabVersion
from .api.workflows import WorkflowTrigger
from .domain import Classification, PartitionAction, ResolutionKind
from .domain.confidence import DEFAULT_MARKERS, parse_reasoning
from .domain.sanitize import sanitize_for_markdown, sanitize_title
from .domain.triage import PartitionDecision
from .domain.triage import partition as partition_one
from .domain.vulnerability import Vulnerability

LOG = logging.getLogger(__name__)

_PROJECT_GID_RE = re.compile(r"^gid://gitlab/Project/(\d+)$")
_BULK_LIMIT = 100


@dataclass(frozen=True)
class TriageResult:
    vuln_gid: str
    classification: Classification | None  # None until parsed in Stage 3
    reasoning_text: str
    ai_session_url: str
    latency_seconds: float


@dataclass(frozen=True)
class ResolutionOutcome:
    vuln_gid: str
    kind: ResolutionKind
    artifact_url: str | None
    error: str | None = None


@dataclass(frozen=True)
class ValidationResult:
    """Stage 5 outcome per vuln.

    pipeline_url is None in v0.1 — pipeline polling is deferred to v0.2
    (V0.2-PUNCHLIST #20). The state re-query is sufficient when the customer
    has VMP auto_resolve policy active (SPEC §8 customer setup step 8).
    """

    vuln_gid: str
    post_state: str
    auto_resolved: bool
    pipeline_url: str | None
    notes: str


@dataclass
class RunRecord:
    """Aggregate output of a single Orchestrator.run() invocation.

    Stage 5 fills `validations` (M3); Stage 6 renders this to JSON + Markdown.
    """

    run_id: str
    project_path: str
    version: GitlabVersion
    vulns: list[Vulnerability]
    triage: list[TriageResult]
    decisions: list[PartitionDecision]
    outcomes: list[ResolutionOutcome]
    validations: list[ValidationResult] = field(default_factory=list)


def _make_run_id() -> str:
    """Stable run-id format: <UTC timestamp>-<6 hex>.

    Used in dismiss comments + run-report directory + audit cross-referencing.
    """
    now = datetime.datetime.now(datetime.UTC)
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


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
    validate_enabled: bool = True
    confidence_markers: list[str] = field(default_factory=lambda: list(DEFAULT_MARKERS))
    agent_privileges_set: str = "standard"
    retry_attempts: int = 3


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
            if not cursor:
                # Defensive guard: a misbehaving server can return
                # hasNextPage=true with endCursor=null. Without this guard
                # we would loop forever issuing the same after:null query.
                break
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
        # TODO(v0.2 — V0.2-PUNCHLIST #19): SPEC §3 says "FP triage skips vulns
        # with existing reasoning text." That guarantee is NOT implemented in
        # v0.1: this method unconditionally fires a DAP trigger per vuln.
        # SELECT does not yet fetch aiReasoningText, and Vulnerability has no
        # such field. Operators running back-to-back smoke runs WILL re-trigger
        # the flow on already-triaged vulns and burn 1 credit each. The trial
        # at max_vulns=100 is bounded; this becomes a real cost at 1k+ runs.
        LOG.warning(
            "re-triggering %d vulns; each consumes 1 DAP credit. "
            "V0.2-PUNCHLIST #19 will skip already-triaged vulns.",
            len(vulns),
        )
        trig = WorkflowTrigger(
            client=self.ctx.client,
            agent_privileges_set=self.ctx.agent_privileges_set,
        )

        def _one(v: Vulnerability) -> TriageResult:
            t0 = time.time()
            session = trig.trigger_sast_fp(v.gid, project_id=project_id)
            session_url = session.get("session_url", "")
            # Poll the vuln record for reasoning text. v0.1: simple loop.
            # v0.2 will add backoff per V0.2-PUNCHLIST item #7.
            reasoning = ""
            for _ in range(self.ctx.poll_timeout_seconds // 5):
                time.sleep(5)
                data = self.ctx.client.graphql(VULN_POLL_QUERY, {"id": v.gid})
                vrec = (data or {}).get("vulnerability") or {}
                reasoning = vrec.get("aiReasoningText") or ""
                if reasoning:
                    break
            conf = parse_reasoning(
                reasoning,
                false_positive_flag=v.false_positive_flag,
                markers=self.ctx.confidence_markers,
            )
            return TriageResult(
                vuln_gid=v.gid,
                classification=conf.classification,
                reasoning_text=reasoning,
                ai_session_url=session_url,
                latency_seconds=time.time() - t0,
            )

        results: list[TriageResult] = []
        with ThreadPoolExecutor(max_workers=self.ctx.dap_concurrency) as pool:
            futures = {pool.submit(_one, v): v for v in vulns}
            for fut in as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    failed_vuln = futures[fut]
                    LOG.error(
                        "triage worker raised for %s: %s — routing to HUMAN_DEFERRED",
                        failed_vuln.gid,
                        exc,
                    )
                    results.append(
                        TriageResult(
                            vuln_gid=failed_vuln.gid,
                            classification=None,
                            reasoning_text="",
                            ai_session_url="",
                            latency_seconds=0.0,
                        )
                    )
        return results

    # ------------------------------------------------------------------
    # Stage 3 — PARTITION
    # ------------------------------------------------------------------

    def partition(
        self,
        vulns: list[Vulnerability],
        triage_results: list[TriageResult],
    ) -> list[PartitionDecision]:
        """Stage 3: PARTITION (pure)."""
        by_gid = {v.gid: v for v in vulns}
        decisions: list[PartitionDecision] = []
        for tr in triage_results:
            v = by_gid.get(tr.vuln_gid)
            if v is None:
                continue
            conf = parse_reasoning(
                tr.reasoning_text,
                false_positive_flag=v.false_positive_flag,
                markers=self.ctx.confidence_markers,
            )
            decisions.append(
                partition_one(
                    v,
                    conf,
                    mode=self.ctx.auto_dismiss_mode,
                    supports_v2=self.ctx.version.capabilities.supports_aiaction_resolve,
                )
            )
        return decisions

    # ------------------------------------------------------------------
    # Stage 4 — RESOLVE (V1 path)
    # ------------------------------------------------------------------

    def resolve(
        self,
        vulns: list[Vulnerability],
        decisions: list[PartitionDecision],
        triage_results: list[TriageResult],
        *,
        project_id: int,
        run_id: str,
    ) -> list[ResolutionOutcome]:
        """Stage 4: RESOLVE (V1 path).

        Errata E4: dismiss comment is "Triaged by gitlab-dap-vuln-orchestrator
        <run_id>: <sanitized 2000-char FP-reasoning excerpt>". One comment per
        chunk; the excerpt comes from the FIRST FP-classified vuln in the chunk
        (caller-side simplification — full per-vuln reasoning lives in the JSON
        run-report).

        Errata E5: when a file group splits into k chunks (k > 1), each created
        issue is post-renamed to suffix `(i of k)` via REST PUT.

        Errata E9: do NOT author an issue body. vulnerabilitiesCreateIssue does
        not accept body input; GitLab auto-generates one from the linked vulns.
        """
        outcomes: list[ResolutionOutcome] = []
        reasoning_by_gid = {tr.vuln_gid: tr.reasoning_text for tr in triage_results}

        # Group decisions by action + batch_key (file).
        dismiss_ids = [d.vuln_gid for d in decisions if d.action == PartitionAction.DISMISS_AS_FP]
        issue_buckets: dict[str, list[str]] = {}
        for d in decisions:
            if d.action == PartitionAction.CREATE_ISSUE:
                issue_buckets.setdefault(d.batch_key or "__unspecified__", []).append(d.vuln_gid)

        # Bulk dismiss (errata E4).
        for chunk in _chunked(dismiss_ids, _BULK_LIMIT):
            # Pick the first vuln's reasoning text as the excerpt for this chunk.
            excerpt_raw = reasoning_by_gid.get(chunk[0], "") if chunk else ""
            excerpt = sanitize_for_markdown(excerpt_raw, max_len=2000)
            comment = f"Triaged by gitlab-dap-vuln-orchestrator {run_id}: {excerpt}"
            data = self.ctx.client.graphql(
                DISMISS_VULNS_BULK,
                {"ids": chunk, "reason": "FALSE_POSITIVE", "comment": comment},
            )
            errs = ((data or {}).get("vulnerabilitiesDismiss") or {}).get("errors") or []
            err_msg = "; ".join(errs) or None
            for gid in chunk:
                outcomes.append(
                    ResolutionOutcome(gid, ResolutionKind.DISMISSED, None, err_msg)
                )

        # File-grouped issue creation (errata E5 + E9).
        gql_project_id = f"gid://gitlab/Project/{project_id}"
        for _file, ids in issue_buckets.items():
            chunks = list(_chunked(ids, _BULK_LIMIT))
            n = len(chunks)
            for i, chunk in enumerate(chunks, start=1):
                data = self.ctx.client.graphql(
                    CREATE_ISSUE_FROM_VULNS,
                    {"projectId": gql_project_id, "ids": chunk},
                )
                payload = (data or {}).get("vulnerabilitiesCreateIssue") or {}
                issue = payload.get("issue") or {}
                url = issue.get("webUrl")
                errs = payload.get("errors") or []
                err_msg = "; ".join(errs) or None

                # E5: post-rename when a file split into multiple chunks.
                if n > 1 and issue.get("iid") and not err_msg:
                    self._suffix_issue_title(
                        project_id=project_id,
                        issue_iid=int(issue["iid"]),
                        original_title=issue.get("title") or "",
                        suffix=f"({i} of {n})",
                    )

                for gid in chunk:
                    outcomes.append(
                        ResolutionOutcome(gid, ResolutionKind.ISSUE_LINKED, url, err_msg)
                    )

        # TRIGGER_RESOLVE — V2 path on 18.11+. v0.1 only ships the V1 path
        # (CREATE_ISSUE), so this branch logs and routes to HUMAN_DEFERRED so
        # the outcome list stays in 1:1 correspondence with the decision list.
        # Removing this no-op is part of the V2-activation work in v0.2 once
        # the customer instance reaches 18.11. See V0.2-PUNCHLIST #8.
        for d in decisions:
            if d.action == PartitionAction.TRIGGER_RESOLVE:
                LOG.warning(
                    "TRIGGER_RESOLVE on %s: V2 path not active in v0.1; "
                    "emitting HUMAN_DEFERRED for vuln %s",
                    self.ctx.version.raw,
                    d.vuln_gid,
                )
                outcomes.append(
                    ResolutionOutcome(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
                )

        # HUMAN_REVIEW gets recorded.
        for d in decisions:
            if d.action == PartitionAction.HUMAN_REVIEW:
                outcomes.append(
                    ResolutionOutcome(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
                )

        return outcomes

    # ------------------------------------------------------------------
    # Stage 5 — VALIDATE
    # ------------------------------------------------------------------

    def validate(
        self,
        outcomes: list[ResolutionOutcome],
        *,
        skip: bool = False,
    ) -> list[ValidationResult]:
        """Stage 5: VALIDATE.

        Re-queries Vulnerability.state for each ISSUE_LINKED / MR_CREATED outcome
        and records whether VMP auto_resolve has closed the loop. Pipeline polling
        and human-merged-fix detection are deferred to v0.2 — see V0.2-PUNCHLIST
        #20 and #21.

        skip: when True (e.g. --skip-validate flag), returns empty list without
        any GraphQL calls. Same as ctx.validate_enabled=False.
        """
        if skip:
            return []

        results: list[ValidationResult] = []
        for o in outcomes:
            # Only ISSUE_LINKED (V1) and MR_CREATED (V2 dead-code in v0.1) are
            # candidates for state re-query. DISMISSED and HUMAN_DEFERRED are
            # already-terminal from the orchestrator's perspective.
            if o.kind not in (ResolutionKind.ISSUE_LINKED, ResolutionKind.MR_CREATED):
                continue
            data = self.ctx.client.graphql(VULN_STATE_QUERY, {"id": o.vuln_gid})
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
                    pipeline_url=None,  # deferred to v0.2 (V0.2-PUNCHLIST #20)
                    notes=note,
                )
            )
        return results

    # ------------------------------------------------------------------
    # Stage 1-4 — run() pipeline
    # ------------------------------------------------------------------

    def run(self) -> RunRecord:
        """End-to-end pipeline. M3 adds Stage 5 VALIDATE."""
        run_id = _make_run_id()
        vulns = self.select()
        project_id = self.resolve_project_id()
        triage = self.triage(vulns, project_id=project_id)
        decisions = self.partition(vulns, triage)
        outcomes = self.resolve(
            vulns, decisions, triage, project_id=project_id, run_id=run_id
        )
        validations = self.validate(outcomes, skip=not self.ctx.validate_enabled)
        return RunRecord(
            run_id=run_id,
            project_path=self.ctx.project_path,
            version=self.ctx.version,
            vulns=vulns,
            triage=triage,
            decisions=decisions,
            outcomes=outcomes,
            validations=validations,
        )

    def _suffix_issue_title(
        self,
        *,
        project_id: int,
        issue_iid: int,
        original_title: str,
        suffix: str,
    ) -> None:
        """E5: append `(k of N)` suffix to a chunked issue title via REST.

        vulnerabilitiesCreateIssue does not let us set the title at create
        time. We post-rename via PUT /projects/:id/issues/:iid. Failures here
        are logged but not fatal — the issue is still created.
        """
        path = f"/api/v4/projects/{project_id}/issues/{issue_iid}"
        new_title = f"{sanitize_title(original_title, max_len=200)} {suffix}".strip()
        try:
            resp = self.ctx.client.rest_put(path, json={"title": new_title})
        except Exception as exc:
            LOG.warning("Issue title suffix failed for !%d: %s", issue_iid, exc)
            return
        if resp.status_code >= 400:
            LOG.warning(
                "Issue title suffix HTTP %d for !%d", resp.status_code, issue_iid
            )


def _chunked(seq: list, n: int):
    """Yield successive ``n``-sized chunks from ``seq``."""
    for i in range(0, len(seq), n):
        yield seq[i : i + n]
