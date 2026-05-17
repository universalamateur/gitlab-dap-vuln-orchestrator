"""Orchestrator pipeline shell — dataclasses + `Orchestrator` class.

The v0.2.0-alpha1 refactor (V0.2-PUNCHLIST §22) extracted per-stage method
bodies into the `gitlab_dap_vuln_orchestrator.stages` subpackage. This
module retains the public surface (`Orchestrator`, `OrchestratorContext`,
`RunRecord`, `TriageResult`, `ResolutionOutcome`, `ValidationResult`) and
the `run()` method that chains the stages.
"""
from __future__ import annotations

import datetime
import logging
import secrets
from dataclasses import dataclass, field

from .api.client import GitlabClient
from .api.version import GitlabVersion
from .config import AutoDismissFP
from .domain import Classification, ResolutionKind
from .domain.confidence import DEFAULT_MARKERS
from .domain.triage import PartitionDecision
from .domain.vulnerability import Vulnerability

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class TriageResult:
    vuln_gid: str
    classification: Classification | None  # None until parsed in Stage 3
    reasoning_text: str
    ai_session_url: str
    latency_seconds: float
    # v0.1.4: structured signals from Vulnerability.latestFlag — preferred
    # over reasoning_text regex when present. Empty/None when the poll
    # timed out before DAP wrote the flag.
    flag_status: str = ""
    flag_confidence_score: float | None = None


@dataclass(frozen=True)
class ResolutionOutcome:
    vuln_gid: str
    kind: ResolutionKind
    artifact_url: str | None
    error: str | None = None


@dataclass(frozen=True)
class ValidationResult:
    """Stage 5 outcome per vuln. Pipeline polling deferred to v0.2 M9."""

    vuln_gid: str
    post_state: str
    auto_resolved: bool
    pipeline_url: str | None
    notes: str


@dataclass
class RunRecord:
    """Aggregate output of a single `Orchestrator.run()` invocation."""

    run_id: str
    project_path: str
    version: GitlabVersion
    vulns: list[Vulnerability]
    triage: list[TriageResult]
    decisions: list[PartitionDecision]
    outcomes: list[ResolutionOutcome]
    validations: list[ValidationResult] = field(default_factory=list)
    # v0.2 M7: surfaced in the markdown report as a `[DRY RUN]` watermark so
    # the operator cannot confuse the artifact for a live run.
    dry_run: bool = False
    # v0.2 alpha8 reviewer-secops finding #2 (HIGH): persist the executor's
    # identity on the JSON-tier run-report so SOC reconstruction "user X
    # executed run Y" survives even if the GitLab issue body (the other
    # actor-bearing surface) is deleted or edited. Captured from
    # `/api/v4/user` at run start via `OrchestratorContext.pat_user_identity`
    # + the cached user-id when available.
    pat_user_identity: str = ""
    pat_user_id: int | None = None
    # v0.2 alpha8: orchestrator version captured at write time, for tamper-
    # evident audit-chain reading (cross-references the same value embedded
    # in every 5-field audit comment posted by this run).
    orchestrator_version: str = ""


def _make_run_id() -> str:
    """Stable run-id format: `<UTC timestamp>-<8 hex>` (32 bits)."""
    now = datetime.datetime.now(datetime.UTC)
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)


@dataclass
class OrchestratorContext:
    """DI container — passed to every stage method."""

    client: GitlabClient
    version: GitlabVersion
    project_path: str
    max_vulns: int = 100
    severity: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])
    report_types: list[str] = field(default_factory=lambda: ["SAST"])
    dap_concurrency: int = 3
    poll_timeout_seconds: int = 300
    auto_dismiss_mode: str = "never"  # v0.1.x legacy; v0.2 reads auto_dismiss_fp.
    validate_enabled: bool = True
    confidence_markers: list[str] = field(default_factory=lambda: list(DEFAULT_MARKERS))
    agent_privileges_set: str = "standard"
    retry_attempts: int = 3
    phase: str = "all"
    auto_dismiss_fp: AutoDismissFP = field(default_factory=AutoDismissFP)
    # v0.2 M8: pass through to WorkflowTrigger to bypass 18.11+ Gate 3.
    # See DAP-AUTH-CONSTRAINTS.md §4 + E15. Optional; required on 18.11+
    # Dedicated tenants without composite-identity binding.
    ai_catalog_item_consumer_id: int | None = None
    # v0.2 M7: dry-run guard. When True, every state-mutating call is skipped
    # and a synthetic success outcome is recorded instead. See Config.dry_run.
    dry_run: bool = False
    # v0.2 M4 reviewer-compliance BLOCKER #2: operator identity for the issue
    # body. Set by `cli.py::_build_context` after `/api/v4/user` lookup so the
    # FCA SYSC 9.1.1R "capable of being reconstituted" requirement is met
    # (the issue is a stand-alone regulated record when the run-report.json
    # expires from its 90-day default). Empty when /api/v4/user is unreachable;
    # the issue body falls back to "<unknown>" rather than blocking the run.
    pat_user_identity: str = ""
    # v0.2 alpha8 reviewer-secops finding #2 (HIGH): cache the PAT user's
    # numeric id alongside the identity string so the JSON-tier run-report
    # carries both a stable identifier (id) and a human-readable
    # identifier (username). None when /api/v4/user is unreachable.
    pat_user_id: int | None = None


class Orchestrator:
    """Six-stage pipeline. Each stage method delegates to `stages.*`.

    `_project_id_cache` is populated as a side effect of `select()` (parsed
    from the GraphQL `project.id` GID). `resolve_project_id()` falls back to a
    REST probe when `select()` has not yet run.
    """

    def __init__(self, ctx: OrchestratorContext) -> None:
        self.ctx = ctx
        self._project_id_cache: int | None = None

    def resolve_project_id(self) -> int:
        from .stages.select import resolve_project_id
        return resolve_project_id(self)

    def select(self) -> list[Vulnerability]:
        from .stages.select import select
        return select(self)

    def triage(
        self, vulns: list[Vulnerability], *, project_id: int
    ) -> list[TriageResult]:
        from .stages.triage import triage
        return triage(self, vulns, project_id=project_id)

    def partition(
        self,
        vulns: list[Vulnerability],
        triage_results: list[TriageResult],
    ) -> list[PartitionDecision]:
        from .stages.partition import partition
        return partition(self, vulns, triage_results)

    def resolve(
        self,
        vulns: list[Vulnerability],
        decisions: list[PartitionDecision],
        triage_results: list[TriageResult],
        *,
        project_id: int,
        run_id: str,
    ) -> list[ResolutionOutcome]:
        from .stages.resolve import resolve
        return resolve(
            self, vulns, decisions, triage_results,
            project_id=project_id, run_id=run_id,
        )

    def validate(
        self,
        outcomes: list[ResolutionOutcome],
        *,
        skip: bool = False,
    ) -> list[ValidationResult]:
        from .stages.validate import validate
        return validate(self, outcomes, skip=skip)

    def run(self) -> RunRecord:
        """End-to-end pipeline."""
        run_id = _make_run_id()
        vulns = self.select()
        project_id = self.resolve_project_id()
        triage = self.triage(vulns, project_id=project_id)
        decisions = self.partition(vulns, triage)
        outcomes = self.resolve(
            vulns, decisions, triage, project_id=project_id, run_id=run_id
        )
        validations = self.validate(outcomes, skip=not self.ctx.validate_enabled)
        from . import __version__ as _orch_version
        return RunRecord(
            run_id=run_id,
            project_path=self.ctx.project_path,
            version=self.ctx.version,
            vulns=vulns,
            triage=triage,
            decisions=decisions,
            outcomes=outcomes,
            validations=validations,
            dry_run=self.ctx.dry_run,
            pat_user_identity=self.ctx.pat_user_identity,
            pat_user_id=self.ctx.pat_user_id,
            orchestrator_version=_orch_version,
        )
