"""Markdown renderer — AppSec read surface. Sanitized excerpts only.

See SPEC.md §3.5 for the layout and §3.6 for the trust boundary.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING

from ..domain import Classification, PartitionAction, ResolutionKind
from ..domain.sanitize import redact_pii_patterns, sanitize_for_markdown

if TYPE_CHECKING:
    from ..orchestrator import RunRecord


_REASONING_EXCERPT_LEN = 500
_TABLE_CELL_LEN = 200


def _classification_label(c: Classification | None) -> str:
    return c.value if c is not None else "—"


# v0.2 M7: dry-run watermark. Surfaced at the top of the markdown report
# so the operator cannot confuse the artifact for a live run. Renders only
# when the RunRecord carries dry_run=True (see _dry_run_banner).
_DRY_RUN_BANNER = (
    "> **[DRY RUN]** — this run skipped every state-mutating call "
    "(DAP trigger, vulnerabilityConfirm/Dismiss/Resolve, REST issue create, "
    "vulnerabilityIssueLinkCreate). The report records the findings read "
    "from GitLab and any simulated outcomes."
)


_ACTION_LABELS = {
    PartitionAction.HUMAN_REVIEW: "Human review",
    PartitionAction.DISMISS_VIA_FP_FLAG: "Auto-dismissed (FP flag)",
    PartitionAction.CONFIRM_AND_REMEDIATE: "Confirmed + remediate",
    PartitionAction.RESOLVE_DETECTED_GONE: "Resolved (no longer detected)",
}

_KIND_LABELS = {
    ResolutionKind.DISMISSED: "Dismissed",
    ResolutionKind.ISSUE_LINKED: "Issue created",
    ResolutionKind.ISSUE_CREATE_FAILED: "Confirmed but issue creation failed",
    ResolutionKind.HUMAN_DEFERRED: "Human review",
    ResolutionKind.CONFIRMED: "Confirmed",
    ResolutionKind.RESOLVED: "Resolved",
    ResolutionKind.DISMISS_FAILED_PERMISSION: "Dismiss failed (permission)",
    ResolutionKind.CONFIRM_FAILED_PERMISSION: "Confirm failed (permission)",
    ResolutionKind.RESOLVE_FAILED_PERMISSION: "Resolve failed (permission)",
    ResolutionKind.DISMISS_FAILED_UNKNOWN: "Dismiss failed (transient/unknown)",
    ResolutionKind.CONFIRM_FAILED_UNKNOWN: "Confirm failed (transient/unknown)",
    ResolutionKind.RESOLVE_FAILED_UNKNOWN: "Resolve failed (transient/unknown)",
}


def _action_label(a: PartitionAction) -> str:
    return _ACTION_LABELS.get(a, a.value)


def _kind_label(k: ResolutionKind) -> str:
    return _KIND_LABELS.get(k, k.value)


# Allowed URL schemes for embedding `Vulnerability.webUrl` as a Markdown link
# target. Reviewer-AppSec finding #1: webUrl is a GraphQL string field, not
# orchestrator-validated; a malicious or misconfigured tenant could return a
# `javascript:` / `data:` / `file:` value that renders as a dangerous link.
_SAFE_WEB_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def render_markdown(record: RunRecord) -> str:
    """Render a RunRecord to a Markdown string.

    The string carries SANITIZED + LENGTH-CAPPED content only. Full reasoning
    texts and untrusted fields live in run-report.json (compliance-owned).
    """
    lines: list[str] = []
    lines.append(f"# Orchestrator run {record.run_id}")
    lines.append("")
    if record.dry_run:
        lines.append(_DRY_RUN_BANNER)
        lines.append("")
    project_safe = sanitize_for_markdown(record.project_path, max_len=_TABLE_CELL_LEN)
    lines.append(f"- **Project:** {project_safe}")
    lines.append(
        f"- **GitLab version:** {record.version.major}.{record.version.minor}."
        f"{record.version.patch} ({record.version.deployment.value})"
    )
    if record.orchestrator_version:
        lines.append(f"- **Orchestrator version:** {record.orchestrator_version}")
    if record.pat_user_identity:
        executor = sanitize_for_markdown(record.pat_user_identity, max_len=_TABLE_CELL_LEN)
        executor_line = f"- **Executor (PAT user):** {executor}"
        if record.pat_user_id is not None:
            executor_line += f" (id={record.pat_user_id})"
        lines.append(executor_line)
    # TODO(v0.2): record start_at / finish_at on RunRecord and add Duration line here.
    lines.append("")

    lines.extend(_render_counts(record))
    lines.append("")
    lines.extend(_render_per_vuln_outcomes(record))
    lines.append("")
    lines.extend(_render_issues_created(record))
    lines.append("")
    lines.extend(_render_reasoning_excerpts(record))
    lines.append("")
    lines.extend(_render_validation(record))
    lines.append("")
    lines.extend(_render_errors(record))
    return "\n".join(lines) + "\n"


def _render_counts(record: RunRecord) -> list[str]:
    counts_by_kind = Counter(o.kind for o in record.outcomes)
    auto_dismiss_label = "Auto-dismissed (FP)"
    if record.outcomes:
        # Annotate when never-mode is the operative reason for 0.
        # (We don't have direct visibility here — we infer from decisions.)
        action_counts = Counter(d.action for d in record.decisions)
        suffix = (
            " (auto_dismiss=never)"
            if counts_by_kind.get(ResolutionKind.DISMISSED, 0) == 0
            and action_counts.get(PartitionAction.HUMAN_REVIEW, 0) > 0
            else ""
        )
        auto_dismiss_label = f"Auto-dismissed (FP){suffix}"
    selected = len(record.vulns)
    triaged = 0 if record.dry_run else len(record.triage)
    dismissed = counts_by_kind.get(ResolutionKind.DISMISSED, 0)
    confirmed = counts_by_kind.get(ResolutionKind.CONFIRMED, 0)
    issues = counts_by_kind.get(ResolutionKind.ISSUE_LINKED, 0)
    resolved = counts_by_kind.get(ResolutionKind.RESOLVED, 0)
    human = counts_by_kind.get(ResolutionKind.HUMAN_DEFERRED, 0)
    errored = sum(1 for o in record.outcomes if o.error)
    header = (
        "| Selected | Triaged | "
        + auto_dismiss_label
        + " | Confirmed | Issues created (M4) | Resolved | Deferred to human | Errored |"
    )
    return [
        "## Counts",
        header,
        "|---|---|---|---|---|---|---|---|",
        (
            f"| {selected} | {triaged} | {dismissed} | {confirmed} "
            f"| {issues} | {resolved} | {human} | {errored} |"
        ),
    ]


def _render_per_vuln_outcomes(record: RunRecord) -> list[str]:
    decisions_by_gid = {d.vuln_gid: d for d in record.decisions}
    outcomes_by_gid = {o.vuln_gid: o for o in record.outcomes}
    triage_by_gid = {t.vuln_gid: t for t in record.triage}
    if not record.vulns:
        return ["## Per-vuln outcomes", "", "(no vulns selected this run)"]
    rows: list[str] = [
        "## Per-vuln outcomes",
        "| # | Severity | CWE | Vuln | Classification | Action | Artifact |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, v in enumerate(record.vulns, start=1):
        d = decisions_by_gid.get(v.gid)
        o = outcomes_by_gid.get(v.gid)
        t = triage_by_gid.get(v.gid)
        cls_label = _classification_label(t.classification if t else None)
        action_label = _action_label(d.action) if d else "—"
        artifact = (o.artifact_url if (o and o.artifact_url) else "—") if o else "—"
        # B4: render vuln as a clickable Markdown link to the GitLab UI.
        # Short label = numeric tail of the GID (e.g. "1234" from
        # "gid://gitlab/Vulnerability/1234"). URL is GitLab-origin trusted.
        short_id = v.gid.rsplit("/", 1)[-1]
        if v.web_url and _SAFE_WEB_URL_RE.match(v.web_url):
            vuln_cell = (
                f"[{sanitize_for_markdown(short_id, max_len=_TABLE_CELL_LEN)}]"
                f"({v.web_url})"
            )
        else:
            vuln_cell = sanitize_for_markdown(v.gid, max_len=_TABLE_CELL_LEN)
        rows.append(
            f"| {i} "
            f"| {sanitize_for_markdown(v.severity, max_len=_TABLE_CELL_LEN)} "
            f"| {sanitize_for_markdown(v.primary_cwe or '—', max_len=_TABLE_CELL_LEN)} "
            f"| {vuln_cell} "
            f"| {cls_label} "
            f"| {action_label} "
            f"| {sanitize_for_markdown(artifact, max_len=_TABLE_CELL_LEN)} |"
        )
    return rows


def _render_issues_created(record: RunRecord) -> list[str]:
    """List the ISSUE_LINKED outcomes (one row per vuln; M4 one-issue-per-vuln)."""
    issue_outcomes = [o for o in record.outcomes if o.kind == ResolutionKind.ISSUE_LINKED]
    if not issue_outcomes:
        return ["## Issues created (one per vuln)", "", "(none)"]
    rows = ["## Issues created (one per vuln)", ""]
    for o in issue_outcomes:
        gid_safe = sanitize_for_markdown(o.vuln_gid, max_len=_TABLE_CELL_LEN)
        url = o.artifact_url or "—"
        url_safe = sanitize_for_markdown(url, max_len=_TABLE_CELL_LEN)
        rows.append(f"- {gid_safe} → {url_safe}")
    return rows


def _render_reasoning_excerpts(record: RunRecord) -> list[str]:
    if not record.triage:
        return ["## FP-reasoning excerpts (sanitized)", "", "(none)"]
    rows = [
        "## FP-reasoning excerpts (sanitized)",
        "",
        "> Per vuln, the first 500 chars of FP reasoning (length-capped + Markdown-escaped).",
        "> Full text is preserved in run-report.json (see SPEC §3.6).",
        "",
    ]
    for t in record.triage:
        # Reviewer-Privacy finding #1: the .md tier advertises "no
        # PII-classed content" in `dap-fp-flow-behavior.md` §10.2. The LLM
        # rationale can quote source-code excerpts containing emails /
        # bearer tokens / cookies / national IDs. Apply the PII redaction
        # set BEFORE the Markdown sanitize step so the Reporter+-visible
        # CI artifact matches the §10.2 contract.
        redacted = redact_pii_patterns(t.reasoning_text)
        excerpt = sanitize_for_markdown(redacted, max_len=_REASONING_EXCERPT_LEN)
        if not excerpt:
            excerpt = "(no reasoning text returned)"
        gid_safe = sanitize_for_markdown(t.vuln_gid, max_len=_TABLE_CELL_LEN)
        rows.append(f"- **{gid_safe}**: {excerpt}")
    return rows


def _render_validation(record: RunRecord) -> list[str]:
    if not record.validations:
        return [
            "## Validation",
            "",
            "(no validation records this run — typical for first-run on a new vuln pool)",
        ]
    rows = [
        "## Validation",
        "| Vuln | Post-state | Auto-resolved? | Notes |",
        "|---|---|---|---|",
    ]
    for v in record.validations:
        rows.append(
            f"| {sanitize_for_markdown(v.vuln_gid, max_len=_TABLE_CELL_LEN)} "
            f"| {sanitize_for_markdown(v.post_state, max_len=_TABLE_CELL_LEN)} "
            f"| {'Yes' if v.auto_resolved else 'No'} "
            f"| {sanitize_for_markdown(v.notes, max_len=_TABLE_CELL_LEN)} |"
        )
    return rows


def _render_errors(record: RunRecord) -> list[str]:
    errored = [o for o in record.outcomes if o.error]
    if not errored:
        return ["## Errors", "", "(none)"]
    rows = ["## Errors", ""]
    for o in errored:
        gid_safe = sanitize_for_markdown(o.vuln_gid, max_len=_TABLE_CELL_LEN)
        err_safe = sanitize_for_markdown(o.error or "", max_len=_TABLE_CELL_LEN)
        rows.append(f"- {gid_safe}: {err_safe}")
    return rows
