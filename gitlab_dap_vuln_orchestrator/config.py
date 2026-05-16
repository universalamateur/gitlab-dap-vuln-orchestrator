"""Layered config loader with token-leak guard.

See SPEC.md §7 for the search-path resolution and precedence rules.
The token (PAT) NEVER lives in any config file — only env GL_PAT.

v0.2 M3 adds the `auto_dismiss_fp` YAML block: a config-only attestation
gate that activates auto-dismiss of DAP-flagged false positives. SOX §404
documented-change-management + EU AI Act Art. 14 human-oversight gates are
encoded as a four-field attestation triple (`attestation_ref`, `attested_by`,
`attested_at`, plus the `threshold`). The legacy `auto_dismiss` field is kept
for backward compat with v0.1.x configs (must be "never"); the new gate
controls behavior in v0.2.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Attestation fields required when `auto_dismiss_fp.mode == "attested"`.
_ATTESTATION_REQUIRED_FIELDS = ("attestation_ref", "attested_by", "attested_at")
# v0.2 M3 reviewer-compliance finding #7: raise the floor from 0.5 → 0.7. The
# SOX-attested auto-dismiss path is an ICFR-relevant automated control; "0.5"
# is a coin flip and below diligence standards a Big-4 auditor expects. The
# default remains 0.9 (operator can lower to 0.7 if their attestation
# justifies it).
_MIN_FP_DISMISS_THRESHOLD = 0.7
_DEFAULT_FP_DISMISS_THRESHOLD = 0.9

# A loaded config value matching this regex is a leaked GitLab token. Covers
# personal access tokens (glpat-), CI/CD bot tokens (glcbt-), pipeline trigger
# tokens (glptt-), and OAuth JWTs (eyJ-prefixed). Widened in v0.2.0-alpha1 per
# reviewer-appsec finding #12 for parity with the runtime PII-redaction set.
_TOKEN_VALUE_RE = re.compile(r"(?:glpat-|glcbt-|glptt-|eyJ)[A-Za-z0-9_\-.]{20,}")

# Accepted URI shapes for the SOX-attestation reference. The orchestrator
# rejects free-text values at config-load so a Confluence page or shell-quoted
# note cannot satisfy the documented-change-management requirement.
_ATTESTATION_URI_RE = re.compile(r"^(https?|jira|gitlab|file):", re.IGNORECASE)
_ATTESTATION_REF_MAX_LEN = 200

# Any of these key names indicates a misplaced secret.
_TOKEN_KEY_NAMES = frozenset({"token", "pat", "gl_pat", "private_token"})


@dataclass
class AutoDismissFP:
    """v0.2 M3 auto-dismiss-FP attestation block.

    `mode == "never"` (default) routes DAP-flagged FPs to HUMAN_REVIEW; the
    operator dismisses manually in the UI. `mode == "attested"` activates
    automatic `vulnerabilityDismiss(dismissalReason: FALSE_POSITIVE)` for any
    vuln whose `latestFlag.confidenceScore >= threshold`, gated on the three
    attestation fields. The `attestation_ref` value gets embedded verbatim in
    every state-mutation comment (see `domain/audit.py`) so an auditor can
    reconstruct the decision chain from GitLab state alone (SPEC §3.6
    dual-storage + SOX §404 ICFR audit-trail evidence).

    The orchestrator additionally verifies at config-load that the
    `attested_by` username does NOT equal the PAT-bound user (SOC 2 CC6.3
    separation-of-duties; see `DAP-AUTH-CONSTRAINTS.md` §3.8.1). That check
    lives in `cli.py::_build_context` because it needs a working GitLab
    client to read `/api/v4/user`.
    """

    mode: str = "never"  # or "attested"
    attestation_ref: str = ""
    attested_by: str = ""
    attested_at: str = ""
    threshold: float = _DEFAULT_FP_DISMISS_THRESHOLD


@dataclass
class Config:
    """Parsed configuration."""

    gitlab_host: str = "https://gitlab.com"
    project: str = ""
    severity: list[str] = field(default_factory=lambda: ["critical", "high"])
    report_types: list[str] = field(default_factory=lambda: ["sast"])
    max_vulns: int = 100

    flow_definition: str = "sast_fp_detection/v1"
    poll_timeout_seconds: int = 300
    max_concurrent_flows: int = 3
    agent_privileges_set: str = "standard"
    # v0.2 M8: 18.11+ Dedicated tenants trip Gate 3 (`Service account is
    # required`) on the start_workflow path for PAT-authed humans without
    # composite-identity. Including this consumer id in the POST body
    # routes through Ai::Catalog::Flows::ExecuteService and pulls the SA
    # from the registered consumer record. Operator obtains via the admin
    # UI workflow documented in DAP-AUTH-CONSTRAINTS.md §4. Optional;
    # unused on 18.10.x.
    ai_catalog_item_consumer_id: int | None = None

    # v0.1.x legacy field; kept for backward compat. v0.2's behavioral knob
    # is `auto_dismiss_fp` below. `auto_dismiss` MUST remain "never" — the
    # validator rejects any other value.
    auto_dismiss: str = "never"
    auto_dismiss_fp: AutoDismissFP = field(default_factory=AutoDismissFP)
    # v0.2 M1: lifecycle phase scope. M6 will fan run() across phases when
    # phase == "all"; today "all" maps to the fp-only filter and emits a WARN.
    phase: str = "all"
    confidence_markers: list[str] = field(
        default_factory=lambda: [
            "false positive with high confidence",
            "no exploitable path",
            "input is sanitized",
        ]
    )

    issue_grouping: str = "file"
    default_reviewers: list[str] = field(default_factory=list)

    validate_enabled: bool = True
    pipeline_timeout_minutes: int = 30
    expect_vmp_auto_resolve: bool = True

    output_dir: str = "runs"
    formats: list[str] = field(default_factory=lambda: ["json", "markdown"])
    # NOTE: not yet wired in v0.1 — posting the Markdown summary as an issue
    # note is a v0.2 enhancement. Captured here so the YAML schema is forward-
    # compatible. See V0.2-PUNCHLIST follow-up.
    report_to_issue: int | None = None

    http_timeout_seconds: int = 30
    max_failures: int = 5
    retry_attempts: int = 3
    log_level: str = "INFO"
    # v0.2 M7: dry-run short-circuits every state-mutating POST/PUT/DELETE
    # (DAP workflow trigger, vulnerabilityConfirm/Dismiss/Resolve mutations,
    # REST issue create, vulnerabilityIssueLinkCreate). Read-only stages
    # (SELECT, TRIAGE poll) still run. The run-report carries a `[DRY RUN]`
    # watermark so the operator can distinguish the artifact from a live run.
    # Verified by E16 in `docs/dap-claim-experiments.md`.
    dry_run: bool = False


def _scan_for_token_leak(node: Any, key_path: str = "") -> None:
    """Recursively walk loaded YAML and bail on any token-shape value or key name.

    Raises SystemExit(5) on detection, with a precise pointer to the offending
    location in the YAML.
    """
    if isinstance(node, dict):
        for k, v in node.items():
            kpath = f"{key_path}.{k}" if key_path else str(k)
            if isinstance(k, str) and k.lower() in _TOKEN_KEY_NAMES:
                _bail(
                    f"Config error: token-shaped key {k!r} found at {kpath}. "
                    "Tokens must come from env GL_PAT only — never YAML."
                )
            _scan_for_token_leak(v, kpath)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _scan_for_token_leak(v, f"{key_path}[{i}]")
    elif isinstance(node, str) and _TOKEN_VALUE_RE.search(node):
        _bail(
            f"Config error: GitLab PAT-shaped value detected at {key_path or '<root>'}. "
            "Tokens must come from env GL_PAT only — never YAML."
        )


def _bail(message: str) -> None:
    """Print to stderr and exit with code 5 (config error per SPEC §4)."""
    print(message, file=sys.stderr)
    sys.exit(5)


def _candidate_paths(explicit: str | None) -> list[Path]:
    """Build the search-path list per SPEC §7 in precedence order."""
    paths: list[Path] = []
    if explicit:
        paths.append(Path(explicit))
        return paths  # explicit short-circuits the search
    env_path = os.environ.get("GITLAB_DAP_ORCHESTRATOR_CONFIG")
    if env_path:
        paths.append(Path(env_path))
        return paths
    paths.append(Path("config.yml"))
    ci_dir = os.environ.get("CI_PROJECT_DIR")
    if ci_dir:
        paths.append(Path(ci_dir) / ".gitlab" / "dap-orchestrator.yml")
    paths.append(Path.home() / ".config" / "gitlab-dap-vuln-orchestrator" / "config.yml")
    return paths


def _read_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML file. Returns {} if file is missing or empty."""
    if not path.is_file():
        return {}
    with path.open() as fp:
        loaded = yaml.safe_load(fp)
    return loaded or {}


def _validate_config(cfg: Config) -> None:
    """Reject dead / unsafe config knobs that are blocked in v0.1.x.

    Mirrors _scan_for_token_leak failure pattern: call _bail on violation.

    auto_dismiss:
        Only 'never' is safe in v0.1.x. 'conservative' and 'aggressive' are
        blocked until the attestation gate lands in v0.2.
    issue_grouping:
        Only 'file' is implemented. Any other value is a config error.
    max_failures:
        The field is parsed but not yet wired. Reject any non-default value so
        operators aren't silently surprised by the absence of the enforcement
        they configured.
    """
    if cfg.auto_dismiss != "never":
        _bail(
            f"Config error: auto_dismiss={cfg.auto_dismiss!r} is not supported in v0.1.x. "
            "Only 'never' is allowed. conservative + aggressive land in v0.2."
        )
    _validate_auto_dismiss_fp(cfg.auto_dismiss_fp)
    if cfg.issue_grouping not in ("file",):
        _bail(
            f"Config error: issue_grouping={cfg.issue_grouping!r} is not supported in v0.1.x. "
            "Only 'file' is implemented."
        )
    if cfg.max_failures != 5:
        _bail(
            f"Config error: max_failures={cfg.max_failures!r} is not wired in v0.1.x. "
            "Leave it at the default (5) or omit it from config. "
            "Enforcement lands in v0.2."
        )


def _validate_auto_dismiss_fp(adf: AutoDismissFP) -> None:
    """Enforce the v0.2 M3 attestation gate at config load (SPEC §3.7).

    - `mode` must be "never" or "attested".
    - When `mode == "attested"`, `attestation_ref` + `attested_by` +
      `attested_at` must all be non-empty (exit 5, naming the missing field).
    - `threshold` must be >= 0.5 (refuses any lower value, even for
      mode=never, because the value is otherwise silently ignored).
    """
    if adf.mode not in ("never", "attested"):
        _bail(
            f"Config error: auto_dismiss_fp.mode={adf.mode!r} is not supported. "
            "Allowed: 'never' (default; HUMAN_REVIEW) or 'attested' (auto-dismiss "
            "with SOX/SOC2 attestation gate)."
        )
    if adf.threshold < _MIN_FP_DISMISS_THRESHOLD:
        floor_pct = int(_MIN_FP_DISMISS_THRESHOLD * 100)
        _bail(
            f"Config error: auto_dismiss_fp.threshold={adf.threshold} is below "
            f"the minimum {_MIN_FP_DISMISS_THRESHOLD}. The orchestrator refuses "
            f"to dismiss vulns below {floor_pct}% DAP confidence."
        )
    if adf.mode == "attested":
        for field_name in _ATTESTATION_REQUIRED_FIELDS:
            value = getattr(adf, field_name)
            if not (value or "").strip():
                _bail(
                    f"Config error: auto_dismiss_fp.{field_name} is required "
                    "when mode=attested (SOX §404 / EU AI Act Art. 14 "
                    "documented-change-management)."
                )
        # Reviewer-Privacy finding #4: reject email-shape `attested_by` so
        # the field stays a username/role-identifier rather than carrying
        # an email address into every state-mutation comment.
        if "@" in adf.attested_by:
            _bail(
                "Config error: auto_dismiss_fp.attested_by must be a "
                "username or role identifier — email addresses are rejected "
                "to minimize the personal-data footprint of every audit "
                "comment (GDPR Art. 5(c) data-minimization)."
            )
        # Reviewer-Compliance finding #9 + reviewer-AppSec finding #3:
        # attestation_ref must resolve to a ticket-system / change-management
        # URI (not a Confluence page or shell-quoted note) and be length-capped
        # to avoid embedding multi-KB strings in every audit comment.
        ref = adf.attestation_ref.strip()
        if len(ref) > _ATTESTATION_REF_MAX_LEN:
            _bail(
                f"Config error: auto_dismiss_fp.attestation_ref length "
                f"{len(ref)} exceeds {_ATTESTATION_REF_MAX_LEN} chars. The "
                "field is embedded verbatim in every audit comment; keep "
                "it short and link out from the ticket system if needed."
            )
        if not _ATTESTATION_URI_RE.match(ref):
            _bail(
                "Config error: auto_dismiss_fp.attestation_ref must be a URI "
                "(http://, https://, jira:, gitlab:, file://). Free-text "
                "values (Confluence page titles, shell-quoted notes) are "
                "rejected — SOX §404 / SOC 2 CC6.3 expect a resolvable "
                "change-management reference."
            )


def load_config(explicit_path: str | None = None) -> Config:
    """Resolve and load config per SPEC §7. Token-leak guard runs on loaded YAML."""
    cfg = Config()
    for candidate in _candidate_paths(explicit_path):
        if candidate.is_file():
            data = _read_yaml(candidate)
            _scan_for_token_leak(data)
            _apply(cfg, data)
            break  # first match wins
    _validate_config(cfg)
    return cfg


def _apply(cfg: Config, data: dict[str, Any]) -> None:
    """Merge loaded YAML into the Config dataclass.

    YAML schema mirrors .config.example.yml (nested groups: gitlab.*, selection.*,
    triage.*, partition.*, resolve.*, validate.*, reporting.*, operational.*).
    Unknown keys are ignored (forward compatibility).
    """
    g = data.get("gitlab") or {}
    if "host" in g:
        cfg.gitlab_host = str(g["host"])
    if "project" in g:
        cfg.project = str(g["project"])

    s = data.get("selection") or {}
    if "severity" in s:
        cfg.severity = list(s["severity"])
    if "report_types" in s:
        cfg.report_types = list(s["report_types"])
    if "max_vulns" in s:
        cfg.max_vulns = int(s["max_vulns"])

    t = data.get("triage") or {}
    if "flow_definition" in t:
        cfg.flow_definition = str(t["flow_definition"])
    if "poll_timeout_seconds" in t:
        cfg.poll_timeout_seconds = int(t["poll_timeout_seconds"])
    if "max_concurrent_flows" in t:
        cfg.max_concurrent_flows = int(t["max_concurrent_flows"])
    if "agent_privileges_set" in t:
        cfg.agent_privileges_set = str(t["agent_privileges_set"])
    if "ai_catalog_item_consumer_id" in t and t["ai_catalog_item_consumer_id"] is not None:
        # SPEC §4 exit-5 contract: YAML int coercion fails fast rather
        # than tracebacking at runtime (per appsec finding M8 #2).
        try:
            cfg.ai_catalog_item_consumer_id = int(t["ai_catalog_item_consumer_id"])
        except (TypeError, ValueError):
            _bail(
                f"Config error: triage.ai_catalog_item_consumer_id="
                f"{t['ai_catalog_item_consumer_id']!r} is not a valid integer."
            )

    p = data.get("partition") or {}
    if "auto_dismiss" in p:
        cfg.auto_dismiss = str(p["auto_dismiss"])
    if "confidence_markers" in p:
        cfg.confidence_markers = list(p["confidence_markers"])
    adf = p.get("auto_dismiss_fp") or {}
    if adf:
        cfg.auto_dismiss_fp = AutoDismissFP(
            mode=str(adf.get("mode", "never")),
            attestation_ref=str(adf.get("attestation_ref") or ""),
            attested_by=str(adf.get("attested_by") or ""),
            attested_at=str(adf.get("attested_at") or ""),
            threshold=float(adf.get("threshold", _DEFAULT_FP_DISMISS_THRESHOLD)),
        )

    r = data.get("resolve") or {}
    if "issue_grouping" in r:
        cfg.issue_grouping = str(r["issue_grouping"])
    if "default_reviewers" in r:
        cfg.default_reviewers = list(r["default_reviewers"])

    v = data.get("validate") or {}
    if "enabled" in v:
        cfg.validate_enabled = bool(v["enabled"])
    if "pipeline_timeout_minutes" in v:
        cfg.pipeline_timeout_minutes = int(v["pipeline_timeout_minutes"])
    if "expect_vmp_auto_resolve" in v:
        cfg.expect_vmp_auto_resolve = bool(v["expect_vmp_auto_resolve"])

    rep = data.get("reporting") or {}
    if "output_dir" in rep:
        cfg.output_dir = str(rep["output_dir"])
    if "formats" in rep:
        cfg.formats = list(rep["formats"])
    if "report_to_issue" in rep and rep["report_to_issue"] is not None:
        cfg.report_to_issue = int(rep["report_to_issue"])

    op = data.get("operational") or {}
    if "http_timeout_seconds" in op:
        cfg.http_timeout_seconds = int(op["http_timeout_seconds"])
    if "max_failures" in op:
        cfg.max_failures = int(op["max_failures"])
    if "retry_attempts" in op:
        cfg.retry_attempts = int(op["retry_attempts"])
    if "log_level" in op:
        cfg.log_level = str(op["log_level"])
