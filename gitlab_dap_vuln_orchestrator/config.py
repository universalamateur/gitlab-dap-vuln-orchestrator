"""Layered config loader with token-leak guard.

See SPEC.md §7 for the search-path resolution and precedence rules.
The token (PAT) NEVER lives in any config file — only env GL_PAT.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# A loaded config value matching this regex is a leaked GitLab PAT.
# Format: glpat- followed by 20+ chars of [A-Za-z0-9_-].
_TOKEN_VALUE_RE = re.compile(r"glpat-[A-Za-z0-9_-]{20,}")

# Any of these key names indicates a misplaced secret.
_TOKEN_KEY_NAMES = frozenset({"token", "pat", "gl_pat", "private_token"})


@dataclass
class Config:
    """Parsed configuration."""

    gitlab_host: str = "https://gitlab.com"
    project: str = ""
    severity: list[str] = field(default_factory=lambda: ["critical", "high"])
    report_types: list[str] = field(default_factory=lambda: ["sast"])
    max_vulns: int = 100

    flow_definition: str = "sast_fp_detection/v1"
    poll_timeout_seconds: int = 120
    max_concurrent_flows: int = 3
    agent_privileges_set: str = "standard"

    auto_dismiss: str = "never"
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

    p = data.get("partition") or {}
    if "auto_dismiss" in p:
        cfg.auto_dismiss = str(p["auto_dismiss"])
    if "confidence_markers" in p:
        cfg.confidence_markers = list(p["confidence_markers"])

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
