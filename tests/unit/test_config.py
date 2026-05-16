"""Unit tests for the layered config loader + token-leak guard."""
from __future__ import annotations

from pathlib import Path

import pytest

from gitlab_dap_vuln_orchestrator.config import load_config


def _write_yaml(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body)
    return path


def test_default_config_when_no_file_found(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GITLAB_DAP_ORCHESTRATOR_CONFIG", raising=False)
    monkeypatch.delenv("CI_PROJECT_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))  # avoid picking up real ~/.config
    cfg = load_config()
    assert cfg.gitlab_host == "https://gitlab.com"
    assert cfg.auto_dismiss == "never"
    assert cfg.max_vulns == 100


def test_explicit_path_wins(tmp_path, monkeypatch):
    cfg_path = _write_yaml(
        tmp_path,
        "explicit.yml",
        "gitlab:\n  host: https://explicit.example.com\n  project: g/explicit\n",
    )
    monkeypatch.chdir(tmp_path)
    cfg = load_config(str(cfg_path))
    assert cfg.gitlab_host == "https://explicit.example.com"
    assert cfg.project == "g/explicit"


def test_env_var_used_when_no_explicit_path(tmp_path, monkeypatch):
    cfg_path = _write_yaml(
        tmp_path,
        "from_env.yml",
        "gitlab:\n  host: https://env.example.com\n",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITLAB_DAP_ORCHESTRATOR_CONFIG", str(cfg_path))
    cfg = load_config()
    assert cfg.gitlab_host == "https://env.example.com"


def test_token_value_in_yaml_exits_5(tmp_path, monkeypatch):
    cfg_path = _write_yaml(
        tmp_path,
        "leaked.yml",
        "gitlab:\n  host: https://x\n  random: glpat-AAAAAAAAAAAAAAAAAAAAAAAA\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_token_key_named_token_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "named_token.yml",
        "gitlab:\n  host: https://x\n  token: \"any value\"\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_token_key_named_pat_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "named_pat.yml",
        "gitlab:\n  host: https://x\n  pat: \"any value\"\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_token_key_named_private_token_in_nested_dict_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "nested_pat.yml",
        "operational:\n  log_level: INFO\n  private_token: hidden\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_token_key_named_gl_pat_in_list_value_is_inert(tmp_path):
    """Token-shape regex is on string VALUES, not list element names; key check is on dict keys.

    A list with a benign string is fine. This guards against false positives.
    """
    cfg_path = _write_yaml(
        tmp_path,
        "ok.yml",
        "selection:\n  severity:\n    - critical\n    - high\n  report_types:\n    - sast\n",
    )
    cfg = load_config(str(cfg_path))
    assert cfg.severity == ["critical", "high"]


def test_yaml_overrides_defaults_for_all_sections(tmp_path):
    # auto_dismiss must stay 'never' and max_failures at 5 — both blocked by
    # _validate_config in v0.1.x. This test covers the valid subset of fields.
    cfg_path = _write_yaml(
        tmp_path,
        "full.yml",
        """
gitlab:
  host: https://example.com
  project: g/p
selection:
  severity: [high]
  report_types: [sast]
  max_vulns: 50
triage:
  flow_definition: sast_fp_detection/v1
  poll_timeout_seconds: 60
  max_concurrent_flows: 5
  agent_privileges_set: minimal
partition:
  auto_dismiss: never
  confidence_markers:
    - "test marker"
resolve:
  issue_grouping: file
  default_reviewers: ["@a", "@b"]
validate:
  enabled: false
  pipeline_timeout_minutes: 15
  expect_vmp_auto_resolve: false
reporting:
  output_dir: out
  formats: [json]
  report_to_issue: 42
operational:
  http_timeout_seconds: 60
  max_failures: 5
  retry_attempts: 5
  log_level: DEBUG
""".strip(),
    )
    cfg = load_config(str(cfg_path))
    assert cfg.gitlab_host == "https://example.com"
    assert cfg.project == "g/p"
    assert cfg.severity == ["high"]
    assert cfg.max_vulns == 50
    assert cfg.poll_timeout_seconds == 60
    assert cfg.max_concurrent_flows == 5
    assert cfg.agent_privileges_set == "minimal"
    assert cfg.auto_dismiss == "never"
    assert cfg.confidence_markers == ["test marker"]
    assert cfg.default_reviewers == ["@a", "@b"]
    assert cfg.validate_enabled is False
    assert cfg.report_to_issue == 42
    assert cfg.log_level == "DEBUG"
    # M8: when not set in YAML, ai_catalog_item_consumer_id stays None
    # (18.10.x default; the 18.11+ Gate-3 bypass is opt-in).
    assert cfg.ai_catalog_item_consumer_id is None


def test_ai_catalog_item_consumer_id_from_yaml(tmp_path):
    """M8: triage.ai_catalog_item_consumer_id loads as int."""
    cfg_path = _write_yaml(
        tmp_path,
        "with_consumer.yml",
        "triage:\n  ai_catalog_item_consumer_id: 12345\n",
    )
    cfg = load_config(str(cfg_path))
    assert cfg.ai_catalog_item_consumer_id == 12345


def test_ai_catalog_item_consumer_id_non_int_exits_5(tmp_path):
    """M8 appsec finding #2: a non-int YAML value exits 5, not tracebacks.

    SPEC §4 exit-5 contract: config errors fail fast at config-load.
    """
    cfg_path = _write_yaml(
        tmp_path,
        "bad_consumer.yml",
        "triage:\n  ai_catalog_item_consumer_id: notanumber\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_non_never_auto_dismiss_exits_5(tmp_path):
    """_validate_config: auto_dismiss != 'never' → exit 5."""
    cfg_path = _write_yaml(
        tmp_path,
        "bad_dismiss.yml",
        "partition:\n  auto_dismiss: conservative\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_non_file_issue_grouping_exits_5(tmp_path):
    """_validate_config: issue_grouping != 'file' → exit 5."""
    cfg_path = _write_yaml(
        tmp_path,
        "bad_grouping.yml",
        "resolve:\n  issue_grouping: cwe\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_non_default_max_failures_exits_5(tmp_path):
    """_validate_config: max_failures != 5 (the default) → exit 5."""
    cfg_path = _write_yaml(
        tmp_path,
        "bad_failures.yml",
        "operational:\n  max_failures: 1\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_unknown_keys_ignored_for_forward_compat(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "fwd.yml",
        "future_section:\n  knob: value\n  other: 3\n",
    )
    cfg = load_config(str(cfg_path))
    # Should fall through to defaults; no exception.
    assert cfg.gitlab_host == "https://gitlab.com"


def test_uppercase_token_key_caught(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "upper.yml",
        "gitlab:\n  Token: hidden\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_token_key_named_gl_pat_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "named_gl_pat.yml",
        "gitlab:\n  host: https://x\n  gl_pat: \"any value\"\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


# ----------------------------------------------------------------------
# v0.2 M3: auto_dismiss_fp attestation block validation
# ----------------------------------------------------------------------


def test_auto_dismiss_fp_defaults_to_never(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = load_config()
    assert cfg.auto_dismiss_fp.mode == "never"
    assert cfg.auto_dismiss_fp.threshold == 0.9
    assert cfg.auto_dismiss_fp.attestation_ref == ""


def test_auto_dismiss_fp_attested_with_all_fields_validates(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "good_attestation.yml",
        """
partition:
  auto_dismiss_fp:
    mode: attested
    attestation_ref: "https://example.com/sox-Q2-2026"
    attested_by: "compliance-officer-jane"
    attested_at: "2026-05-15T10:00:00Z"
    threshold: 0.85
""".strip(),
    )
    cfg = load_config(str(cfg_path))
    assert cfg.auto_dismiss_fp.mode == "attested"
    assert cfg.auto_dismiss_fp.attestation_ref == "https://example.com/sox-Q2-2026"
    assert cfg.auto_dismiss_fp.attested_by == "compliance-officer-jane"
    assert cfg.auto_dismiss_fp.attested_at == "2026-05-15T10:00:00Z"
    assert cfg.auto_dismiss_fp.threshold == 0.85


def test_auto_dismiss_fp_unknown_mode_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "unknown_mode.yml",
        "partition:\n  auto_dismiss_fp:\n    mode: aggressive\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_auto_dismiss_fp_attested_missing_ref_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "missing_ref.yml",
        """
partition:
  auto_dismiss_fp:
    mode: attested
    attested_by: jane
    attested_at: "2026-05-15T10:00:00Z"
""".strip(),
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_auto_dismiss_fp_attested_missing_attested_by_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "missing_by.yml",
        """
partition:
  auto_dismiss_fp:
    mode: attested
    attestation_ref: "https://x/y"
    attested_at: "2026-05-15T10:00:00Z"
""".strip(),
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_auto_dismiss_fp_attested_missing_attested_at_exits_5(tmp_path):
    cfg_path = _write_yaml(
        tmp_path,
        "missing_at.yml",
        """
partition:
  auto_dismiss_fp:
    mode: attested
    attestation_ref: "https://x/y"
    attested_by: jane
""".strip(),
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_auto_dismiss_fp_threshold_below_minimum_exits_5(tmp_path):
    """Reviewer-Compliance finding #7: threshold floor was raised 0.5 → 0.7."""
    cfg_path = _write_yaml(
        tmp_path,
        "low_threshold.yml",
        "partition:\n  auto_dismiss_fp:\n    threshold: 0.65\n",
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_auto_dismiss_fp_threshold_at_minimum_passes(tmp_path):
    """threshold == 0.7 (the new floor) is acceptable for mode=never."""
    cfg_path = _write_yaml(
        tmp_path,
        "min_threshold.yml",
        "partition:\n  auto_dismiss_fp:\n    threshold: 0.7\n",
    )
    cfg = load_config(str(cfg_path))
    assert cfg.auto_dismiss_fp.threshold == 0.7


def test_auto_dismiss_fp_email_shape_attested_by_exits_5(tmp_path):
    """Reviewer-Privacy finding #4: email-shape attested_by is rejected to
    minimize the personal-data footprint of every audit comment."""
    cfg_path = _write_yaml(
        tmp_path,
        "email_attested_by.yml",
        """
partition:
  auto_dismiss_fp:
    mode: attested
    attestation_ref: "https://x/y"
    attested_by: "jane.doe@example.com"
    attested_at: "2026-05-15T10:00:00Z"
""".strip(),
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5


def test_auto_dismiss_fp_empty_attestation_field_treated_as_missing(tmp_path):
    """Whitespace-only attestation_ref counts as missing (strip-then-check)."""
    cfg_path = _write_yaml(
        tmp_path,
        "whitespace_ref.yml",
        """
partition:
  auto_dismiss_fp:
    mode: attested
    attestation_ref: "   "
    attested_by: jane
    attested_at: "2026-05-15T10:00:00Z"
""".strip(),
    )
    with pytest.raises(SystemExit) as exc_info:
        load_config(str(cfg_path))
    assert exc_info.value.code == 5
