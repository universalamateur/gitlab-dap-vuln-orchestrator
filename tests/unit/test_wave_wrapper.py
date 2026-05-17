"""Tests for the wave wrapper (examples/orchestrate-wave.py).

These tests lock in the data-path that closes the alpha6 BLOCKER #1 — the
wave wrapper's per-project --config YAML materialization must round-trip
through the orchestrator's config loader and reach the SoD-gate. A silent
regression here would re-introduce the silent-downgrade-to-mode=never bug.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from gitlab_dap_vuln_orchestrator.config import AutoDismissFP, Config, _apply

# Load the wave wrapper as a module despite its hyphenated filename.
# Must register in sys.modules BEFORE exec_module so the @dataclass decorator
# can resolve the module by name at class-creation time (Python 3.13+).
_WRAPPER_PATH = (
    Path(__file__).resolve().parents[2] / "examples" / "orchestrate-wave.py"
)
_spec = importlib.util.spec_from_file_location("orchestrate_wave", _WRAPPER_PATH)
assert _spec is not None
assert _spec.loader is not None
_wave = importlib.util.module_from_spec(_spec)
sys.modules["orchestrate_wave"] = _wave
_spec.loader.exec_module(_wave)


def _make_entry(path: str, auto_dismiss_fp: dict | None):
    return _wave.ProjectEntry(
        path=path,
        severity=["critical", "high"],
        max_vulns=50,
        phase="fp-only",
        ai_catalog_item_consumer_id=None,
        auto_dismiss_fp=auto_dismiss_fp,
    )


def test_materialize_config_round_trips_into_config_loader(tmp_path: Path) -> None:
    """alpha6 BLOCKER #1 regression-pin: the materialized YAML must be
    readable by gitlab_dap_vuln_orchestrator.config._apply, and the loaded
    Config.auto_dismiss_fp must match the wave entry exactly."""
    entry = _make_entry(
        "your-group/team-alpha/service-1",
        {
            "mode": "attested",
            "attestation_ref": "https://change-system/CR-2026-Q2-100",
            "attested_by": "compliance-officer-jane",
            "attested_at": "2026-05-17T10:00:00Z",
            "threshold": 0.9,
        },
    )
    wave_dir = tmp_path / "wave-test"
    host_path, container_path = _wave._materialize_config(entry, wave_dir)
    assert host_path is not None
    assert container_path == host_path  # no in_container_dir → identical

    # File permission tightening (privacy + appsec convergence)
    mode = (wave_dir / "wave-config-your-group-team-alpha-service-1.yml").stat().st_mode & 0o777
    assert mode == 0o600

    # Load the YAML back through the orchestrator's config loader.
    import yaml as _yaml
    loaded = _yaml.safe_load(Path(host_path).read_text())
    cfg = Config()
    _apply(cfg, loaded)
    assert cfg.auto_dismiss_fp.mode == "attested"
    assert cfg.auto_dismiss_fp.attestation_ref == "https://change-system/CR-2026-Q2-100"
    assert cfg.auto_dismiss_fp.attested_by == "compliance-officer-jane"
    assert cfg.auto_dismiss_fp.attested_at == "2026-05-17T10:00:00Z"
    assert cfg.auto_dismiss_fp.threshold == 0.9


def test_materialize_config_skips_when_no_auto_dismiss_fp(tmp_path: Path) -> None:
    """Mode=never (no auto_dismiss_fp block) → no per-project config written."""
    entry = _make_entry("g/p", None)
    host_path, container_path = _wave._materialize_config(entry, tmp_path / "wave")
    assert host_path is None
    assert container_path is None


def test_materialize_config_in_container_path_uses_docker_mount(tmp_path: Path) -> None:
    entry = _make_entry(
        "g/p",
        {
            "mode": "attested",
            "attestation_ref": "https://x",
            "attested_by": "u",
            "attested_at": "t",
            "threshold": 0.9,
        },
    )
    wave_dir = tmp_path / "wave-foo"
    host_path, container_path = _wave._materialize_config(
        entry, wave_dir, in_container_dir="/app/runs",
    )
    assert host_path is not None
    assert container_path is not None
    assert container_path.startswith("/app/runs/wave-foo/wave-config-")
    assert container_path != host_path


def test_slugify_strips_dangerous_chars() -> None:
    """appsec MEDIUM finding: shell-meaningful chars, NUL, path separators,
    leading dashes must not pass through unchanged. The slug becomes a
    filesystem leaf (no `/` in it), so even `..` segments are inert."""
    # Path separators must be replaced — closes path-traversal attempt
    assert "/" not in _wave._slugify("../etc/passwd")
    assert _wave._slugify("a/b/c") == "a-b-c"
    # Leading dashes stripped (argparse-confusable filenames)
    assert _wave._slugify("--evil") == "evil"
    # Allowed chars preserved
    assert _wave._slugify("ok.name_123") == "ok.name_123"
    # NUL replaced
    assert "\x00" not in _wave._slugify("a\x00b")
    # Length cap at 120
    long_path = "a/" * 200
    slug = _wave._slugify(long_path)
    assert len(slug) <= 120


def test_slugify_returns_unnamed_on_empty() -> None:
    assert _wave._slugify("") == "unnamed"


def test_validate_runs_dir_rejects_system_paths(tmp_path: Path) -> None:
    """appsec MEDIUM: --runs-dir resolving to /etc, /usr, etc. must be rejected."""
    with pytest.raises(SystemExit, match="system path"):
        _wave._validate_runs_dir("/etc")
    with pytest.raises(SystemExit, match="system path"):
        _wave._validate_runs_dir("/usr/local")
    # Workspace-local paths are allowed
    ok = _wave._validate_runs_dir(str(tmp_path / "runs"))
    assert ok.is_absolute()


def test_filter_to_retries_refuses_mismatched_wrapper_major(tmp_path: Path) -> None:
    """qa + maintainer convergence: --retry-only must refuse across schema majors."""
    wave_dir = tmp_path / "wave-old"
    wave_dir.mkdir()
    (wave_dir / "wave-results.json").write_text(
        json.dumps({
            "wrapper_version": "0.1.0",
            "projects": [{"project": "g/p", "exit_code": 1}],
        })
    )
    entries = [_make_entry("g/p", None)]
    with pytest.raises(SystemExit) as exc:
        _wave._filter_to_retries(entries, tmp_path)
    assert exc.value.code == 5


def test_filter_to_retries_accepts_matching_major(tmp_path: Path) -> None:
    wave_dir = tmp_path / "wave-x"
    wave_dir.mkdir()
    (wave_dir / "wave-results.json").write_text(
        json.dumps({
            "wrapper_version": "0.2.0a8",
            "projects": [
                {"project": "g/ok", "exit_code": 0},
                {"project": "g/fail", "exit_code": 3},
            ],
        })
    )
    entries = [_make_entry("g/ok", None), _make_entry("g/fail", None)]
    filtered = _wave._filter_to_retries(entries, tmp_path)
    assert [e.path for e in filtered] == ["g/fail"]


def test_validate_parallel_rejects_excess_without_override() -> None:
    """perf-eng HIGH: parallel x dap_concurrency must stay <= 6 without override."""
    # Default cap (2) holds at parallel=2
    assert _wave._validate_parallel(2, override=False, attested=False) == 2
    # parallel=3 is refused without override
    with pytest.raises(SystemExit, match="600 req/min"):
        _wave._validate_parallel(3, override=False, attested=False)
    # Override lifts the cap
    assert _wave._validate_parallel(5, override=True, attested=False) == 5


def test_validate_parallel_rejects_attested_concurrency_without_override() -> None:
    """agent finding: mode=attested with --parallel > 1 narrows the human-
    oversight blast radius (OWASP LLM08). Refuse without override."""
    with pytest.raises(SystemExit, match="OWASP LLM08"):
        _wave._validate_parallel(2, override=False, attested=True)
    # Override lifts the attested cap too
    assert _wave._validate_parallel(2, override=True, attested=True) == 2


def test_merge_defaults_deep_merges_auto_dismiss_fp() -> None:
    """Per-project override of attestation_ref while inheriting other fields."""
    defaults = {
        "severity": ["critical", "high"],
        "max_vulns": 50,
        "phase": "fp-only",
        "auto_dismiss_fp": {
            "mode": "attested",
            "attestation_ref": "https://default-ref",
            "attested_by": "compliance-officer",
            "attested_at": "2026-05-17T00:00:00Z",
            "threshold": 0.9,
        },
    }
    entry_dict = {
        "path": "g/p",
        "auto_dismiss_fp": {"attestation_ref": "https://project-specific-ref"},
    }
    merged = _wave._merge_defaults(defaults, entry_dict)
    assert merged.auto_dismiss_fp is not None
    assert merged.auto_dismiss_fp["mode"] == "attested"
    assert merged.auto_dismiss_fp["attestation_ref"] == "https://project-specific-ref"
    assert merged.auto_dismiss_fp["attested_by"] == "compliance-officer"


def test_config_dataclass_auto_dismiss_fp_default_is_never() -> None:
    """Sanity: a Config() with no YAML applied keeps auto_dismiss_fp.mode='never'."""
    cfg = Config()
    assert isinstance(cfg.auto_dismiss_fp, AutoDismissFP)
    assert cfg.auto_dismiss_fp.mode == "never"
