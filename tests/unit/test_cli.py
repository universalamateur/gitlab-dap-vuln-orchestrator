"""Unit tests for the CLI surface.

Mocks Orchestrator.run + version.detect so no real HTTP is touched.
"""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from gitlab_dap_vuln_orchestrator.api.version import (
    Capabilities,
    Deployment,
    GitlabVersion,
)
from gitlab_dap_vuln_orchestrator.cli import cli
from gitlab_dap_vuln_orchestrator.domain import ResolutionKind
from gitlab_dap_vuln_orchestrator.orchestrator import (
    ResolutionOutcome,
    RunRecord,
)


def _stub_record(run_id: str = "20260512T080000Z-abcdef") -> RunRecord:
    return RunRecord(
        run_id=run_id,
        project_path="g/p",
        version=GitlabVersion(18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)),
        vulns=[],
        triage=[],
        decisions=[],
        outcomes=[],
        validations=[],
    )


def test_cli_help_shows_run_subcommand():
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "run" in result.output


def test_cli_run_missing_pat_exits_5(monkeypatch, tmp_path):
    """No GL_PAT → config error (exit 5)."""
    runner = CliRunner()
    monkeypatch.delenv("GL_PAT", raising=False)
    result = runner.invoke(
        cli, ["--gitlab-host", "https://gitlab.com", "--project", "g/p", "run"]
    )
    assert result.exit_code == 5
    assert "GL_PAT" in result.output


def test_cli_run_missing_project_exits_5(monkeypatch):
    """No project → config error (exit 5)."""
    runner = CliRunner()
    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.delenv("PROJECT", raising=False)
    monkeypatch.delenv("GITLAB_DAP_ORCHESTRATOR_CONFIG", raising=False)
    monkeypatch.delenv("CI_PROJECT_DIR", raising=False)
    result = runner.invoke(cli, ["--gitlab-host", "https://gitlab.com", "run"])
    assert result.exit_code == 5
    assert "project" in result.output.lower()


def test_cli_run_writes_reports_and_emits_summary(monkeypatch, tmp_path):
    """Happy path: mocked Orchestrator + version.detect → reports land + JSON summary on stdout."""
    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    record = _stub_record()
    with patch("gitlab_dap_vuln_orchestrator.cli.detect") as detect_mock, patch(
        "gitlab_dap_vuln_orchestrator.cli.Orchestrator"
    ) as orch_cls:
        detect_mock.return_value = GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        )
        orch_instance = MagicMock()
        orch_instance.run.return_value = record
        orch_cls.return_value = orch_instance

        result = runner.invoke(
            cli, ["--gitlab-host", "https://gitlab.com", "--project", "g/p", "run"]
        )

    assert result.exit_code == 0, result.output
    summary = json.loads(result.output.strip().splitlines()[-1])
    assert summary["run_id"] == "20260512T080000Z-abcdef"
    assert summary["project"] == "g/p"
    assert summary["selected"] == 0

    # Reports were written.
    run_dir = tmp_path / "runs" / record.run_id
    assert (run_dir / "run-report.json").is_file()
    assert (run_dir / "run-report.md").is_file()


def test_cli_run_returns_exit_code_1_when_outcomes_have_errors(monkeypatch, tmp_path):
    """Any outcome with a non-None error → exit 1."""
    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    record = _stub_record()
    record.outcomes.append(
        ResolutionOutcome(
            "gid://gitlab/Vulnerability/1", ResolutionKind.DISMISSED, None, "boom"
        )
    )

    with patch("gitlab_dap_vuln_orchestrator.cli.detect") as detect_mock, patch(
        "gitlab_dap_vuln_orchestrator.cli.Orchestrator"
    ) as orch_cls:
        detect_mock.return_value = GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        )
        orch_instance = MagicMock()
        orch_instance.run.return_value = record
        orch_cls.return_value = orch_instance

        result = runner.invoke(
            cli, ["--gitlab-host", "https://gitlab.com", "--project", "g/p", "run"]
        )
    assert result.exit_code == 1


def test_cli_run_auth_error_exits_3(monkeypatch, tmp_path):
    """AuthError from Orchestrator.run → exit 3."""
    from gitlab_dap_vuln_orchestrator.api.retry import AuthError

    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    with patch("gitlab_dap_vuln_orchestrator.cli.detect") as detect_mock, patch(
        "gitlab_dap_vuln_orchestrator.cli.Orchestrator"
    ) as orch_cls:
        detect_mock.return_value = GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        )
        orch_instance = MagicMock()
        orch_instance.run.side_effect = AuthError("HTTP 401")
        orch_cls.return_value = orch_instance

        result = runner.invoke(
            cli, ["--gitlab-host", "https://gitlab.com", "--project", "g/p", "run"]
        )
    assert result.exit_code == 3


def test_cli_run_connectivity_error_exits_4(monkeypatch, tmp_path):
    """ConnectivityError from version probe → exit 4."""
    from gitlab_dap_vuln_orchestrator.api.retry import ConnectivityError

    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    with patch("gitlab_dap_vuln_orchestrator.cli.detect") as detect_mock:
        detect_mock.side_effect = ConnectivityError("DNS fail")
        result = runner.invoke(
            cli, ["--gitlab-host", "https://gitlab.com", "--project", "g/p", "run"]
        )
    assert result.exit_code == 4


def test_cli_run_uppercases_severity_for_orchestrator(monkeypatch, tmp_path):
    """CLI takes lowercase severity (per .config.example.yml); orchestrator wants UPPERCASE."""
    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    captured: dict = {}

    def _capture_orch(ctx):
        captured["ctx"] = ctx
        instance = MagicMock()
        instance.run.return_value = _stub_record()
        return instance

    with patch("gitlab_dap_vuln_orchestrator.cli.detect") as detect_mock, patch(
        "gitlab_dap_vuln_orchestrator.cli.Orchestrator", side_effect=_capture_orch
    ):
        detect_mock.return_value = GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        )
        result = runner.invoke(
            cli,
            [
                "--gitlab-host", "https://gitlab.com",
                "--project", "g/p",
                "--severity", "critical,high",
                "run",
            ],
        )
    assert result.exit_code == 0, result.output
    assert captured["ctx"].severity == ["CRITICAL", "HIGH"]


def test_cli_run_rejects_http_host_with_exit_5(monkeypatch, tmp_path):
    """AppSec Medium: ValueError from GitlabClient (http:// host) → exit 5, not traceback."""
    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        cli, ["--gitlab-host", "http://gitlab.example.com", "--project", "g/p", "run"]
    )
    assert result.exit_code == 5
    assert "TLS required" in result.output or "Configuration error" in result.output


def test_cli_run_unexpected_error_writes_stub_and_exits_6(monkeypatch, tmp_path):
    """B3: unexpected RuntimeError from Orchestrator.run → exit 6 + stub report files."""
    monkeypatch.setenv("GL_PAT", "glpat-test")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    with patch("gitlab_dap_vuln_orchestrator.cli.detect") as detect_mock, patch(
        "gitlab_dap_vuln_orchestrator.cli.Orchestrator"
    ) as orch_cls:
        detect_mock.return_value = GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        )
        orch_instance = MagicMock()
        orch_instance.run.side_effect = RuntimeError("something went boom")
        orch_cls.return_value = orch_instance

        result = runner.invoke(
            cli, ["--gitlab-host", "https://gitlab.com", "--project", "g/p", "run"]
        )

    assert result.exit_code == 6
    # Stub run-report files should exist under runs/.
    run_dirs = list((tmp_path / "runs").iterdir())
    assert len(run_dirs) == 1, f"Expected 1 run dir, got {run_dirs}"
    assert (run_dirs[0] / "run-report.json").is_file()
    assert (run_dirs[0] / "run-report.md").is_file()


def test_cli_run_dry_run_flag_advertised(monkeypatch, tmp_path):
    """v0.2 M7: --dry-run / --no-dry-run flag exists and is operator-visible."""
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert "--dry-run" in result.output
    assert "--no-dry-run" in result.output
