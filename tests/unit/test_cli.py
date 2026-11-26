"""Unit tests for the CLI surface.

Uses explicit mocks for GitLab version, identity and workflow calls.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

import pytest
import requests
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


@pytest.fixture
def mock_identity(monkeypatch):
    monkeypatch.setattr(
        "gitlab_dap_vuln_orchestrator.cli.GitlabClient.current_user",
        lambda self: {"id": 42, "username": "fixture-operator"},
    )


def test_cli_run_writes_reports_and_emits_summary(monkeypatch, tmp_path, mock_identity):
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


def test_cli_run_returns_exit_code_1_when_outcomes_have_errors(
    monkeypatch, tmp_path, mock_identity
):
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


def test_cli_run_auth_error_exits_3(monkeypatch, tmp_path, mock_identity):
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


def test_cli_run_uppercases_severity_for_orchestrator(monkeypatch, tmp_path, mock_identity):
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


def test_cli_run_unexpected_error_writes_stub_and_exits_6(monkeypatch, tmp_path, mock_identity):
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


def test_cli_quickstart_dry_run_uses_only_mocked_reads(monkeypatch, tmp_path):
    """Run the quickstart against one synthetic finding without a GitLab instance."""
    root = Path(__file__).resolve().parents[2]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GL_PAT", "fixture-only")
    monkeypatch.delenv("GITLAB_HOST", raising=False)
    monkeypatch.delenv("PROJECT", raising=False)
    fixtures = {
        ("GET", "/api/v4/version"): {"version": "18.10.6-ee"},
        ("GET", "/api/v4/user"): {"id": 42, "username": "fixture-operator"},
        ("POST", "/api/graphql"): json.loads(
            (root / "tests/fixtures/graphql/select_one_page.json").read_text()
        ),
    }
    requests_seen = []

    def answer(session, method, url, **kwargs):
        parsed = urlsplit(url)
        assert parsed.hostname == "gitlab.example.com"
        request = method.upper(), parsed.path
        requests_seen.append(request)
        if request == ("POST", "/api/graphql"):
            assert kwargs["json"]["query"].lstrip().startswith("query ")
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(fixtures[request]).encode()
        return response

    monkeypatch.setattr(requests.Session, "request", answer)
    result = CliRunner().invoke(cli, [
        "--config", str(root / "examples/minimum-config.yml"), "--dry-run", "run"
    ])

    assert result.exit_code == 0, result.output
    assert requests_seen == list(fixtures)
    report_path, = (tmp_path / "runs").glob("*/run-report.json")
    report = json.loads(report_path.read_text())
    assert report["dry_run"] is True
    assert len(report["vulns"]) == 1
    assert [outcome["kind"] for outcome in report["outcomes"]] == ["HUMAN_DEFERRED"]
    markdown = report_path.with_suffix(".md").read_text()
    assert "| 1 | 0 |" in markdown
