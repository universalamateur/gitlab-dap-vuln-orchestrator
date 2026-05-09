"""Integration test for Stage 1 SELECT."""
from __future__ import annotations

from unittest.mock import MagicMock

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.version import Capabilities, Deployment, GitlabVersion
from gitlab_dap_vuln_orchestrator.orchestrator import Orchestrator, OrchestratorContext
from tests.conftest import load_fixture


def _ctx(mock_session) -> OrchestratorContext:
    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    version = GitlabVersion(
        major=18, minor=10, patch=5, raw="18.10.5",
        deployment=Deployment.DEDICATED,
        capabilities=Capabilities(supports_aiaction_resolve=False),
    )
    return OrchestratorContext(client=client, version=version, project_path="g/p", max_vulns=100)


def test_select_one_page_returns_vulns(mock_session):
    mock_resp = MagicMock(status_code=200)
    mock_resp.headers = {}
    mock_resp.json.return_value = load_fixture("graphql/select_one_page.json")
    mock_session.post.return_value = mock_resp
    ctx = _ctx(mock_session)
    orch = Orchestrator(ctx)
    vulns = orch.select()
    assert len(vulns) == 1
    assert vulns[0].gid == "gid://gitlab/Vulnerability/1"


def test_select_caches_project_numeric_id(mock_session):
    """Errata E3: after select(), the orchestrator caches the project numeric id."""
    mock_resp = MagicMock(status_code=200)
    mock_resp.headers = {}
    mock_resp.json.return_value = load_fixture("graphql/select_one_page.json")
    mock_session.post.return_value = mock_resp
    ctx = _ctx(mock_session)
    orch = Orchestrator(ctx)
    orch.select()
    # Fixture sets project.id = "gid://gitlab/Project/100"
    assert orch.resolve_project_id() == 100


def test_resolve_project_id_falls_back_to_rest_when_not_selected(mock_session):
    """Errata E3: if select() hasn't run yet, fall back to GET /api/v4/projects/:path."""
    rest_resp = MagicMock(status_code=200)
    rest_resp.headers = {}
    rest_resp.json.return_value = {"id": 200}
    mock_session.get.return_value = rest_resp
    ctx = _ctx(mock_session)
    orch = Orchestrator(ctx)
    pid = orch.resolve_project_id()
    assert pid == 200
    # The REST URL must be /api/v4/projects/<url-encoded path>.
    call_url = mock_session.get.call_args.args[0]
    assert "/api/v4/projects/g%2Fp" in call_url


def test_orchestrator_context_defaults():
    """Errata E2: severity, report_types defaults via field(default_factory)."""
    client = GitlabClient(host="https://gitlab.com", token="t", session=MagicMock())
    version = GitlabVersion(
        major=18, minor=10, patch=5, raw="18.10.5",
        deployment=Deployment.DEDICATED,
        capabilities=Capabilities(supports_aiaction_resolve=False),
    )
    ctx = OrchestratorContext(client=client, version=version, project_path="g/p")
    assert ctx.severity == ["CRITICAL", "HIGH"]
    assert ctx.report_types == ["SAST"]
    assert ctx.max_vulns == 100
    assert ctx.dap_concurrency == 3
    assert ctx.poll_timeout_seconds == 120  # E2 explicitly required
    assert ctx.auto_dismiss_mode == "never"  # SPEC §1 default
