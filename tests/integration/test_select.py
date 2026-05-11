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
    # v0.1.4 bumped default from 120s to 300s. Live test 2026-05-10 showed
    # 40% of vulns flagged AFTER the 120s timeout when running with
    # dap_concurrency=3 under typical Dedicated DAP backend load.
    assert ctx.poll_timeout_seconds == 300
    assert ctx.auto_dismiss_mode == "never"  # SPEC §1 default


def test_select_breaks_on_null_cursor_with_has_next_page(mock_session):
    """Performance M1: defensive guard against pagination server bug.

    If a server returns hasNextPage=true with endCursor=null, the loop must
    terminate rather than spin forever issuing identical queries.
    """
    bad_page_resp = MagicMock(status_code=200)
    bad_page_resp.headers = {}
    bad_page_resp.json.return_value = {
        "data": {
            "project": {
                "id": "gid://gitlab/Project/100",
                "vulnerabilities": {
                    "pageInfo": {"hasNextPage": True, "endCursor": None},
                    "nodes": [
                        {
                            "id": "gid://gitlab/Vulnerability/1",
                            "title": "x",
                            "severity": "HIGH",
                            "state": "DETECTED",
                            "reportType": "SAST",
                            "falsePositive": False,
                            "detectedAt": "2026-05-01T00:00:00Z",
                            "primaryIdentifier": None,
                            "identifiers": [],
                            "scanner": None,
                            "location": {"file": "a.rb", "startLine": "1", "endLine": "1"},
                            "issueLinks": {"nodes": []},
                            "mergeRequests": {"nodes": []},
                        }
                    ],
                },
            }
        }
    }
    mock_session.post.return_value = bad_page_resp
    ctx = _ctx(mock_session)
    orch = Orchestrator(ctx)
    vulns = orch.select()  # MUST return, not spin
    assert len(vulns) == 1
    # Only one POST should have been made — no spin.
    assert mock_session.post.call_count == 1


def test_select_walks_two_pages_with_cursor(mock_session):
    """Peer-Dev I2: multi-page pagination — second call uses endCursor."""
    page1 = MagicMock(status_code=200)
    page1.headers = {}
    page1.json.return_value = load_fixture("graphql/select_two_pages.json")
    # Second page: hasNextPage=false, one more vuln node.
    page2 = MagicMock(status_code=200)
    page2.headers = {}
    page2.json.return_value = {
        "data": {
            "project": {
                "id": "gid://gitlab/Project/100",
                "vulnerabilities": {
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [
                        {
                            "id": "gid://gitlab/Vulnerability/3",
                            "title": "Path traversal",
                            "severity": "HIGH",
                            "state": "DETECTED",
                            "reportType": "SAST",
                            "falsePositive": False,
                            "detectedAt": "2026-05-01T00:00:00Z",
                            "primaryIdentifier": None,
                            "identifiers": [],
                            "scanner": None,
                            "location": {"file": "lib/path.rb", "startLine": "5", "endLine": "5"},
                            "issueLinks": {"nodes": []},
                            "mergeRequests": {"nodes": []},
                        }
                    ],
                },
            }
        }
    }
    mock_session.post.side_effect = [page1, page2]

    ctx = _ctx(mock_session)
    orch = Orchestrator(ctx)
    vulns = orch.select()

    assert len(vulns) == 3  # 2 from page1 + 1 from page2
    assert {v.gid for v in vulns} == {
        "gid://gitlab/Vulnerability/1",
        "gid://gitlab/Vulnerability/2",
        "gid://gitlab/Vulnerability/3",
    }
    # Second call's `after` variable must equal the page1 endCursor.
    second_call_vars = mock_session.post.call_args_list[1].kwargs["json"]["variables"]
    assert second_call_vars["after"] == "eyJpZCI6IjEwMDAifQ=="


# ----------------------------------------------------------------------
# v0.2 M1: phase-aware select filters
# ----------------------------------------------------------------------


def _ctx_with_phase(mock_session, phase: str) -> OrchestratorContext:
    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    version = GitlabVersion(
        major=18, minor=10, patch=5, raw="18.10.5",
        deployment=Deployment.DEDICATED,
        capabilities=Capabilities(supports_aiaction_resolve=False),
    )
    return OrchestratorContext(
        client=client, version=version, project_path="g/p", max_vulns=10, phase=phase,
    )


def _empty_page() -> MagicMock:
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "project": {
                "id": "gid://gitlab/Project/100",
                "vulnerabilities": {
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [],
                },
            }
        }
    }
    return resp


def test_select_fp_only_phase_passes_detected_filter(mock_session):
    """phase=fp-only → state=[DETECTED], hasIssues=false, hasMergeRequest=false."""
    mock_session.post.return_value = _empty_page()
    Orchestrator(_ctx_with_phase(mock_session, "fp-only")).select()
    assert mock_session.post.call_count == 1
    variables = mock_session.post.call_args.kwargs["json"]["variables"]
    assert variables["state"] == ["DETECTED"]
    assert variables["hasIssues"] is False
    assert variables["hasMergeRequest"] is False


def test_select_remediate_phase_passes_confirmed_filter(mock_session):
    """phase=remediate → state=[CONFIRMED], hasIssues=false, hasMergeRequest=false."""
    mock_session.post.return_value = _empty_page()
    Orchestrator(_ctx_with_phase(mock_session, "remediate")).select()
    assert mock_session.post.call_count == 1
    variables = mock_session.post.call_args.kwargs["json"]["variables"]
    assert variables["state"] == ["CONFIRMED"]
    assert variables["hasIssues"] is False
    assert variables["hasMergeRequest"] is False


def test_select_resolve_phase_drops_has_issues_and_mr_filters(mock_session):
    """phase=resolve sweeps CONFIRMED vulns for `resolvedOnDefaultBranch=true`
    candidates; presence of issues / MRs is not a partition criterion here."""
    mock_session.post.return_value = _empty_page()
    Orchestrator(_ctx_with_phase(mock_session, "resolve")).select()
    assert mock_session.post.call_count == 1
    variables = mock_session.post.call_args.kwargs["json"]["variables"]
    assert variables["state"] == ["CONFIRMED"]
    assert variables["hasIssues"] is None
    assert variables["hasMergeRequest"] is None


def test_select_all_phase_defaults_to_fp_filter(mock_session):
    """phase=all (default) maps to the FP filter for this single-select call.
    TODO(M6): rewrite when run() fans select() across phases — this assertion
    will then need to flip to a multi-call shape."""
    mock_session.post.return_value = _empty_page()
    Orchestrator(_ctx_with_phase(mock_session, "all")).select()
    assert mock_session.post.call_count == 1
    variables = mock_session.post.call_args.kwargs["json"]["variables"]
    assert variables["state"] == ["DETECTED"]
    assert variables["hasIssues"] is False
    assert variables["hasMergeRequest"] is False


def test_select_unknown_phase_falls_back_to_all_filter(mock_session, caplog):
    """A typo / future phase string should not crash; falls back to `all`'s
    DETECTED filter AND logs a WARN naming the supported phases."""
    import logging

    mock_session.post.return_value = _empty_page()
    with caplog.at_level(logging.WARNING):
        Orchestrator(
            _ctx_with_phase(mock_session, "future-phase-not-yet-defined")
        ).select()
    variables = mock_session.post.call_args.kwargs["json"]["variables"]
    assert variables["state"] == ["DETECTED"]
    assert variables["hasIssues"] is False
    assert variables["hasMergeRequest"] is False
    assert any(
        "Unknown --phase" in record.message
        and "future-phase-not-yet-defined" in record.message
        for record in caplog.records
    )
