from __future__ import annotations

from unittest.mock import MagicMock

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.workflows import WorkflowTrigger


def test_trigger_sast_fp_posts_correct_body(mock_session):
    mock_resp = MagicMock(status_code=200)
    mock_resp.headers = {}
    mock_resp.json.return_value = {"id": 99, "session_url": "https://x/sessions/99"}
    mock_session.post.return_value = mock_resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    trig = WorkflowTrigger(client=client, agent_privileges_set="standard")
    out = trig.trigger_sast_fp("gid://gitlab/Vulnerability/1", project_id=42)

    assert out["id"] == 99
    posted = mock_session.post.call_args
    body = posted.kwargs["json"]
    assert body["workflow_definition"] == "sast_fp_detection/v1"
    assert body["agent_privileges"] == [1, 2, 3, 4, 5]
    assert body["pre_approved_agent_privileges"] == [1, 2, 3, 4, 5]
    assert body["environment"] == "web"
    assert body["project_id"] == 42
    # `goal` must be the NUMERIC id, not the GID. The DAP controller calls
    # Vulnerability.find_by_id(goal); GIDs don't parse.
    assert body["goal"] == "1"
    assert body["start_workflow"] is True
    # Errata E1: trigger goes through client.rest_post, which calls
    # client._session.post with the full URL.
    assert posted.args[0] == "https://gitlab.com/api/v4/ai/duo_workflows/workflows"


def test_trigger_sast_fp_raises_runtime_error_on_failure(mock_session):
    """Failure path: HTTP 400 raises RuntimeError with the response excerpt."""
    import pytest

    mock_resp = MagicMock(status_code=400)
    mock_resp.headers = {}
    mock_resp.text = "bad workflow_definition"
    mock_session.post.return_value = mock_resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    trig = WorkflowTrigger(client=client, agent_privileges_set="standard")
    with pytest.raises(RuntimeError, match="DAP trigger failed"):
        trig.trigger_sast_fp("gid://gitlab/Vulnerability/1", project_id=42)


def test_trigger_sast_fp_omits_consumer_id_when_unset(mock_session):
    """M8: ai_catalog_item_consumer_id absent from POST body when not configured.

    Default for 18.10.x — no Gate 3, no consumer needed. Sending the field as
    null would surface in tenant audit logs and confuse the receiving Grape
    endpoint, so the key is omitted entirely when None.
    """
    mock_resp = MagicMock(status_code=201)
    mock_resp.headers = {}
    mock_resp.json.return_value = {"id": 7, "session_url": "https://x/7"}
    mock_session.post.return_value = mock_resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    trig = WorkflowTrigger(client=client, agent_privileges_set="standard")
    trig.trigger_sast_fp("gid://gitlab/Vulnerability/1", project_id=42)

    body = mock_session.post.call_args.kwargs["json"]
    assert "ai_catalog_item_consumer_id" not in body


def test_trigger_sast_fp_includes_consumer_id_when_set(mock_session):
    """M8: ai_catalog_item_consumer_id present in POST body when configured.

    Required on 18.11+ Dedicated to route through Ai::Catalog::Flows::
    ExecuteService and bypass Gate 3. See DAP-AUTH-CONSTRAINTS.md §4 + E15.
    """
    mock_resp = MagicMock(status_code=201)
    mock_resp.headers = {}
    mock_resp.json.return_value = {"id": 7, "session_url": "https://x/7"}
    mock_session.post.return_value = mock_resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    trig = WorkflowTrigger(
        client=client,
        agent_privileges_set="standard",
        ai_catalog_item_consumer_id=12345,
    )
    trig.trigger_sast_fp("gid://gitlab/Vulnerability/1", project_id=42)

    body = mock_session.post.call_args.kwargs["json"]
    assert body["ai_catalog_item_consumer_id"] == 12345
