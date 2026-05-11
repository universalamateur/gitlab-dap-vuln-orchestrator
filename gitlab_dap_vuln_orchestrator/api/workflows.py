"""DAP workflow trigger.

POST /api/v4/ai/duo_workflows/workflows — confirmed working on 18.10.5
per the 2026-05-07 reference call. Goes through client.rest_post per
errata E1 — never reach into client._session / client._headers.
"""
from __future__ import annotations

import logging

from ..workflows.privileges import resolve
from .client import GitlabClient

LOG = logging.getLogger(__name__)


class WorkflowTrigger:
    def __init__(self, *, client: GitlabClient, agent_privileges_set: str = "standard") -> None:
        self.client = client
        self.privileges = resolve(agent_privileges_set)

    def trigger_sast_fp(self, vuln_gid: str, *, project_id: int) -> dict:
        """Trigger the sast_fp_detection/v1 foundational flow on one vulnerability.

        `goal` is the vulnerability's NUMERIC ID as a string, not the GID. The
        DAP workflow controller calls `Vulnerability.find_by_id(goal)` for event
        tracking + flow execution, so GIDs (`gid://gitlab/Vulnerability/123`)
        do not parse and the resulting workflow runs against a null vuln —
        which is why earlier orchestrator runs got 201 but `Vulnerability.latestFlag`
        never populated. Source: `ee/lib/api/ai/duo_workflows/workflows.rb`
        and the bulk-fp-trigger reference (`trigger_fp.py`).

        Returns the parsed JSON body of the workflow record (id, session_url, ...).
        Raises RuntimeError on HTTP >= 400.
        """
        # Extract numeric tail from the GID.
        numeric_id = vuln_gid.rsplit("/", 1)[-1]
        body = {
            "project_id": project_id,
            "goal": numeric_id,
            "workflow_definition": "sast_fp_detection/v1",
            "start_workflow": True,
            "agent_privileges": self.privileges,
            "pre_approved_agent_privileges": self.privileges,
            "environment": "web",
        }
        resp = self.client.rest_post("/api/v4/ai/duo_workflows/workflows", json=body)
        if resp.status_code >= 400:
            raise RuntimeError(
                f"DAP trigger failed HTTP {resp.status_code}: {resp.text[:300]}"
            )
        return resp.json()
