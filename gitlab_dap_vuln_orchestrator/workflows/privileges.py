"""Named permission sets for the GitLab Duo workflow client."""
from __future__ import annotations

# Symbolic names — keep stable across versions.
READ_REPOSITORY = 1
READ_MERGE_REQUEST = 2
READ_ISSUE = 3
READ_PIPELINE = 4
READ_VULNERABILITY = 5

_SETS: dict[str, list[int]] = {
    "standard": [
        READ_REPOSITORY,
        READ_MERGE_REQUEST,
        READ_ISSUE,
        READ_PIPELINE,
        READ_VULNERABILITY,
    ],
    "minimal": [READ_REPOSITORY, READ_VULNERABILITY],
}


def resolve(name: str) -> list[int]:
    """Map a named privilege set to the integer list the DAP API expects.

    Raises ValueError on unknown names.
    """
    if name not in _SETS:
        raise ValueError(f"unknown agent_privileges_set: {name!r} (known: {list(_SETS)})")
    return list(_SETS[name])
