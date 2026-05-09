"""JSON renderer — compliance-owned. Full unsanitized record per SPEC §3.6."""
from __future__ import annotations

import dataclasses
import json
from typing import Any

from ..domain import Classification, PartitionAction, PipelineState, ResolutionKind


def _default(obj: Any) -> Any:
    """JSON encoder for our value objects.

    Frozen dataclasses → asdict. Enums → their string value. Anything else
    becomes its str() representation as a fallback (e.g. unexpected types
    won't crash; they'll land as quoted strings the compliance team can grep).
    """
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    if isinstance(obj, Classification | PartitionAction | PipelineState | ResolutionKind):
        return obj.value
    return str(obj)


def render_json(record: Any) -> str:
    """Serialize a RunRecord to a JSON string.

    Stable shape so downstream consumers (compliance audit tooling) can diff
    runs cleanly. `indent=2` for readability; sort_keys=False to preserve the
    dataclass field order.
    """
    return json.dumps(record, default=_default, indent=2, sort_keys=False)
