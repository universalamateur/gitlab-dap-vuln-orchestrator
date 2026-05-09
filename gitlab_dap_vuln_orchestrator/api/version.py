"""GitLab version detection + deployment classification."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import requests


class Deployment(str, Enum):
    GITLAB_COM = "gitlab-com"
    DEDICATED = "dedicated"
    SELF_MANAGED = "self-managed"


@dataclass(frozen=True)
class Capabilities:
    supports_aiaction_resolve: bool


@dataclass(frozen=True)
class GitlabVersion:
    major: int
    minor: int
    patch: int
    raw: str
    deployment: Deployment
    capabilities: Capabilities


_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def parse_version_string(raw: str) -> GitlabVersion:
    """Extract major/minor/patch from a /api/v4/version 'version' string.

    Returns a GitlabVersion with deployment=SELF_MANAGED and capabilities=False;
    use detect() for the full value.
    """
    m = _VERSION_RE.match(raw)
    if not m:
        raise ValueError(f"Cannot parse version string: {raw!r}")
    major, minor, patch = (int(m.group(i)) for i in (1, 2, 3))
    return GitlabVersion(
        major=major,
        minor=minor,
        patch=patch,
        raw=raw,
        deployment=Deployment.SELF_MANAGED,
        capabilities=Capabilities(supports_aiaction_resolve=(major, minor) >= (18, 11)),
    )


def classify_deployment(host: str) -> Deployment:
    """Hostname-pattern classification."""
    if host.startswith("https://gitlab.com") or host == "gitlab.com":
        return Deployment.GITLAB_COM
    if ".gitlab-dedicated.com" in host:
        return Deployment.DEDICATED
    return Deployment.SELF_MANAGED


def detect(session: requests.Session, host: str) -> GitlabVersion:
    """Hit GET /api/v4/version and combine with deployment classification."""
    resp = session.get(f"{host.rstrip('/')}/api/v4/version", timeout=30)
    resp.raise_for_status()
    body = resp.json()
    parsed = parse_version_string(body["version"])
    deployment = classify_deployment(host)
    capabilities = Capabilities(
        supports_aiaction_resolve=(parsed.major, parsed.minor) >= (18, 11),
    )
    return GitlabVersion(
        major=parsed.major,
        minor=parsed.minor,
        patch=parsed.patch,
        raw=parsed.raw,
        deployment=deployment,
        capabilities=capabilities,
    )
