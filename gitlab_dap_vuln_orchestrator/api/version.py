"""GitLab version detection + deployment classification."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlparse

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

    Returns a GitlabVersion with deployment=SELF_MANAGED and capabilities
    derived from the version number alone. Use detect() for the authoritative
    value that also incorporates hostname classification.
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
    """Hostname-pattern classification.

    Exact-host match: only ``gitlab.com`` (with or without explicit scheme/port)
    is GITLAB_COM. Suffix match on ``.gitlab-dedicated.com`` is DEDICATED.
    Anything else is SELF_MANAGED.
    """
    parsed = urlparse(host if "://" in host else f"https://{host}")
    netloc = parsed.netloc.lower().split(":", 1)[0]  # strip port
    if netloc == "gitlab.com":
        return Deployment.GITLAB_COM
    if netloc.endswith(".gitlab-dedicated.com"):
        return Deployment.DEDICATED
    return Deployment.SELF_MANAGED


def detect(session: requests.Session, host: str, *, token: str = "") -> GitlabVersion:
    """Hit GET /api/v4/version and combine with deployment classification.

    Routes through retry_request so a 401/403 raises AuthError (exit 3) and
    a connection failure raises ConnectivityError (exit 4) — consistent with
    every other HTTP path in this package.

    `token` carries the PRIVATE-TOKEN header value when supplied. The /api/v4/version
    endpoint requires authentication on GitLab.com; the orchestrator threads the
    operator's PAT through here. Default empty preserves the older test-time
    contract (mocked sessions don't care about auth).
    """
    from .retry import retry_request  # local import avoids circular at module load

    headers = {"PRIVATE-TOKEN": token} if token else {}

    def call() -> requests.Response:
        return session.get(
            f"{host.rstrip('/')}/api/v4/version", headers=headers, timeout=30
        )

    resp = retry_request(call)
    if resp.status_code != 200:
        raise RuntimeError(f"Version probe failed: HTTP {resp.status_code}")
    body = resp.json()
    parsed = parse_version_string(body["version"])
    deployment = classify_deployment(host)
    return GitlabVersion(
        major=parsed.major,
        minor=parsed.minor,
        patch=parsed.patch,
        raw=parsed.raw,
        deployment=deployment,
        capabilities=parsed.capabilities,
    )
