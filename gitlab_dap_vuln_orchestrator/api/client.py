"""HTTP client. Only this module talks to GitLab over the wire."""
from __future__ import annotations

import logging

import requests
from requests.adapters import HTTPAdapter

from .rate_limit import RateLimit
from .retry import retry_request

LOG = logging.getLogger(__name__)


class GitlabClient:
    """Pooled requests.Session + GraphQL helper.

    Single instance per orchestrator run. Inject into stages via OrchestratorContext.
    """

    def __init__(
        self,
        *,
        host: str,
        token: str,
        session: requests.Session | None = None,
        timeout: int = 30,
        max_attempts: int = 3,
    ) -> None:
        if not host.startswith("https://"):
            raise ValueError(
                "TLS required: GitlabClient host must use https:// scheme. "
                f"Got: {host!r}"
            )
        self.host = host.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._max_attempts = max_attempts
        self.rate_limit = RateLimit()
        self._session = session or self._build_session()

    def _build_session(self) -> requests.Session:
        s = requests.Session()
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=10)
        s.mount("https://", adapter)
        return s

    @property
    def session(self) -> requests.Session:
        """Read-only handle to the underlying pooled `requests.Session`.

        Exposed in v0.2.0-alpha1 (reviewer-peer-dev finding #8) so callers
        that need the raw session (e.g. `api.version.detect`) stop reaching
        into the private `client._session` attribute.
        """
        return self._session

    def _headers(self) -> dict[str, str]:
        return {
            "PRIVATE-TOKEN": self._token,
            "Content-Type": "application/json",
        }

    def graphql(self, query: str, variables: dict) -> dict:
        """Execute a GraphQL query. Returns the 'data' object.

        Raises RuntimeError on GraphQL errors[]; AuthError on 401/403;
        ConnectivityError on network failure (via retry_request).
        """
        self.rate_limit.maybe_sleep()
        url = f"{self.host}/api/graphql"

        def call() -> requests.Response:
            return self._session.post(
                url,
                headers=self._headers(),
                json={"query": query, "variables": variables},
                timeout=self._timeout,
            )

        resp = retry_request(call, max_attempts=self._max_attempts)
        self.rate_limit.observe(resp)
        if resp.status_code != 200:
            raise RuntimeError(f"GraphQL HTTP {resp.status_code}: {resp.text[:500]}")
        body = resp.json()
        if body.get("errors"):
            raise RuntimeError(f"GraphQL errors: {body['errors']}")
        return body.get("data", {})

    def rest_get(self, path: str) -> requests.Response:
        """Plain REST GET (used for /api/v4/version and project ID resolution)."""
        self.rate_limit.maybe_sleep()
        url = f"{self.host}{path}"

        def call() -> requests.Response:
            return self._session.get(url, headers=self._headers(), timeout=self._timeout)

        resp = retry_request(call, max_attempts=self._max_attempts)
        self.rate_limit.observe(resp)
        return resp

    def rest_post(self, path: str, *, json: dict) -> requests.Response:
        """Plain REST POST (used by api/workflows.py for the DAP trigger).

        Goes through retry_request + rate_limit.observe identically to rest_get
        and graphql. Caller inspects status_code + parses .json() per surface.
        """
        self.rate_limit.maybe_sleep()
        url = f"{self.host}{path}"

        def call() -> requests.Response:
            return self._session.post(
                url, headers=self._headers(), json=json, timeout=self._timeout
            )

        resp = retry_request(call, max_attempts=self._max_attempts)
        self.rate_limit.observe(resp)
        return resp

    def current_user(self) -> dict:
        """Return the PAT-bound `/api/v4/user` payload.

        Used by the v0.2 M3 separation-of-duties check (see DAP-AUTH-CONSTRAINTS
        §3.8.1): when `auto_dismiss_fp.mode == "attested"`, the
        `attested_by` username MUST NOT equal `current_user.username`.

        Raises RuntimeError on non-200 (the caller decides whether to exit-3,
        exit-5, or surface as a config error).
        """
        resp = self.rest_get("/api/v4/user")
        if resp.status_code != 200:
            raise RuntimeError(
                f"/api/v4/user lookup failed: HTTP {resp.status_code}"
            )
        body = resp.json()
        if not isinstance(body, dict):
            raise RuntimeError(
                f"/api/v4/user returned unexpected payload type: {type(body).__name__}"
            )
        return body

    def rest_put(self, path: str, *, json: dict) -> requests.Response:
        """Plain REST PUT (used by Stage 4 issue title (k of N) renames).

        Same retry / rate-limit observation contract as rest_post.
        """
        self.rate_limit.maybe_sleep()
        url = f"{self.host}{path}"

        def call() -> requests.Response:
            return self._session.put(
                url, headers=self._headers(), json=json, timeout=self._timeout
            )

        resp = retry_request(call, max_attempts=self._max_attempts)
        self.rate_limit.observe(resp)
        return resp
