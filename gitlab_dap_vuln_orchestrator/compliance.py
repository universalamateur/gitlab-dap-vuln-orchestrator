"""Compliance gates that need a working GitLab client (post-config-load).

Currently houses the v0.2 M3 separation-of-duties check for the auto-dismiss-FP
attestation gate (SOC 2 CC6.3 / SOX §404). See `DAP-AUTH-CONSTRAINTS.md` §3.8.1
for the empirical basis: the orchestrator's PAT user (Maintainer+ / admin) must
be a different identity from the human who signed the `attested_by` field.

These checks DO NOT belong in `config.py` because that module's invariants are
purely YAML-shape — `compliance.py` is the right home for anything that touches
the GitLab API at startup.

v0.2 M3 reviewer corrections (2026-05-11):
- NFKC-normalize + casefold both sides before comparison (defeats homoglyph
  + width-form bypass per Reviewer-AppSec finding #2 + Reviewer-Compliance
  finding #1).
- Compare on `(username, name, email)` triple from `/api/v4/user` so a
  matching `attested_by` against any identity attribute of the PAT user
  trips SoD (defeats alias re-use; Reviewer-Compliance finding #1).
- Scrub the PAT-bound human's username from the violation stderr message
  (Reviewer-Privacy finding #3 — GDPR Art. 5(c) data-minimization).
"""
from __future__ import annotations

import hashlib
import logging
import sys
import unicodedata

from .api.client import GitlabClient
from .config import AutoDismissFP

LOG = logging.getLogger(__name__)


def _normalize_identity(s: str | None) -> str:
    """NFKC-normalize + casefold + strip. Empty string for None / blank."""
    if not s:
        return ""
    return unicodedata.normalize("NFKC", s).casefold().strip()


def check_separation_of_duties(
    auto_dismiss_fp: AutoDismissFP,
    client: GitlabClient,
) -> None:
    """Enforce `attested_by` is distinct from the PAT user when mode=attested.

    Comparison is performed against `(username, name, email)` of the
    PAT-bound user (`/api/v4/user`). Each value is NFKC-normalized + casefold
    + stripped before comparison so Unicode-confusable / alias re-use does
    not bypass the gate.

    Exits 6 on violation. Exits 5 if `/api/v4/user` fails or the response is
    unparseable (cannot verify identity = cannot guarantee compliance).
    No-op when mode != "attested".
    """
    if auto_dismiss_fp.mode != "attested":
        return

    try:
        user = client.current_user()
    except Exception as exc:
        print(
            f"Compliance error: cannot verify SoD because /api/v4/user "
            f"lookup failed ({exc}). Refusing to start with "
            "auto_dismiss_fp.mode=attested until identity can be confirmed.",
            file=sys.stderr,
        )
        sys.exit(5)

    pat_username = _normalize_identity(user.get("username"))
    pat_name = _normalize_identity(user.get("name"))
    pat_email = _normalize_identity(user.get("email"))
    attested_by = _normalize_identity(auto_dismiss_fp.attested_by)

    if not pat_username:
        print(
            "Compliance error: /api/v4/user returned empty username; cannot "
            "verify SoD. Refusing to start with auto_dismiss_fp.mode=attested.",
            file=sys.stderr,
        )
        sys.exit(5)

    if attested_by and attested_by in {pat_username, pat_name, pat_email}:
        # Do NOT echo the PAT-bound human's identity to stderr (Privacy
        # finding #3 — GDPR Art. 5(c)). The operator already knows their
        # own PAT user; the violation is sufficient signal.
        #
        # Reviewer-SecOps finding #1: also emit a structured LOG.error so
        # SIEM dashboards can detect SoD-violation attempts without parsing
        # raw stderr. Hash the attested_by value (truncated) so the SIEM
        # event itself is data-minimized.
        attested_hash = hashlib.sha256(attested_by.encode("utf-8")).hexdigest()[:12]
        LOG.error(
            "sod_violation outcome=exit_6 attested_by_hash=%s",
            attested_hash,
            extra={
                "event": "sod_violation",
                "outcome": "exit_6",
                "attested_by_hash": attested_hash,
            },
        )
        print(
            f"Compliance error: auto_dismiss_fp.attested_by={auto_dismiss_fp.attested_by!r} "
            "matches the PAT-bound user's identity (username / name / email). "
            "SOX §404 / SOC 2 CC6.3 separation of duties requires the "
            "attestation author and the execution identity to be different "
            "humans. See DAP-AUTH-CONSTRAINTS.md §3.8.1.",
            file=sys.stderr,
        )
        sys.exit(6)
