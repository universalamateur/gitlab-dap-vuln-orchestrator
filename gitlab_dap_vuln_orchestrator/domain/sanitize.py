"""Sanitize untrusted input before it lands in Markdown or GitLab mutations.

See SPEC.md §3.6 for the trust boundary. AppSec-reviewer-mandated.
"""
from __future__ import annotations

import html
import re

# Strip ASCII control chars except tab/newline/CR; strip DEL.
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Markdown link [text](url) and image ![alt](url) — replace with text only.
_MD_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")


def sanitize_for_markdown(text: str | None, *, max_len: int) -> str:
    """Sanitize an untrusted string for embedding in a Markdown body.

    1. Strip control chars.
    2. Replace Markdown link/image syntax with the link text only.
    3. HTML-escape <, >, &.
    4. Truncate to max_len; append '...' marker when truncated.

    Caller is responsible for fencing the result inside ```text if needed.
    """
    if text is None:
        return ""
    s = _CTRL_RE.sub("", text)
    s = _MD_LINK_RE.sub(r"\1", s)
    s = html.escape(s, quote=False)
    if len(s) > max_len:
        s = s[:max_len].rstrip() + "..."
    return s


def sanitize_title(text: str | None, *, max_len: int = 200) -> str:
    """Sanitize an untrusted string for use as a GitLab issue/MR title.

    Stricter than markdown body: collapse whitespace including newlines,
    strip backticks and pipes (Markdown table delimiters).
    """
    if text is None:
        return ""
    s = _CTRL_RE.sub("", text)
    s = _MD_LINK_RE.sub(r"\1", s)
    s = re.sub(r"[`|\n\r\t]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    s = html.escape(s, quote=False)
    if len(s) > max_len:
        s = s[:max_len].rstrip() + "..."
    return s
