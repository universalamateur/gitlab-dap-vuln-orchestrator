"""Sanitize untrusted input before it lands in Markdown or GitLab mutations.

See SPEC.md §3.6 for the trust boundary. AppSec-reviewer-mandated.
"""
from __future__ import annotations

import html
import re

# Strip ASCII control chars except tab/newline/CR; strip DEL.
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Inline Markdown link [text](url) and image ![alt](url) — replace with text only.
_MD_INLINE_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")

# Reference-style Markdown link / image: [text][label] / ![alt][label] — replace with text only.
_MD_REF_LINK_RE = re.compile(r"!?\[([^\]]*)\]\[[^\]]*\]")

# Reference-style link DEFINITION line: `[label]: url ...` — strip the entire line.
_MD_REF_DEFINITION_RE = re.compile(r"^\s*\[[^\]]+\]:\s*\S+.*$", re.MULTILINE)

# Dangerous URI schemes — strip token if any survived the link-syntax pass.
_DANGEROUS_SCHEME_RE = re.compile(r"\b(?:javascript|data|vbscript)\s*:", re.IGNORECASE)


def _strip_markdown_links(s: str) -> str:
    """Iteratively strip Markdown link / image / reference syntax until stable.

    Iteration handles nested cases like ``[a[b](x)](evil)`` where the inner
    regex match consumes the bracket on the first pass and the outer link
    becomes visible on the next pass. Reference-style definitions are stripped
    once up front (they are line-anchored).
    """
    s = _MD_REF_DEFINITION_RE.sub("", s)
    while True:
        new = _MD_REF_LINK_RE.sub(r"\1", s)
        new = _MD_INLINE_LINK_RE.sub(r"\1", new)
        if new == s:
            break
        s = new
    return _DANGEROUS_SCHEME_RE.sub("", s)


def sanitize_for_markdown(text: str | None, *, max_len: int) -> str:
    """Sanitize an untrusted string for embedding in a Markdown body.

    1. Strip control chars.
    2. Iteratively strip Markdown link / image / reference syntax (preserve text).
    3. Strip Markdown reference-style link DEFINITIONS (``[label]: url`` lines).
    4. Strip dangerous URI scheme tokens (``javascript:`` / ``data:`` / ``vbscript:``).
    5. HTML-escape ``<``, ``>``, ``&``.
    6. Truncate to max_len; append ``...`` marker when truncated.

    Caller is responsible for fencing the result inside ```text``
    if defense-in-depth literal rendering is needed.
    """
    if text is None:
        return ""
    s = _CTRL_RE.sub("", text)
    s = _strip_markdown_links(s)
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
    s = _strip_markdown_links(s)
    s = re.sub(r"[`|\n\r\t]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    s = html.escape(s, quote=False)
    if len(s) > max_len:
        s = s[:max_len].rstrip() + "..."
    return s
