"""Sanitize untrusted input before it lands in Markdown or GitLab mutations.

See SPEC.md §3.6 for the trust boundary. AppSec-reviewer-mandated.

v0.2 M3 review corrections (2026-05-11):
- `sanitize_for_single_field` collapses newlines, defending the 5-field
  audit-comment shape against LLM-supplied newline-injection that could
  forge a `\\nattestation=...` line (AppSec finding #1).
- `redact_pii_patterns` covers GDPR Art. 5(c) data-minimization on the
  audit-comment path. The same regex set will land in M4 for the issue
  body (per `docs/dap-fp-flow-behavior.md` §12); landing it here in M3
  prevents Privacy BLOCKER #1 (LLM-rationale leaks PII to Reporter+).
"""
from __future__ import annotations

import html
import re

# Strip ASCII control chars (except tab/newline/CR) and DEL, plus Unicode
# bidi-override + zero-width characters that survive `html.escape` and enable
# Trojan-Source-style display swaps on attacker-controlled vuln titles /
# descriptions (Reviewer-AppSec M4 finding #5). Covered ranges:
#   ASCII: \x00-\x08, \x0b-\x0c, \x0e-\x1f, \x7f
#   Zero-width + bidi marks: U+200B..U+200F (ZWSP, ZWNJ, ZWJ, LRM, RLM)
#   Bidi override: U+202A..U+202E (LRE, RLE, PDF, LRO, RLO)
#   Isolate marks: U+2066..U+2069 (LRI, RLI, FSI, PDI)
_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]"
)
_NEWLINE_RE = re.compile(r"[\n\r]+")

# Markdown structural metacharacters that, on a single line of attacker-
# controlled body content, can spoof headings / lists / code fences and
# visually swallow legitimate sections (Reviewer-AppSec M4 finding #1+#2).
# Backslash-escape these at line starts and around fence sequences. Applied
# by `sanitize_for_markdown_body` only — the audit-comment surface
# (`sanitize_for_single_field`) collapses newlines so structural-metacharacter
# injection cannot break out of one line.
_MD_HEADING_LIST_LINE_START_RE = re.compile(
    r"^(#{1,6}|[>*+\-]|\d+\.)(\s|$)", re.MULTILINE
)
_MD_CODE_FENCE_RE = re.compile(r"(?m)^([`~]{3,})")

# PII redaction patterns — applied BEFORE `sanitize_for_markdown` so the
# redaction tokens (e.g. `<REDACTED>`) survive HTML-escape unchanged.
# Order matters: bearer-shape strings before email shape (the GitLab PAT
# pattern `glpat-…` would otherwise be caught by neither and survive).
_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization / Cookie / Set-Cookie headers — strip the whole value.
    # Tokens use square brackets so they survive `html.escape` unchanged
    # (angle brackets get HTML-escaped after this step).
    (re.compile(r"(?i)(authorization)\s*[:=]\s*\S+"), r"\1: [REDACTED]"),
    (re.compile(r"(?i)(set-cookie|cookie)\s*[:=]\s*\S+"), r"\1: [REDACTED]"),
    # Common bearer prefixes — truncate + marker.
    (re.compile(r"\b(glpat-|glcbt-|glptt-|eyJ)[A-Za-z0-9_\-.]{12,}"), r"\1[REDACTED]"),
    # Email shape.
    (re.compile(r"\b[\w.+-]+@[\w.-]+\.\w+\b"), "[email-redacted]"),
    # IBAN (15-34 chars; country code + check digits + BBAN). Permissive
    # detector for the v0.2 trial; tighten per-customer pattern in M4 if needed.
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[iban-redacted]"),
    # US SSN (NNN-NN-NNNN).
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[ssn-redacted]"),
    # UK NHS number (NNN NNN NNNN or NNN-NNN-NNNN; 10 digits with checksum).
    (re.compile(r"\b\d{3}[\s-]\d{3}[\s-]\d{4}\b"), "[nhs-redacted]"),
    # Singapore NRIC / FIN: letter + 7 digits + check letter.
    (re.compile(r"\b[STFG]\d{7}[A-Z]\b"), "[nric-redacted]"),
    # E.164-shape phone numbers (`+` followed by 7-15 digits, optional spaces /
    # hyphens between groups). Avoid matching CWE-99 identifiers by requiring
    # the leading `+`.
    (re.compile(r"\+\d[\d\s\-]{6,18}\d"), "[phone-redacted]"),
)

# Hard size cap (per `docs/dap-fp-flow-behavior.md` §12): truncate the input
# at 8 KB before any further sanitization. Defends against multi-MB evidence
# blobs landing in Reporter+-visible comments and against pathological regex
# runtime on attacker-crafted oversized inputs.
_MAX_INPUT_SIZE_BYTES = 8 * 1024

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


def redact_pii_patterns(text: str | None) -> str:
    """Replace common PII patterns with redaction tokens.

    Covers (v0.2.0-alpha1 expansion per reviewer-privacy finding #3):
    Authorization / Cookie / Set-Cookie header values, `glpat-` / `glcbt-`
    / `glptt-` / `eyJ`-prefixed bearer tokens, email-shaped strings, IBAN,
    US SSN, UK NHS number, Singapore NRIC/FIN, E.164 phone numbers.

    Returns the redacted string. Inputs over 8 KB are truncated up-front
    (per `dap-fp-flow-behavior.md` §12). Does NOT sanitize Markdown / control
    chars — pair with `sanitize_for_markdown` when the result lands in
    user-visible Markdown.

    Reviewer-Privacy BLOCKER #1 fix: the M3 audit-comment path embeds
    LLM-derived `rationale` content. Per `docs/dap-fp-flow-behavior.md`
    §11-12, the LLM may quote back source-code excerpts containing PII.
    Apply this BEFORE M4's full evidence-sanitization so the comment
    surface (Reporter+ visible) does not become a wider PII exposure
    than the protected M4 issue-body surface.
    """
    if text is None:
        return ""
    if len(text) > _MAX_INPUT_SIZE_BYTES:
        text = text[:_MAX_INPUT_SIZE_BYTES] + " ...[truncated]"
    out = text
    for pattern, replacement in _PII_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def sanitize_for_markdown_body(text: str | None, *, max_len: int) -> str:
    """Sanitize untrusted text destined for a multi-line Markdown section body.

    Same as `sanitize_for_markdown` PLUS escapes Markdown structural
    metacharacters that the standard sanitizer leaves intact: line-starting
    `#`/`>`/`*`/`-`/`+`/`<digit>.` (heading + list markers) and triple-fence
    sequences. Reviewer-AppSec M4 finding #1+#2: a scanner-supplied
    `vuln.description` containing `\\n### Orchestrator FP-detection reasoning`
    could otherwise spoof a forged orchestrator section, and a literal
    ``\\u0060\\u0060\\u0060`` opens a fenced block that visually swallows
    subsequent legitimate sections.

    Output is bit-identical to `sanitize_for_markdown` on inputs that have no
    structural metacharacters. The escape uses backslash-prefix (Markdown's
    standard literal-character mechanism).
    """
    if text is None:
        return ""
    s = _CTRL_RE.sub("", text)
    s = _strip_markdown_links(s)
    # Neutralize heading / list / blockquote line starts.
    s = _MD_HEADING_LIST_LINE_START_RE.sub(r"\\\1\2", s)
    # Neutralize code-fence sequences (triple or longer backtick / tilde lines).
    s = _MD_CODE_FENCE_RE.sub(r"\\\1", s)
    s = html.escape(s, quote=False)
    if len(s) > max_len:
        s = s[:max_len].rstrip() + "..."
    return s


def sanitize_for_single_field(text: str | None, *, max_len: int) -> str:
    """Sanitize untrusted input for a single newline-sensitive field.

    Same as `sanitize_for_markdown` PLUS collapses newlines + carriage
    returns to a single space — protecting structured comment formats
    (e.g. the 5-field audit comment in `domain/audit.py`) against
    LLM-supplied newline-injection that would otherwise forge a fake
    `\\nattestation=...\\n` line. Reviewer-AppSec finding #1.
    """
    if text is None:
        return ""
    redacted = redact_pii_patterns(text)
    s = _CTRL_RE.sub("", redacted)
    s = _NEWLINE_RE.sub(" ", s)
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
