"""Unit tests for domain.sanitize.

All untrusted input passes through this module before being rendered into
Markdown or written back via mutations. See SPEC.md §3.6.
"""
from __future__ import annotations

from gitlab_dap_vuln_orchestrator.domain.sanitize import (
    redact_pii_patterns,
    sanitize_for_markdown,
    sanitize_for_single_field,
    sanitize_title,
)


def test_strips_control_chars():
    assert "ok" in sanitize_for_markdown("o\x00k\x07", max_len=100)
    assert "\x00" not in sanitize_for_markdown("o\x00k", max_len=100)


def test_html_escapes_angle_brackets_and_amp():
    out = sanitize_for_markdown("<script>x &amp; y</script>", max_len=100)
    assert "<script>" not in out
    assert "&lt;script&gt;" in out


def test_strips_markdown_link_syntax():
    out = sanitize_for_markdown("see [click](javascript:alert(1)) now", max_len=100)
    assert "click" in out
    assert "javascript:" not in out
    assert "[click](" not in out


def test_strips_markdown_image_syntax():
    out = sanitize_for_markdown("![alt](evil) here", max_len=100)
    assert "![" not in out
    assert "alt" in out


def test_caps_length():
    text = "x" * 1000
    out = sanitize_for_markdown(text, max_len=50)
    assert len(out) <= 50 + 3  # +3 for ellipsis


def test_appends_truncation_marker_when_capped():
    text = "x" * 1000
    out = sanitize_for_markdown(text, max_len=50)
    assert out.endswith("...")


def test_short_text_unchanged_no_marker():
    out = sanitize_for_markdown("hello", max_len=100)
    assert out == "hello"


def test_sanitize_title_strips_newlines_and_pipes():
    out = sanitize_title("foo\n\n# Pwned\n|bar|", max_len=200)
    assert "\n" not in out
    assert "|" not in out
    assert "Pwned" in out  # text preserved


def test_sanitize_title_strips_backticks():
    out = sanitize_title("`malicious code`", max_len=200)
    assert "`" not in out


def test_sanitize_title_caps_at_200_default():
    out = sanitize_title("x" * 500, max_len=200)
    assert len(out) <= 200 + 3


def test_appsec_h1_nested_bracket_link_does_not_leak_javascript_uri():
    """AppSec High #1: [a[b](x)](javascript:alert) must not leak the outer URL."""
    out = sanitize_for_markdown("[a[b](x)](javascript:alert)", max_len=200)
    assert "javascript" not in out.lower()
    assert "](javascript" not in out
    assert "[" not in out  # all link syntax dissolved


def test_appsec_h2_nested_image_link_does_not_leak_evil_image():
    """AppSec High #2: [![evil](data:foo)](javascript:alert) must not leak ![](javascript:...)."""
    out = sanitize_for_markdown("[![evil](data:foo)](javascript:alert)", max_len=200)
    assert "![" not in out
    assert "javascript" not in out.lower()
    assert "data:" not in out.lower()
    # Text content "evil" is the legitimate label survival.
    assert "evil" in out


def test_appsec_h3_reference_style_link_definition_is_stripped():
    """AppSec High #3: [click][1] + [1]: javascript:... must not survive."""
    out = sanitize_for_markdown("[click][1]\n\n[1]: javascript:alert(1)", max_len=200)
    assert "javascript" not in out.lower()
    assert "[1]" not in out
    assert "[click]" not in out
    # Text content survives.
    assert "click" in out


def test_appsec_dangerous_scheme_backstop_strips_inline_javascript():
    """Defense-in-depth: a bare 'javascript:' token (no link syntax) is stripped."""
    out = sanitize_for_markdown("see javascript:alert(1) here", max_len=200)
    assert "javascript:" not in out


def test_sanitize_title_inherits_link_bypass_fixes():
    """sanitize_title must apply the same link-stripping as sanitize_for_markdown."""
    out = sanitize_title("[a[b](x)](javascript:alert)", max_len=200)
    assert "javascript" not in out.lower()
    assert "[" not in out


# ----------------------------------------------------------------------
# v0.2 M3 review corrections: PII redaction + single-field sanitizer
# ----------------------------------------------------------------------


def test_redact_pii_emails():
    out = redact_pii_patterns("contact jane.doe@example.com for details")
    assert "jane.doe@example.com" not in out
    assert "[email-redacted]" in out


def test_redact_pii_gitlab_pat():
    out = redact_pii_patterns("token=gl" "pat-1234567890abcdefghij is valid")
    assert "gl" "pat-1234567890abcdefghij" not in out
    assert "[REDACTED]" in out


def test_redact_pii_authorization_header():
    out = redact_pii_patterns("Authorization: Bearer eyJabc123def456 was used")
    assert "eyJabc123def456" not in out
    # Either Authorization is replaced wholesale (header pattern), or the
    # bearer-prefix pattern caught the eyJ separately.
    assert "[REDACTED]" in out


def test_redact_pii_cookie_header():
    out = redact_pii_patterns("Cookie: session=abc123def456 was set")
    assert "session=abc123def456" not in out
    assert "[REDACTED]" in out


def test_redact_pii_returns_empty_for_none():
    assert redact_pii_patterns(None) == ""


def test_sanitize_for_single_field_collapses_newlines():
    """Reviewer-AppSec finding #1: defends 5-field audit comment against
    `\\nattestation=forged` injection."""
    out = sanitize_for_single_field(
        "line one\nline two\rline three",
        max_len=200,
    )
    assert "\n" not in out
    assert "\r" not in out
    assert "line one line two line three" in out


def test_sanitize_for_single_field_redacts_pii():
    out = sanitize_for_single_field(
        "email is bad@example.com and token gl" "pat-xxxxxxxxxxxxxxxxxxxxx",
        max_len=200,
    )
    assert "bad@example.com" not in out
    assert "gl" "pat-xxxxxxxxxxxxxxxxxxxxx" not in out
    assert "[email-redacted]" in out


def test_sanitize_for_single_field_html_escapes():
    out = sanitize_for_single_field("<script>x</script>", max_len=200)
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
