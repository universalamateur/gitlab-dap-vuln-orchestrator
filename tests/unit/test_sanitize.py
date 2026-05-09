"""Unit tests for domain.sanitize.

All untrusted input passes through this module before being rendered into
Markdown or written back via mutations. See SPEC.md §3.6.
"""
from __future__ import annotations

from gitlab_dap_vuln_orchestrator.domain.sanitize import (
    sanitize_for_markdown,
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
