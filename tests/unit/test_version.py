"""Unit tests for api.version."""
from __future__ import annotations

import pytest

from gitlab_dap_vuln_orchestrator.api.version import (
    Deployment,
    classify_deployment,
    detect,
    parse_version_string,
)
from tests.conftest import load_fixture


@pytest.mark.parametrize(
    "raw,major,minor,patch",
    [
        ("18.10.5-ee", 18, 10, 5),
        ("18.11.0-pre", 18, 11, 0),
        ("18.11.0", 18, 11, 0),
        ("19.0.1", 19, 0, 1),
    ],
)
def test_parse_version_string(raw, major, minor, patch):
    v = parse_version_string(raw)
    assert (v.major, v.minor, v.patch) == (major, minor, patch)


@pytest.mark.parametrize("raw", ["", "not-a-version", "v18", "18", "18.10"])
def test_parse_version_string_raises_on_unparseable(raw):
    with pytest.raises(ValueError, match="Cannot parse version"):
        parse_version_string(raw)


@pytest.mark.parametrize(
    "host,expected",
    [
        ("https://gitlab.com", Deployment.GITLAB_COM),
        ("https://gitlab.example.com", Deployment.SELF_MANAGED),
        ("https://fixture-instance.gitlab-dedicated.com", Deployment.DEDICATED),
        ("https://tenant.gitlab-dedicated.com", Deployment.DEDICATED),
    ],
)
def test_classify_deployment(host, expected):
    assert classify_deployment(host) == expected


def test_detect_combines_version_and_deployment(mock_session):
    mock_session.get.return_value.json.return_value = load_fixture("version/18_10_5_dedicated.json")
    v = detect(mock_session, "https://fixture-instance.gitlab-dedicated.com")
    assert v.major == 18 and v.minor == 10 and v.patch == 5
    assert v.deployment == Deployment.DEDICATED
    assert v.capabilities.supports_aiaction_resolve is False


def test_detect_18_11_supports_aiaction(mock_session):
    mock_session.get.return_value.json.return_value = load_fixture("version/18_11_0_saas.json")
    v = detect(mock_session, "https://gitlab.com")
    assert v.capabilities.supports_aiaction_resolve is True
    assert v.deployment == Deployment.GITLAB_COM
