"""
${NAME} references in notification url / headers: the secret is taken from
the environment instead of being written in plc_config.yaml.
"""

import logging
import os
import sys

import pytest

from plc_discovery.config_loader import ConfigLoader
from plc_discovery.notifications import NotificationManager, expand_env, holds_literal_secret


def _destination(**kwargs):
    return {"name": "hook", "type": "webhook", **kwargs}


def test_references_are_replaced_by_environment_variables(monkeypatch):
    monkeypatch.setenv("PLC_HOOK_URL", "https://example.com/hook/abc")
    monkeypatch.setenv("PLC_TOKEN", "s3cret")
    manager = NotificationManager.from_config(
        {
            "notifications": [
                _destination(url="${PLC_HOOK_URL}", headers={"Authorization": "Bearer ${PLC_TOKEN}"}),
            ]
        }
    )
    (handler,) = manager._handlers.values()
    assert handler.config.url == "https://example.com/hook/abc"
    assert handler.config.headers == {"Authorization": "Bearer s3cret"}


def test_a_dollar_without_braces_is_left_alone(monkeypatch):
    monkeypatch.setenv("TOKEN", "x")
    assert expand_env("https://example.com/a$TOKEN/$1") == "https://example.com/a$TOKEN/$1"
    assert expand_env(5) == 5


def test_destination_with_an_unset_variable_is_not_used(monkeypatch, caplog):
    monkeypatch.delenv("PLC_UNSET_URL", raising=False)
    with caplog.at_level(logging.ERROR, logger="plc_discovery.notifications"):
        manager = NotificationManager.from_config({"notifications": [_destination(url="${PLC_UNSET_URL}")]})
    assert manager._handlers == {}
    assert any("PLC_UNSET_URL" in r.getMessage() for r in caplog.records)


def _validate(destination, tmp_path):
    loader = ConfigLoader()
    loader.config["notifications"] = [destination]
    return loader._validate_notifications()


def test_unset_variable_is_a_config_error(monkeypatch, tmp_path):
    monkeypatch.delenv("PLC_UNSET_URL", raising=False)
    errors = _validate(_destination(url="${PLC_UNSET_URL}"), tmp_path)
    assert any("PLC_UNSET_URL" in e and "not set" in e for e in errors), errors
    # A disabled destination is not sent to: no error
    assert _validate(_destination(url="${PLC_UNSET_URL}", enabled=False), tmp_path) == []


def test_url_from_a_variable_is_checked_after_expansion(monkeypatch, tmp_path):
    monkeypatch.setenv("PLC_HOOK_URL", "ftp://example.com/x")
    errors = _validate(_destination(url="${PLC_HOOK_URL}"), tmp_path)
    assert any("must start with http" in e for e in errors), errors
    monkeypatch.setenv("PLC_HOOK_URL", "https://example.com/x")
    assert _validate(_destination(url="${PLC_HOOK_URL}"), tmp_path) == []


def test_the_settings_keep_the_reference_not_the_secret(monkeypatch):
    # The GUI saves the loaded settings back: the secret must not be written
    monkeypatch.setenv("PLC_HOOK_URL", "https://example.com/hook/abc")
    config = {"notifications": [_destination(url="${PLC_HOOK_URL}")]}
    NotificationManager.from_config(config)
    assert config["notifications"][0]["url"] == "${PLC_HOOK_URL}"


@pytest.mark.parametrize(
    "destination, literal",
    [
        (_destination(url="https://example.com/x"), True),
        (_destination(url="${URL}"), False),
        (_destination(url="https://hooks.slack.com/services/${SLACK_PATH}"), False),
        (_destination(url="${URL}", headers={"Authorization": "Bearer abc"}), True),
        (_destination(url="${URL}", headers={"Authorization": "Bearer ${TOKEN}"}), False),
    ],
)
def test_literal_secrets_are_told_from_references(destination, literal):
    assert holds_literal_secret(destination) is literal


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX file permissions")
def test_readable_config_with_only_references_is_not_warned_about(tmp_path, caplog, monkeypatch):
    monkeypatch.setenv("PLC_HOOK_URL", "https://example.com/x")
    path = tmp_path / "plc_config.yaml"
    path.write_text("notifications:\n  - name: hook\n    type: webhook\n    url: ${PLC_HOOK_URL}\n")
    os.chmod(path, 0o644)
    with caplog.at_level(logging.WARNING, logger="plc_discovery.config_loader"):
        ConfigLoader(str(path)).load()
    assert not any("chmod 600" in r.getMessage() for r in caplog.records)
