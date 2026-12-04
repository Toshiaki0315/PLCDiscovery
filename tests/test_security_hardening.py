"""
Regression tests of the security hardening: webhook redirects, private
output files, Windows system commands, the dependency lock and the CI
workflow settings.
"""

import asyncio
import logging
import os
import re
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from plc_discovery import notifications, utils
from plc_discovery.audit_log import AuditLogger
from plc_discovery.config import DataPoint, StatusCode
from plc_discovery.config_loader import ConfigLoader
from plc_discovery.database import DatabaseConfig, DatabaseExporter
from plc_discovery.notifications import (
    NotificationConfig,
    NotificationEvent,
    NotificationManager,
    NotificationType,
    WebhookHandler,
)
from plc_discovery.output import CSVExporter

ROOT = Path(__file__).resolve().parent.parent
posix_only = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX file permissions")


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


class _Server:
    """A local HTTP server answering every POST with ``status`` (and
    ``location``); records the headers of each request it gets"""

    def __init__(self, status: int, location: str = ""):
        received = self.received = []

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                received.append(dict(self.headers))
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET = _answer

            def log_message(self, *args):
                pass

        self._httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}/hook"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


def test_webhook_redirect_is_not_followed_and_keeps_the_token_home(monkeypatch):
    # urllib sent the request again, Authorization header included, to the
    # host a redirect named
    monkeypatch.setattr(notifications, "AIOHTTP_AVAILABLE", False)
    elsewhere = _Server(200)
    redirecting = _Server(302, location=elsewhere.url)
    try:
        config = NotificationConfig(
            name="hook",
            type="webhook",
            url=redirecting.url,
            headers={"Authorization": "Bearer secret"},
            retry_count=3,
            timeout_seconds=5,
        )
        event = NotificationEvent(type=NotificationType.SCAN_COMPLETE, title="t", message="m")
        sent = asyncio.run(WebhookHandler(config).send(event))
    finally:
        redirecting.close()
        elsewhere.close()
    assert sent is False
    assert elsewhere.received == []
    assert len(redirecting.received) == 1  # a redirect is not sent again


def test_webhook_error_answer_is_still_retried(monkeypatch):
    monkeypatch.setattr(notifications, "AIOHTTP_AVAILABLE", False)
    real_sleep = asyncio.sleep
    monkeypatch.setattr(notifications.asyncio, "sleep", lambda seconds: real_sleep(0))
    server = _Server(500)
    try:
        config = NotificationConfig(name="hook", type="webhook", url=server.url, retry_count=2, timeout_seconds=5)
        event = NotificationEvent(type=NotificationType.SCAN_COMPLETE, title="t", message="m")
        sent = asyncio.run(WebhookHandler(config).send(event))
    finally:
        server.close()
    assert sent is False
    assert len(server.received) == 2


def test_plain_http_notification_url_is_warned_about(caplog):
    manager = NotificationManager()
    with caplog.at_level(logging.WARNING, logger="plc_discovery.notifications"):
        manager.add_handler(NotificationConfig(name="plain", type="webhook", url="http://example.com/hook"))
        manager.add_handler(NotificationConfig(name="tls", type="webhook", url="https://example.com/hook"))
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "plain" in warnings[0] and "unencrypted" in warnings[0]


@posix_only
def test_open_private_creates_owner_only_files_and_keeps_existing_modes(tmp_path):
    new = tmp_path / "new.csv"
    with utils.open_private(new, "w", encoding="utf-8") as f:
        f.write("a")
    assert _mode(new) == 0o600
    with utils.open_private(new, "a", encoding="utf-8") as f:
        f.write("b")
    assert new.read_text() == "ab"

    shared = tmp_path / "shared.csv"
    shared.write_text("old")
    os.chmod(shared, 0o644)
    with utils.open_private(shared, "w", encoding="utf-8") as f:
        f.write("new")
    assert shared.read_text() == "new"
    assert _mode(shared) == 0o644  # the owner's choice is kept

    binary = tmp_path / "report.pdf"
    with utils.open_private(binary, "wb") as f:
        f.write(b"%PDF")
    assert binary.read_bytes() == b"%PDF" and _mode(binary) == 0o600


@posix_only
def test_output_database_and_audit_files_are_private(tmp_path):
    exporter = CSVExporter(str(tmp_path / "out"))
    point = DataPoint(address="D0", value=1, raw_hex="0001", status=StatusCode.OK, timestamp="t")
    csv_path = exporter.export_plc_data([point], "192.168.0.10")
    assert _mode(csv_path) == 0o600

    db = DatabaseExporter(DatabaseConfig(enabled=True, path=str(tmp_path / "plc.db")))
    db.close()
    assert _mode(tmp_path / "plc.db") == 0o600

    audit = AuditLogger(log_file=str(tmp_path / "audit.log"))
    audit.log_session_start()
    audit.close()
    assert _mode(tmp_path / "audit.log") == 0o600


@posix_only
def test_generated_config_template_is_private(tmp_path):
    ConfigLoader().save_template(str(tmp_path / "plc_config.yaml"))
    assert _mode(tmp_path / "plc_config.yaml") == 0o600


@posix_only
@pytest.mark.parametrize(
    "mode, notifications_section, warned",
    [
        (0o644, True, True),
        (0o600, True, False),
        (0o644, False, False),  # nothing secret in it
    ],
)
def test_readable_config_with_notifications_is_warned_about(tmp_path, caplog, mode, notifications_section, warned):
    path = tmp_path / "plc_config.yaml"
    text = "version: '1.0'\n"
    if notifications_section:
        text += "notifications:\n  - name: hook\n    type: webhook\n    url: https://example.com/x\n"
    path.write_text(text)
    os.chmod(path, mode)
    with caplog.at_level(logging.WARNING, logger="plc_discovery.config_loader"):
        ConfigLoader(str(path)).load()
    assert any("chmod 600" in r.getMessage() for r in caplog.records) is warned


def test_windows_system_commands_are_run_by_full_path(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert utils.windows_system_command("arp.exe") == os.path.join(r"C:\Windows", "System32", "arp.exe")

    import subprocess

    seen = []

    class Result:
        stdout = b""

    def run(command, **kwargs):
        seen.append(command[0])
        return Result()

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(subprocess, "run", run)
    utils.read_arp_cache()
    utils._networks_from_os()
    assert seen == [
        os.path.join(r"C:\Windows", "System32", "arp.exe"),
        os.path.join(r"C:\Windows", "System32", r"WindowsPowerShell\v1.0\powershell.exe"),
    ]


def _requirement_names(text: str):
    names = set()
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith(("-", " ")):
            names.add(re.split(r"[<>=!~;\[ ]", line)[0].lower().replace("_", "-"))
    return names


def test_lock_file_pins_every_requirement_with_hashes():
    lock = (ROOT / "requirements.lock").read_text()
    pinned = {}
    for match in re.finditer(r"^([A-Za-z0-9_.-]+)==([^ \\]+) \\\n((?:\s+--hash=sha256:[0-9a-f]{64}.*\n)+)", lock, re.M):
        pinned[match.group(1).lower().replace("_", "-")] = match.group(2)
    required = _requirement_names((ROOT / "requirements.txt").read_text())
    assert required and required <= set(pinned), f"not in requirements.lock: {required - set(pinned)}"


@pytest.mark.parametrize("workflow_file", sorted((ROOT / ".github" / "workflows").glob("*.yml")), ids=lambda p: p.name)
def test_ci_token_is_read_only_and_actions_are_pinned_to_commits(workflow_file):
    workflow = workflow_file.read_text()
    assert re.search(r"^permissions:\n  contents: read$", workflow, re.M)
    uses = re.findall(r"uses:\s*(\S+)", workflow)
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses


def test_dependabot_keeps_the_action_pins_up_to_date():
    import yaml

    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    assert any(u["package-ecosystem"] == "github-actions" for u in config["updates"])


def test_docker_images_run_as_a_user_that_is_not_root():
    dockerfile = (ROOT / "Dockerfile").read_text()
    stages = re.split(r"^FROM ", dockerfile, flags=re.M)[1:]
    for name in ("production", "simulator"):
        stage = next(s for s in stages if s.split("\n")[0].endswith(f" AS {name}"))
        users = re.findall(r"^USER (\S+)", stage, re.M)
        assert users and users[-1] not in ("root", "0"), name


def test_private_files_are_opened_binary_at_the_descriptor(monkeypatch, tmp_path):
    # Windows: a descriptor opened without O_BINARY translates "\n" itself,
    # so CSV rows written through it ended in "\r\r\n"
    monkeypatch.setattr(os, "O_BINARY", 0x8000, raising=False)
    seen = []
    real_open = os.open

    def recording_open(path, flags, mode=0o777):
        seen.append(flags)
        # The bit means something else outside Windows: not passed on there
        return real_open(path, flags if sys.platform.startswith("win") else flags & ~0x8000, mode)

    monkeypatch.setattr(os, "open", recording_open)
    for mode in ("w", "a", "wb", "ab"):
        utils.open_private(tmp_path / f"f_{mode}", mode).close()
    assert len(seen) == 4 and all(flags & 0x8000 for flags in seen)


def test_csv_rows_end_in_a_single_crlf(tmp_path):
    exporter = CSVExporter(str(tmp_path))
    point = DataPoint(address="D0", value=1, raw_hex="0001", status=StatusCode.OK, timestamp="t")
    data = Path(exporter.export_plc_data([point], "192.168.0.10")).read_bytes()
    assert b"\r\r\n" not in data and data.count(b"\r\n") == 2


def test_gui_settings_check_does_not_warn_about_its_own_temporary_file(caplog):
    from plc_discovery import settings_file

    config = {"version": "1.0", "notifications": [{"name": "h", "type": "webhook", "url": "https://example.com/x"}]}
    with caplog.at_level(logging.WARNING, logger="plc_discovery.config_loader"):
        assert settings_file.validate(config) == []
    assert not any("chmod 600" in r.getMessage() for r in caplog.records)
