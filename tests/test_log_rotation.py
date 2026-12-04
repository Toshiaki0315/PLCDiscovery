"""
Rotation of the log file and the audit log (logging.max_size_mb /
logging.backup_count): long periodic runs must not fill the disk.
"""

import json
import logging
import os
import stat
import sys
from unittest.mock import MagicMock

import pytest

import plc_scanner
from plc_discovery import audit_log, utils
from plc_discovery.audit_log import AuditLogger
from plc_discovery.config_loader import ConfigLoader, log_rotation

posix_only = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX file permissions")


def _loader(logging_section):
    loader = ConfigLoader()
    loader.config["logging"].update(logging_section)
    loader._file_config = {"logging": dict(logging_section)}
    return loader


def test_rotation_settings_default_and_explicit():
    assert log_rotation({}) == (20 * 1024 * 1024, 10)
    assert log_rotation({"max_size_mb": 0.5, "backup_count": 3}) == (512 * 1024, 3)
    assert log_rotation({"max_size_mb": 0}) == (0, 10)
    assert log_rotation(None) == (20 * 1024 * 1024, 10)


@pytest.mark.parametrize(
    "section, message",
    [
        ({"max_size_mb": -1}, "logging.max_size_mb"),
        ({"max_size_mb": "big"}, "logging.max_size_mb"),
        ({"backup_count": 0}, "logging.backup_count"),
        ({"backup_count": 2.5}, "logging.backup_count"),
    ],
)
def test_invalid_rotation_settings_are_errors(section, message):
    errors = _loader(section).validate()
    assert any(message in e for e in errors), errors


def test_rotation_settings_are_known_keys(caplog):
    with caplog.at_level(logging.WARNING, logger="plc_discovery.config_loader"):
        assert _loader({"max_size_mb": 5, "backup_count": 2}).validate() == []
    assert not any("not a known setting" in r.getMessage() for r in caplog.records)


def test_rotate_file_shifts_generations_and_drops_the_oldest(tmp_path):
    path = tmp_path / "audit.log"
    for text in ("one", "two", "three", "four"):
        path.write_text(text)
        utils.rotate_file(path, 2)
    assert not path.exists()
    assert (tmp_path / "audit.log.1").read_text() == "four"
    assert (tmp_path / "audit.log.2").read_text() == "three"
    assert not (tmp_path / "audit.log.3").exists()


def test_audit_log_is_rotated_and_keeps_every_line_whole(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditLogger(log_file=str(path), max_bytes=400, backup_count=2)
    for i in range(30):
        audit.log_error(f"event {i}")
    audit.close()
    files = [path, tmp_path / "audit.log.1", tmp_path / "audit.log.2"]
    assert all(f.exists() for f in files)
    assert not (tmp_path / "audit.log.3").exists()
    for f in files[1:]:
        assert f.stat().st_size <= 400
        for line in f.read_text(encoding="utf-8").splitlines():
            json.loads(line)  # never split inside a record
    # The newest events are in the current file
    assert "event 29" in path.read_text(encoding="utf-8")


def test_audit_log_without_a_limit_only_grows(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditLogger(log_file=str(path), max_bytes=0, backup_count=5)
    for i in range(30):
        audit.log_error(f"event {i}")
    audit.close()
    assert len(path.read_text(encoding="utf-8").splitlines()) == 30
    assert not (tmp_path / "audit.log.1").exists()


def test_a_failed_audit_rotation_keeps_appending(tmp_path, monkeypatch, caplog):
    # Windows: another program holding the file open makes the rename fail
    path = tmp_path / "audit.log"

    attempts = []

    def refuse(*args):
        attempts.append(args)
        raise PermissionError("in use")

    monkeypatch.setattr(audit_log, "rotate_file", refuse)
    audit = AuditLogger(log_file=str(path), max_bytes=400, backup_count=2)
    with caplog.at_level(logging.ERROR, logger="plc_discovery.audit_log"):
        for i in range(30):
            audit.log_error(f"event {i}")
    audit.close()
    assert len(path.read_text(encoding="utf-8").splitlines()) == 30
    assert any("Cannot rotate the audit log" in r.getMessage() for r in caplog.records)
    # Tried again after about max_bytes of growth (every second record of
    # these), not before each of the 27 records past the limit
    assert 1 <= len(attempts) <= 15


@posix_only
def test_audit_log_files_started_by_a_rotation_are_private(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditLogger(log_file=str(path), max_bytes=100, backup_count=2)
    for i in range(5):
        audit.log_error(f"event {i}")
    audit.close()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_cli_audit_log_uses_the_config_rotation(tmp_path, monkeypatch):
    seen = {}

    def init(log_file, **kwargs):
        seen.update(kwargs)
        return AuditLogger()

    monkeypatch.setattr(plc_scanner, "init_audit_logger", init)
    loader = _loader({"audit_log": str(tmp_path / "audit.log"), "max_size_mb": 1, "backup_count": 4})
    plc_scanner._init_audit(MagicMock(audit_log=None), loader)
    assert seen["max_bytes"] == 1024 * 1024 and seen["backup_count"] == 4


@pytest.fixture
def restore_root_logger():
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield root
    for handler in root.handlers:
        if handler not in handlers:
            root.removeHandler(handler)
            handler.close()
    root.setLevel(level)


def test_config_log_file_is_rotated(tmp_path, restore_root_logger):
    log_file = tmp_path / "scan.log"
    loader = _loader({"level": "INFO", "file": str(log_file), "max_size_mb": 0.001, "backup_count": 2})
    plc_scanner._apply_config_logging(MagicMock(verbose=False, quiet=False), loader)
    handlers = [h for h in restore_root_logger.handlers if isinstance(h, utils.PrivateRotatingFileHandler)]
    assert len(handlers) == 1
    assert handlers[0].maxBytes == 1048 and handlers[0].backupCount == 2
    for i in range(100):
        handlers[0].handle(logging.makeLogRecord({"msg": f"line {i} " + "x" * 40, "levelno": logging.WARNING}))
    handlers[0].flush()
    assert (tmp_path / "scan.log.1").exists() and (tmp_path / "scan.log.2").exists()
    assert not (tmp_path / "scan.log.3").exists()
    if not sys.platform.startswith("win"):
        assert stat.S_IMODE(os.stat(log_file).st_mode) == 0o600
