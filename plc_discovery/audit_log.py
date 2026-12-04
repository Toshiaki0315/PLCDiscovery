"""
Audit Log Module

Provides comprehensive audit logging for PLC communications.
All read operations are logged with timestamps, addresses, and results.
"""

import json
import logging
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import IO, Any, Dict, List, Optional

from .utils import open_private, rotate_file

logger = logging.getLogger(__name__)


class AuditEventType(Enum):
    """Types of audit events"""

    SESSION_START = "SESSION_START"
    SESSION_END = "SESSION_END"
    DISCOVERY_START = "DISCOVERY_START"
    DISCOVERY_RESULT = "DISCOVERY_RESULT"
    CONNECT = "CONNECT"
    DISCONNECT = "DISCONNECT"
    READ_REQUEST = "READ_REQUEST"
    READ_SUCCESS = "READ_SUCCESS"
    READ_ERROR = "READ_ERROR"
    SCAN_START = "SCAN_START"
    SCAN_COMPLETE = "SCAN_COMPLETE"
    ERROR = "ERROR"
    WARNING = "WARNING"


@dataclass
class AuditEvent:
    """Audit log event"""

    timestamp: str
    event_type: str
    session_id: str
    plc_ip: Optional[str] = None
    protocol: Optional[str] = None
    device: Optional[str] = None
    address_start: Optional[int] = None
    address_end: Optional[int] = None
    count: Optional[int] = None
    status: Optional[str] = None
    error_message: Optional[str] = None
    duration_ms: Optional[float] = None
    data_points: Optional[int] = None
    metadata: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary, excluding None values"""
        return {k: v for k, v in asdict(self).items() if v is not None}

    def to_json(self) -> str:
        """Convert to JSON string"""
        # default=str: a value that is not JSON (a set, bytes, a path) is
        # written as text - an audit record must not be dropped for it
        return json.dumps(self.to_dict(), ensure_ascii=False, default=str)


class AuditLogger:
    """
    Audit logger for PLC operations.

    Logs all operations to file in JSON Lines format for easy parsing.
    Thread-safe implementation.
    """

    # The process-wide instance is managed by init_audit_logger() /
    # get_audit_logger(). The class itself is not a singleton: a singleton
    # silently ignored the log file passed to a later init_audit_logger().

    def __init__(
        self,
        log_file: Optional[str] = None,
        enabled: bool = True,
        console_output: bool = False,
        max_bytes: int = 0,
        backup_count: int = 0,
    ):
        self.log_file = log_file
        self.enabled = enabled
        self.console_output = console_output
        # Rotation: a file that reaches max_bytes becomes <name>.1 and the
        # last backup_count old files are kept (0: the file only grows)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._rotation_retry_size = 0  # after a failed rotation: size of the next attempt
        self._session_id = self._generate_session_id()
        self._file_handle: Optional[IO[str]] = None
        self._write_lock = threading.Lock()
        self._initialized = True

        if log_file and enabled:
            self._open_log_file()

    @property
    def active(self) -> bool:
        """True when events are written somewhere (callers on hot paths check this first)"""
        return self.enabled and (self._file_handle is not None or self.console_output)

    def log_read(
        self,
        plc_ip: str,
        protocol: str,
        device: str,
        address_start: int,
        count: int,
        status: str,
        duration_ms: float,
    ) -> None:
        """
        Log one read request sent to a PLC and its outcome: READ_SUCCESS, or
        READ_ERROR with the status (NG_ILLEGAL_ADDR, NG_TIMEOUT, ...).
        """
        address_end = address_start + count - 1
        if status == "OK":
            self.log_read_success(plc_ip, protocol, device, address_start, address_end, count, duration_ms)
        else:
            self.log_read_error(plc_ip, protocol, device, address_start, address_end, status, duration_ms)

    def log_tag_read(self, plc_ip: str, protocol: str, tags: List[str], status: str, duration_ms: float) -> None:
        """Log one request reading symbolic tags (EtherNet/IP) and its outcome"""
        event = self._create_event(
            AuditEventType.READ_SUCCESS if status == "OK" else AuditEventType.READ_ERROR,
            plc_ip=plc_ip,
            protocol=protocol,
            device="TAG",
            count=len(tags),
            duration_ms=duration_ms,
            status="SUCCESS" if status == "OK" else "ERROR",
            error_message=None if status == "OK" else status,
            metadata={"tags": list(tags)},
        )
        self._write_event(event)

    def _generate_session_id(self) -> str:
        """Generate unique session ID"""
        return datetime.now().strftime("%Y%m%d_%H%M%S_") + os.urandom(4).hex()

    def _open_log_file(self) -> None:
        """Open log file for writing"""
        if not self.log_file:
            return
        try:
            path = Path(self.log_file).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file_handle = open_private(path, "a", encoding="utf-8")
            logger.info(f"Audit log opened: {self.log_file}")
        except Exception as e:
            logger.error(f"Failed to open audit log file: {e}")
            self._file_handle = None

    def _write_event(self, event: AuditEvent) -> None:
        """Write event to log file"""
        if not self.enabled:
            return

        with self._write_lock:
            try:
                line = event.to_json() + "\n"
            except Exception as e:
                # Metadata that is not JSON (a set, bytes): never let the
                # audit log stop the scan it is recording
                logger.error(f"Failed to format audit event {event.event_type}: {e}")
                return

            if self._file_handle:
                self._rotate_if_full(len(line.encode("utf-8")))
            if self._file_handle:
                try:
                    self._file_handle.write(line)
                    self._file_handle.flush()
                except Exception as e:
                    logger.error(f"Failed to write audit log: {e}")

            if self.console_output:
                try:
                    print(f"[AUDIT] {line.strip()}")
                except Exception as e:
                    # e.g. a tag name the console encoding cannot show: the
                    # read being recorded must not fail for it
                    logger.debug(f"Audit console output failed: {e}")

    def _rotate_if_full(self, next_record_size: int) -> None:
        """Start a new file when the next record would take the current one
        past max_bytes (called with the write lock held; a record is never
        split). A rotation that fails (another program holds the file open
        on Windows) keeps appending to the same file."""
        if self.max_bytes <= 0 or self.backup_count <= 0 or not self._file_handle or not self.log_file:
            return
        try:
            size = self._file_handle.tell()
            if size == 0 or size + next_record_size <= max(self.max_bytes, self._rotation_retry_size):
                return
        except (OSError, ValueError):
            return
        path = Path(self.log_file).expanduser()
        try:
            self._file_handle.close()
        except Exception as e:
            logger.debug(f"Closing the audit log before its rotation failed: {e}")
        self._file_handle = None
        try:
            rotate_file(path, self.backup_count)
            self._rotation_retry_size = 0
        except OSError as e:
            # Tried again once the file has grown by max_bytes more, not
            # before every record
            self._rotation_retry_size = size + self.max_bytes
            logger.error(f"Cannot rotate the audit log {path} (appending to it): {e}")
        try:
            self._file_handle = open_private(path, "a", encoding="utf-8")
        except Exception as e:
            logger.error(f"Failed to reopen the audit log after its rotation: {e}")

    def _create_event(self, event_type: AuditEventType, **kwargs: Any) -> AuditEvent:
        """Create audit event with common fields"""
        return AuditEvent(
            timestamp=datetime.now().isoformat(), event_type=event_type.value, session_id=self._session_id, **kwargs
        )

    def log_session_start(self, metadata: Optional[Dict] = None) -> None:
        """Log session start"""
        event = self._create_event(AuditEventType.SESSION_START, metadata=metadata)
        self._write_event(event)

    def log_session_end(self, metadata: Optional[Dict] = None) -> None:
        """Log session end"""
        event = self._create_event(AuditEventType.SESSION_END, metadata=metadata)
        self._write_event(event)

    def log_discovery_start(self, ip_ranges: List[str]) -> None:
        """Log discovery start"""
        event = self._create_event(AuditEventType.DISCOVERY_START, metadata={"ip_ranges": ip_ranges})
        self._write_event(event)

    def log_discovery_result(self, plc_count: int, plcs: List[Dict]) -> None:
        """Log discovery result"""
        event = self._create_event(
            AuditEventType.DISCOVERY_RESULT, data_points=plc_count, metadata={"discovered_plcs": plcs}
        )
        self._write_event(event)

    def log_connect(
        self, plc_ip: str, protocol: str, port: int, success: bool, error_message: Optional[str] = None
    ) -> None:
        """Log connection attempt"""
        event = self._create_event(
            AuditEventType.CONNECT,
            plc_ip=plc_ip,
            protocol=protocol,
            status="SUCCESS" if success else "FAILED",
            error_message=error_message,
            metadata={"port": port},
        )
        self._write_event(event)

    def log_disconnect(self, plc_ip: str, protocol: str) -> None:
        """Log disconnection"""
        event = self._create_event(AuditEventType.DISCONNECT, plc_ip=plc_ip, protocol=protocol)
        self._write_event(event)

    def log_read_request(self, plc_ip: str, protocol: str, device: str, address_start: int, address_end: int) -> None:
        """Log read request"""
        event = self._create_event(
            AuditEventType.READ_REQUEST,
            plc_ip=plc_ip,
            protocol=protocol,
            device=device,
            address_start=address_start,
            address_end=address_end,
            count=address_end - address_start + 1,
        )
        self._write_event(event)

    def log_read_success(
        self,
        plc_ip: str,
        protocol: str,
        device: str,
        address_start: int,
        address_end: int,
        data_points: int,
        duration_ms: float,
    ) -> None:
        """Log successful read"""
        event = self._create_event(
            AuditEventType.READ_SUCCESS,
            plc_ip=plc_ip,
            protocol=protocol,
            device=device,
            address_start=address_start,
            address_end=address_end,
            count=address_end - address_start + 1,
            data_points=data_points,
            duration_ms=duration_ms,
            status="SUCCESS",
        )
        self._write_event(event)

    def log_read_error(
        self,
        plc_ip: str,
        protocol: str,
        device: str,
        address_start: int,
        address_end: int,
        error_message: str,
        duration_ms: float,
    ) -> None:
        """Log read error"""
        event = self._create_event(
            AuditEventType.READ_ERROR,
            plc_ip=plc_ip,
            protocol=protocol,
            device=device,
            address_start=address_start,
            address_end=address_end,
            error_message=error_message,
            duration_ms=duration_ms,
            status="ERROR",
        )
        self._write_event(event)

    def log_scan_start(self, plc_ip: str, mode: str, device_ranges: Optional[List[str]] = None) -> None:
        """Log scan start"""
        event = self._create_event(
            AuditEventType.SCAN_START, plc_ip=plc_ip, metadata={"mode": mode, "device_ranges": device_ranges}
        )
        self._write_event(event)

    def log_scan_complete(
        self, plc_ip: str, total_points: int, success_count: int, error_count: int, duration_ms: float
    ) -> None:
        """Log scan completion"""
        event = self._create_event(
            AuditEventType.SCAN_COMPLETE,
            plc_ip=plc_ip,
            data_points=total_points,
            duration_ms=duration_ms,
            metadata={
                "success_count": success_count,
                "error_count": error_count,
                "success_rate": f"{(success_count / total_points * 100):.2f}%" if total_points > 0 else "N/A",
            },
        )
        self._write_event(event)

    def log_error(self, message: str, metadata: Optional[Dict] = None) -> None:
        """Log general error"""
        event = self._create_event(AuditEventType.ERROR, error_message=message, metadata=metadata)
        self._write_event(event)

    def log_warning(self, message: str, metadata: Optional[Dict] = None) -> None:
        """Log warning"""
        event = self._create_event(AuditEventType.WARNING, error_message=message, metadata=metadata)
        self._write_event(event)

    def close(self):
        """Close audit log file"""
        if self._file_handle:
            try:
                self._file_handle.close()
                logger.info("Audit log closed")
            except Exception as e:
                logger.error(f"Error closing audit log: {e}")
            finally:
                self._file_handle = None

    def get_session_id(self) -> str:
        """Get current session ID"""
        return self._session_id

    def set_enabled(self, enabled: bool) -> None:
        """Enable or disable audit logging"""
        self.enabled = enabled

    def set_log_file(self, log_file: str) -> None:
        """Set or change log file"""
        if self._file_handle:
            self.close()
        self.log_file = log_file
        if self.enabled:
            self._open_log_file()


# Global audit logger instance
_audit_logger: Optional[AuditLogger] = None


def get_audit_logger() -> AuditLogger:
    """Get global audit logger instance"""
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = AuditLogger()
    return _audit_logger


def init_audit_logger(
    log_file: Optional[str] = None,
    enabled: bool = True,
    console_output: bool = False,
    max_bytes: int = 0,
    backup_count: int = 0,
) -> AuditLogger:
    """Initialize (or re-initialize) the global audit logger (rotated at
    max_bytes, keeping backup_count old files; see config_loader.log_rotation)"""
    global _audit_logger
    if _audit_logger is not None:
        _audit_logger.close()
    _audit_logger = AuditLogger(
        log_file=log_file,
        enabled=enabled,
        console_output=console_output,
        max_bytes=max_bytes,
        backup_count=backup_count,
    )
    return _audit_logger


def close_audit_logger():
    """Close global audit logger"""
    global _audit_logger
    if _audit_logger:
        _audit_logger.close()
        _audit_logger = None
