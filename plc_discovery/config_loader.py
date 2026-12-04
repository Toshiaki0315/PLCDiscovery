"""
Configuration File Loader

Supports loading configuration from YAML or JSON files.
Provides validation and default values for all settings.
"""

import json
import logging
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, cast

logger = logging.getLogger(__name__)

# Try to import YAML support
try:
    import yaml

    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False
    logger.debug("PyYAML not installed, YAML config files not supported")

from .config import DeviceRange, DeviceType, NetworkConfig, PLCInfo, Protocol, ScanMode, range_size_error
from .data_types import ByteOrder, DataType, DataTypeManager
from .names import parse_byte_order, parse_device_type, parse_protocol
from .output import normalize_csv_encoding
from .thresholds import Threshold, threshold_from_dict
from .utils import ip_range_error, open_private, readable_by_others, target_address_error

# Default configuration template
DEFAULT_CONFIG = {
    "version": "1.0",
    # Network settings
    "network": {
        "discovery_timeout_ms": 1000,
        "discovery_retry_count": 3,  # accepted for older files; not used
        "packet_interval_ms": 50,
        "retry_interval_ms": 200,
        "request_timeout_ms": 5000,
        "max_concurrent": 1,
    },
    # Discovery settings
    "discovery": {
        "enabled": True,  # accepted for older files; not used
        "ip_ranges": [],  # List of IP ranges to scan
        "scan_same_segment": True,  # accepted for older files; not used
        # Protocols probed during discovery (applies only when set in the file)
        "protocols": ["slmp", "ethernet_ip", "modbus", "s7", "fins", "fins_tcp", "slmp_udp"],
    },
    # Target PLCs (for direct connection without discovery)
    "targets": [
        # Example:
        # {
        #     "ip": "192.168.1.10",
        #     "protocol": "slmp",
        #     "port": 5001,
        #     "name": "Main PLC",
        # }
    ],
    # Scan settings
    "scan": {
        # "range" (production-safe), "discover", or "full" (factory downtime only:
        # reads every device range and causes much more traffic)
        "mode": "range",
        "device_ranges": [
            # Example:
            # {"device": "D", "start": 0, "end": 8191},
            # {"device": "M", "start": 0, "end": 8191},
        ],
        "interval_seconds": 0,  # 0 = single scan, >0 = continuous
    },
    # Output settings
    "output": {
        "directory": "./plc_scan_results",
        # "utf-8-sig" (UTF-8 with BOM, opens correctly in Excel), "utf-8" or "shift-jis"
        "encoding": "utf-8-sig",
        # SLMP X/Y/B/W also in hexadecimal: address_hex column of the data
        # CSVs, ranges of scan_summary / readable_ranges
        "hex_addresses": False,
        # Periodic scans: "per_cycle" (one CSV per cycle) or "daily" (one per day and PLC)
        "periodic_csv": "per_cycle",
        "format": "csv",  # accepted for older files; not used (output is CSV)
        "include_timestamp": True,  # accepted for older files; not used
    },
    # Logging settings
    "logging": {
        "level": "INFO",
        "file": None,  # Log file path (optional)
        "audit_log": None,  # Audit log file path (optional)
        "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        # Rotation of the log file and the audit log: a file that reaches
        # max_size_mb is renamed to <name>.1 (older ones to .2, ...) and the
        # last backup_count of them are kept. 0 MB: never rotated
        "max_size_mb": 20,
        "backup_count": 10,
    },
    # Data type conversion settings
    "data_types": {
        "default_type": "WORD",
        "default_byte_order": "little",
        "mappings": [],
    },
}


# scan.mode names
_SCAN_MODES = {
    "discover": ScanMode.DISCOVER,
    "full": ScanMode.FULL,
    "range": ScanMode.RANGE,
}

# Minimum periodic interval (same as the GUI): protects the PLC and keeps
# per-cycle CSV files from colliding
MIN_INTERVAL_SECONDS = 1.0

# Protocol-specific handler options allowed in targets[].options,
# with their valid integer ranges (inclusive)
_FINS_NODE = (0, 254)
TARGET_OPTION_RANGES: Dict[Optional[Protocol], Dict[str, tuple]] = {
    Protocol.FINS: {"dest_node": _FINS_NODE, "source_node": _FINS_NODE},
    Protocol.FINS_TCP: {"dest_node": _FINS_NODE, "source_node": _FINS_NODE},
    Protocol.S7: {"rack": (0, 7), "slot": (0, 31), "db_number": (1, 65535)},
    Protocol.ETHERNET_IP: {"slot": (0, 255)},
    # contiguous: 1 = the registers form one block without gaps, so a failed
    # range whose two ends are invalid is reported as invalid without
    # reading every register in between (far fewer requests on a device
    # with few registers); 0 (default) = sparse map, each one is confirmed.
    # rtu: 1 = Modbus RTU over TCP (a serial-to-Ethernet converter passing
    # RTU frames through), 0 (default) = Modbus/TCP
    Protocol.MODBUS_TCP: {"unit_id": (0, 255), "contiguous": (0, 1), "rtu": (0, 1)},
    # frame: 3 = 3E (default), 4 = 4E; ascii: 1 = ASCII code, 0 (default) =
    # binary - as set for the PLC's port (GX Works: 交信データコード).
    # A port opened for UDP is the protocol slmp-udp.
    Protocol.SLMP: {"frame": (3, 4), "ascii": (0, 1)},
    Protocol.SLMP_UDP: {"frame": (3, 4), "ascii": (0, 1)},
}
TARGET_OPTIONS: Dict[Optional[Protocol], set] = {
    protocol: set(ranges) for protocol, ranges in TARGET_OPTION_RANGES.items()
}


# Smallest valid value of each network setting (all integers, in ms or a count).
# A timeout of 0 made every request time out; a negative one failed every
# connection with an unrelated-looking socket error.
NETWORK_MINIMUMS: Dict[str, int] = {
    "discovery_timeout_ms": 1,
    "discovery_retry_count": 0,
    "packet_interval_ms": 0,
    "retry_interval_ms": 0,
    "request_timeout_ms": 1,
    "max_concurrent": 1,
}


def parse_port_map(value: Any, where: str = "discovery.ports") -> Tuple[Dict[Protocol, List[int]], List[str]]:
    """
    Extra discovery ports per protocol, e.g. {"slmp": [5000, 5002]}.

    Returns:
        (protocol -> ports, errors); entries with errors are left out
    """
    if value is None:
        return {}, []
    if not isinstance(value, dict):
        return {}, [f"{where} must be a mapping of protocol to ports (e.g. slmp: [5000, 5002])"]
    ports: Dict[Protocol, List[int]] = {}
    errors: List[str] = []
    for name, numbers in value.items():
        protocol = parse_protocol(str(name))
        if protocol is None:
            errors.append(f"{where}: unknown protocol '{name}'")
            continue
        if isinstance(numbers, int) and not isinstance(numbers, bool):
            numbers = [numbers]
        if not isinstance(numbers, list) or not numbers:
            errors.append(f"{where}.{name} must list port numbers (e.g. [5000, 5002])")
            continue
        for number in numbers:
            if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 65535:
                errors.append(f"{where}.{name}: port must be an integer 1-65535, got {number!r}")
            elif number not in ports.setdefault(protocol, []):
                ports[protocol].append(number)
    return {protocol: numbers for protocol, numbers in ports.items() if numbers}, errors


# Upper limit of parallel PLC connections
MAX_CONCURRENT = 32

# CSV encodings (as --encoding)
OUTPUT_ENCODINGS = ("utf-8-sig", "utf-8", "shift-jis")

# Settings read from each section; anything else is reported as unknown
KNOWN_SECTION_KEYS: Dict[str, Tuple[str, ...]] = {
    "discovery": ("enabled", "ip_ranges", "scan_same_segment", "protocols", "ports"),
    "scan": ("mode", "device_ranges", "interval_seconds", "tags", "tag_members"),
    "output": ("directory", "encoding", "format", "include_timestamp", "database", "hex_addresses", "periodic_csv"),
    "logging": ("level", "file", "audit_log", "format", "max_size_mb", "backup_count"),
    "data_types": ("default_type", "default_byte_order", "mappings"),
    "notification_settings": ("report_interval_minutes", "min_interval_minutes"),
}
KNOWN_TOP_LEVEL_KEYS = (
    "version",
    "network",
    "targets",
    "notifications",
    "thresholds",
    *KNOWN_SECTION_KEYS,
)


# Keys of one entry of targets / scan.device_ranges. "name", "description"
# and "comment" are the user's own notes.
TARGET_KEYS = {"ip", "protocol", "port", "manufacturer", "model", "options", "name", "description", "comment"}
DEVICE_RANGE_KEYS = {"device", "start", "end", "name", "description", "comment"}


def is_known_encoding(name: Any) -> bool:
    """True if Python has a codec of this name (the CSV writer's aliases included)"""
    try:
        # encode(), not codecs.lookup(): "base64" or "rot13" are codecs too,
        # but not text encodings a CSV file can be written in
        encoding = normalize_csv_encoding(name)
        if encoding.replace("-", "_").startswith(("utf_8", "utf_16", "utf_32")):
            "".encode(encoding)
            return True
        # Any other one must write plain ASCII as it is (what every CSV
        # reader expects) and replace what it lacks: not EBCDIC, not
        # punycode or idna, which scramble a row or fail on every write
        encoded = "addr,\u2460,D0\r\n".encode(encoding, errors="replace")
        return encoded.startswith(b"addr,") and encoded.endswith(b",D0\r\n") and b"+" not in encoded
    except (LookupError, TypeError, ValueError):
        return False


def log_level_number(name: Any) -> Optional[int]:
    """logging level of a name as the logging module knows it (WARN, Critical, ...), else None"""
    level = logging.getLevelName(str(name or "").strip().upper())
    return level if isinstance(level, int) and level > logging.NOTSET else None


def integer_error(value: Any, minimum: int) -> Optional[str]:
    """Why value is not an integer >= minimum (None when it is valid)"""
    if isinstance(value, bool) or not isinstance(value, int):
        return f"must be an integer >= {minimum}, got {value!r}"
    if value < minimum:
        return f"must be >= {minimum}, got {value}"
    return None


def log_rotation_error(logging_section: Any) -> List[str]:
    """Errors in logging.max_size_mb / logging.backup_count"""
    if not isinstance(logging_section, dict):
        return []
    errors = []
    size = logging_section.get("max_size_mb")
    if size is not None and (isinstance(size, bool) or not isinstance(size, (int, float)) or size < 0):
        errors.append(f"logging.max_size_mb must be a number >= 0 (0: never rotated), got {size!r}")
    count = logging_section.get("backup_count")
    if count is not None:
        error = integer_error(count, 1)
        if error:
            errors.append(f"logging.backup_count {error}")
    return errors


def log_rotation(logging_section: Any) -> Tuple[int, int]:
    """
    (max_bytes, backup_count) of the log file and the audit log, from a
    logging section (defaults where a value is missing or invalid).
    max_bytes 0: the files are never rotated.
    """
    defaults: Dict[str, Any] = cast(Dict[str, Any], DEFAULT_CONFIG["logging"])
    section = logging_section if isinstance(logging_section, dict) else {}
    if log_rotation_error(section):
        section = {}
    size = section.get("max_size_mb")
    count = section.get("backup_count")
    size = defaults["max_size_mb"] if size is None else size
    count = defaults["backup_count"] if count is None else count
    return int(size * 1024 * 1024), int(count)


class ConfigLoader:
    """
    Configuration file loader and validator.

    Supports YAML and JSON configuration files.
    """

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path
        self.config: Dict[str, Any] = {}
        # Settings exactly as written in the file (without defaults), used to
        # tell an explicit setting apart from a default value
        self._file_config: Dict[str, Any] = {}
        self._load_defaults()

    def _load_defaults(self):
        """Load default configuration"""
        import copy

        self.config = copy.deepcopy(DEFAULT_CONFIG)

    def load(self, config_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Load configuration from file.

        Args:
            config_path: Path to configuration file (YAML or JSON)

        Returns:
            Merged configuration dictionary
        """
        given = config_path or self.config_path

        if not given:
            logger.debug("No config file specified, using defaults")
            return self.config

        path = Path(given)

        if not path.exists():
            logger.warning(f"Config file not found: {path}, using defaults")
            return self.config

        # Load based on file extension
        suffix = path.suffix.lower()

        try:
            # utf-8-sig: a file saved "UTF-8 with BOM" (Windows Notepad,
            # PowerShell) loads like one without
            with open(path, "r", encoding="utf-8-sig") as f:
                if suffix in [".yaml", ".yml"]:
                    if not YAML_AVAILABLE:
                        raise ImportError("PyYAML is required for YAML config files. Install with: pip install pyyaml")
                    file_config = yaml.safe_load(f)
                elif suffix == ".json":
                    file_config = json.load(f)
                else:
                    raise ValueError(f"Unsupported config file format: {suffix}")

            # Merge with defaults
            self._merge_config(file_config)
            logger.info(f"Configuration loaded from: {path}")
            self._warn_if_secrets_readable(path, file_config)

        except Exception as e:
            logger.error(f"Error loading config file: {e}")
            raise

        return self.config

    @staticmethod
    def _warn_if_secrets_readable(path: Path, file_config: Any) -> None:
        """
        Warn when other users may read a file holding notification
        destinations: a webhook URL or an Authorization header works like a
        password. A file copied from plc_config.example.yaml gets the usual
        permissions (readable by everyone); the GUI saves it private.
        """
        from .notifications import holds_literal_secret

        destinations = file_config.get("notifications") if isinstance(file_config, dict) else None
        if not isinstance(destinations, list) or not any(holds_literal_secret(d) for d in destinations):
            return  # nothing secret in the file (or only ${NAME} references)
        if readable_by_others(path):
            logger.warning(
                f"{path} holds notification URLs / headers (secrets) and other users can read it: "
                f"restrict it to your user (chmod 600 {path}), or take them from environment variables (${{NAME}})"
            )

    def _merge_config(self, file_config: Dict[str, Any]) -> None:
        """Recursively merge file config with defaults"""
        if not file_config:
            return
        if not isinstance(file_config, dict):
            raise ValueError(
                "the config file must contain settings as 'section: ...' at the top level, "
                f"not a {type(file_config).__name__}"
            )
        self._file_config = file_config

        def merge_dict(base: Dict, override: Dict) -> Dict:
            result = base.copy()
            for key, value in override.items():
                if value is None and key in result:
                    # An empty YAML section ("targets:" with only comments)
                    # loads as None: keep the default ([] / {}) instead
                    continue
                if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                    result[key] = merge_dict(result[key], value)
                else:
                    result[key] = value
            return result

        self.config = merge_dict(self.config, file_config)

    def is_set(self, *keys: str) -> bool:
        """
        Check whether a setting was explicitly written in the config file.

        Example:
            loader.is_set("scan", "mode")
        """
        node: Any = self._file_config
        for key in keys:
            if not isinstance(node, dict) or key not in node:
                return False
            node = node[key]
        return node is not None

    def get_scan_interval(self) -> float:
        """Get periodic scan interval in seconds (0 = single scan)"""
        return float(self.config.get("scan", {}).get("interval_seconds", 0) or 0)

    def _validate_notifications(self) -> List[str]:
        """Errors in notifications[] and notification_settings"""
        from .notifications import NOTIFICATION_TYPES, NotificationType, destination_secrets

        errors = []
        settings = self.config.get("notification_settings") or {}
        if not isinstance(settings, dict):
            errors.append("notification_settings must be a mapping")
            settings = {}
        for key in ("report_interval_minutes", "min_interval_minutes"):
            if key in settings:
                error = number_error(settings[key], 0)
                if error:
                    errors.append(f"notification_settings.{key} {error}")

        destinations = self.config.get("notifications") or []
        if not isinstance(destinations, list):
            return errors + ["notifications must be a list"]
        known_events = {t.value for t in NotificationType}
        names = set()
        for i, item in enumerate(destinations):
            where = f"notifications[{i}]"
            if not isinstance(item, dict):
                errors.append(f"{where} must be a mapping")
                continue
            kind = str(item.get("type", "webhook")).lower()
            if kind not in NOTIFICATION_TYPES:
                errors.append(f"{where}.type: unknown type '{kind}' (allowed: {', '.join(NOTIFICATION_TYPES)})")
            url, _, missing = destination_secrets(item)
            if missing and item.get("enabled", True):
                # Checked when the settings are loaded: on a periodic run a
                # missing variable would otherwise surface at the first event
                errors.append(
                    f"{where}: environment variable(s) {', '.join(sorted(set(missing)))} not set "
                    f"(referenced as ${{NAME}} in url / headers)"
                )
            elif item.get("enabled", True) and not url:
                errors.append(f"{where}.url is required for an enabled notification")
            elif url and not str(url).lower().startswith(("http://", "https://")):
                errors.append(f"{where}.url must start with http:// or https://")
            name = item.get("name", "unnamed")
            if name in names:
                errors.append(f"{where}.name '{name}' is used twice (names must be unique)")
            names.add(name)
            if "format" in item and str(item["format"]).lower() not in ("adaptive", "messagecard"):
                errors.append(f"{where}.format: unknown format '{item['format']}' (allowed: adaptive, messagecard)")
            for event in item.get("events") or []:
                if event not in known_events:
                    errors.append(f"{where}.events: unknown event '{event}'")
            if "timeout" in item:
                error = number_error(item["timeout"], 0, exclusive=True)
                if error:
                    errors.append(f"{where}.timeout {error}")
            if "retry_count" in item:
                # A whole number: it is a count of attempts (range()), and
                # 3.0 or 2.5 failed every send of this destination
                error = integer_error(item["retry_count"], 1)
                if error:
                    errors.append(f"{where}.retry_count {error}")
        return errors

    def get_network_config(self) -> NetworkConfig:
        """Get NetworkConfig from loaded configuration"""
        net = self.config.get("network", {})
        return NetworkConfig(
            discovery_timeout_ms=net.get("discovery_timeout_ms", 1000),
            discovery_retry_count=net.get("discovery_retry_count", 3),
            packet_interval_ms=net.get("packet_interval_ms", 50),
            retry_interval_ms=net.get("retry_interval_ms", 200),
            request_timeout_ms=net.get("request_timeout_ms", 5000),
            max_concurrent=net.get("max_concurrent", 1),
        )

    def get_targets(self) -> List[PLCInfo]:
        """Get list of target PLCs from configuration"""
        targets = []

        for target in self.config.get("targets", []):
            protocol = self._parse_protocol(target.get("protocol"))

            plc = PLCInfo(
                ip_address=target.get("ip", ""),
                protocol=protocol,
                port=target.get("port"),
                # Text, also when YAML read a bare number ("model: 1500"):
                # the HTML report failed on it
                manufacturer=None if target.get("manufacturer") is None else str(target["manufacturer"]),
                model=None if target.get("model") is None else str(target["model"]),
                options=dict(target.get("options") or {}),
            )
            targets.append(plc)

        return targets

    def get_device_ranges(self) -> List[DeviceRange]:
        """Get device ranges from configuration"""
        ranges = []

        for range_def in self.config.get("scan", {}).get("device_ranges", []):
            device_type = self._parse_device_type(range_def.get("device", "D"))

            if device_type:
                ranges.append(
                    DeviceRange(
                        device_type=device_type,
                        start_address=range_def.get("start", 0),
                        end_address=range_def.get("end", 999),
                    )
                )

        return ranges

    def get_tags(self) -> List[str]:
        """EtherNet/IP (Logix) tags to read in range mode (scan.tags)"""
        tags = self.config.get("scan", {}).get("tags") or []
        return [str(t).strip() for t in tags if str(t).strip()] if isinstance(tags, list) else []

    def get_thresholds(self) -> List[Threshold]:
        """Limits watched during periodic scans (thresholds:), see thresholds.py"""
        items = self.config.get("thresholds") or []
        if not isinstance(items, list):
            return []
        return [threshold_from_dict(item, f"thresholds[{i}]") for i, item in enumerate(items)]

    def get_tag_members(self) -> Dict[str, List[str]]:
        """Structure variable -> member names (scan.tag_members), see expand_tag_members()"""
        members = self.config.get("scan", {}).get("tag_members") or {}
        if not isinstance(members, dict):
            return {}
        return {
            str(name).strip(): [str(m).strip() for m in names if str(m).strip()]
            for name, names in members.items()
            if isinstance(names, list)
        }

    def get_scan_mode(self) -> ScanMode:
        """
        Get scan mode from configuration.

        An unknown name (rejected by validate()) falls back to DISCOVER,
        which reads no PLC data - never to a full scan of every device.
        """
        mode_str = str(self.config.get("scan", {}).get("mode", "full")).strip().lower()
        return _SCAN_MODES.get(mode_str, ScanMode.DISCOVER)

    def get_ip_ranges(self) -> List[str]:
        """Get IP ranges for discovery"""
        return list(self.config.get("discovery", {}).get("ip_ranges", []))

    def get_discovery_protocols(self) -> Optional[List[Protocol]]:
        """
        Protocols to probe during discovery, or None for all.
        Only an explicit discovery.protocols in the file restricts discovery.
        """
        if not self.is_set("discovery", "protocols"):
            return None
        return [p for p in (self._parse_protocol(n) for n in self.config["discovery"]["protocols"]) if p]

    def get_discovery_ports(self) -> Dict[Protocol, List[int]]:
        """Ports probed besides each protocol's standard port (discovery.ports)"""
        return parse_port_map((self.config.get("discovery") or {}).get("ports"))[0]

    def get_output_settings(self) -> Dict[str, Any]:
        """Get output settings"""
        return dict(self.config.get("output", {}))

    def get_logging_settings(self) -> Dict[str, Any]:
        """Get logging settings"""
        return dict(self.config.get("logging", {}))

    def _parse_protocol(self, protocol_str: Optional[str]) -> Optional[Protocol]:
        """Parse a protocol name or alias (see names.PROTOCOL_NAMES)"""
        return parse_protocol(protocol_str)

    def _parse_device_type(self, device_str: Optional[str]) -> Optional[DeviceType]:
        """Parse a device name such as D or HR"""
        return parse_device_type(device_str)

    def get_data_type_manager(self) -> Optional[DataTypeManager]:
        """
        Get DataTypeManager from configuration.

        Returns:
            DataTypeManager instance or None if not configured
        """
        dt_config = self.config.get("data_types")
        if not dt_config:
            return None

        if not dt_config.get("mappings"):
            return None

        return DataTypeManager.from_config(dt_config)

    def get_default_data_type(self) -> Optional[DataType]:
        """Get default data type from configuration"""
        dt_config = self.config.get("data_types", {})
        type_str = dt_config.get("default_type")

        if not type_str:
            return None

        try:
            return DataType(type_str.upper())
        except ValueError:
            return None

    def get_default_byte_order(self) -> ByteOrder:
        """Get default byte order from configuration (little if unknown)"""
        order = self.config.get("data_types", {}).get("default_byte_order", "little")
        return parse_byte_order(order) or ByteOrder.LITTLE_ENDIAN

    def save_template(self, file_path: str) -> None:
        """Save configuration template to file"""
        path = Path(file_path)
        suffix = path.suffix.lower()

        # Private: the file is meant to be filled in, webhook secrets included
        with open_private(path, "w", encoding="utf-8") as f:
            if suffix in [".yaml", ".yml"]:
                if not YAML_AVAILABLE:
                    raise ImportError("PyYAML is required for YAML files")
                yaml.dump(DEFAULT_CONFIG, f, default_flow_style=False, allow_unicode=True)
            else:
                json.dump(DEFAULT_CONFIG, f, indent=2, ensure_ascii=False)

        logger.info(f"Configuration template saved to: {path}")

    def validate(self) -> List[str]:
        """
        Validate configuration and return list of errors.

        Returns:
            List of validation error messages (empty if valid)
        """
        errors: List[str] = []

        # Shape first: the checks below index into these sections, and a
        # section of the wrong type (scan: "range", targets: ["10.0.0.1"])
        # used to end validate() with an AttributeError traceback
        for section in ("network", "discovery", "scan", "output", "logging", "data_types"):
            value = self.config.get(section)
            if value is not None and not isinstance(value, dict):
                errors.append(f"{section} must be a mapping (key: value lines), got {value!r}")
        targets = self.config.get("targets")
        if targets is not None and not isinstance(targets, list):
            errors.append("targets must be a list")
        elif targets:
            errors.extend(
                f"targets[{i}] must be a mapping with ip (and optionally protocol, port), got {target!r}"
                for i, target in enumerate(targets)
                if not isinstance(target, dict)
            )
        # ... and the lists / mappings inside them (ip_ranges: "192.168.1.0/24"
        # without the list dash was checked character by character)
        for section, key, kind, what in (
            ("discovery", "ip_ranges", list, 'a list (lines starting with "- ")'),
            ("discovery", "protocols", list, 'a list (lines starting with "- ")'),
            ("scan", "device_ranges", list, 'a list (lines starting with "- ")'),
            ("output", "database", dict, "a mapping (key: value lines)"),
        ):
            parent = self.config.get(section)
            value = parent.get(key) if isinstance(parent, dict) else None
            if value is not None and not isinstance(value, kind):
                errors.append(f"{section}.{key} must be {what}, got {value!r}")
        if errors:
            return errors

        # Validate network settings (a non-numeric value used to crash
        # validate() itself with a TypeError)
        net = self.config.get("network") or {}
        for key, minimum in NETWORK_MINIMUMS.items():
            error = integer_error(net.get(key, minimum), minimum)
            if error:
                errors.append(f"network.{key} {error}")
        # These settings limit the load on the PLC: a misspelt key
        # (packet_interval for packet_interval_ms) must not silently leave
        # the default in effect
        unknown_network = sorted(str(key) for key in net if key not in DEFAULT_CONFIG["network"])
        if unknown_network:
            errors.append(
                f"network: unknown key(s) {', '.join(unknown_network)} "
                f"(allowed: {', '.join(DEFAULT_CONFIG['network'])})"
            )

        max_concurrent = net.get("max_concurrent", 1)
        if isinstance(max_concurrent, int) and not isinstance(max_concurrent, bool) and max_concurrent > MAX_CONCURRENT:
            # Each connection is a worker thread and a session on a PLC
            errors.append(f"network.max_concurrent must be at most {MAX_CONCURRENT}, got {max_concurrent}")

        # Keys nobody reads are most likely misspelt: say so (not an error,
        # older files may carry keys of earlier versions)
        for section, known in KNOWN_SECTION_KEYS.items():
            for key in sorted(str(k) for k in (self.config.get(section) or {}) if k not in known):
                logger.warning(f"Config: {section}.{key} is not a known setting and is ignored")
        for key in sorted(str(k) for k in self.config if k not in KNOWN_TOP_LEVEL_KEYS):
            logger.warning(f"Config: {key} is not a known section and is ignored")

        # Validate output settings (the command line limits these by itself)
        out = self.config.get("output") or {}
        if out.get("encoding") is not None and not is_known_encoding(out["encoding"]):
            # Anything the CSV writer can use is accepted (cp932, sjis, utf8,
            # euc-jp, ...): only a name no codec exists for is an error
            errors.append(
                f"output.encoding: unknown encoding {out['encoding']!r} " f"(e.g. {', '.join(OUTPUT_ENCODINGS)}, cp932)"
            )
        if out.get("directory") is not None and not isinstance(out["directory"], str):
            errors.append(f"output.directory must be a path, got {out['directory']!r}")

        # Validate the log level (a typo would silently leave INFO in effect)
        log_level = (self.config.get("logging") or {}).get("level")
        if log_level is not None and log_level_number(log_level) is None:
            errors.append(
                f"logging.level: unknown level {log_level!r} (allowed: DEBUG, INFO, WARNING, ERROR, CRITICAL)"
            )

        errors.extend(log_rotation_error(self.config.get("logging")))

        # Validate targets
        for i, target in enumerate(self.config.get("targets") or []):
            unknown_keys = sorted(str(key) for key in set(target) - TARGET_KEYS)
            if unknown_keys:
                # An error, not a warning: "unit_id: 2" beside "ip" instead
                # of under "options" was ignored, and unit 1 was read and
                # reported as this target
                option_names = {name for names in TARGET_OPTIONS.values() for name in names}
                hint = " (protocol-specific settings go under 'options:')" if set(unknown_keys) & option_names else ""
                errors.append(
                    f"targets[{i}]: unknown key(s) {', '.join(unknown_keys)}{hint}; "
                    f"allowed: {', '.join(sorted(TARGET_KEYS))}"
                )
            port = target.get("port")
            if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
                errors.append(f"targets[{i}].port must be an integer 1-65535, got {port!r}")
            if not target.get("ip"):
                errors.append(f"targets[{i}].ip is required")
            else:
                address_error = target_address_error(str(target.get("ip")))
                if address_error:
                    errors.append(f"targets[{i}].ip: {address_error}")
            protocol_str = target.get("protocol")
            protocol = self._parse_protocol(protocol_str)
            if protocol_str and protocol is None:
                errors.append(f"targets[{i}].protocol: unknown protocol '{protocol_str}' " f"(omit it to auto-detect)")
            options = target.get("options") or {}
            if not isinstance(options, dict):
                errors.append(f"targets[{i}].options must be a mapping")
            elif options:
                allowed = TARGET_OPTIONS.get(protocol, set())
                unknown = sorted(set(options) - allowed)
                if unknown:
                    errors.append(
                        f"targets[{i}].options: {', '.join(unknown)} not supported for "
                        f"{protocol.name if protocol else 'auto-detected protocol'} "
                        f"(allowed: {', '.join(sorted(allowed)) or 'none'})"
                    )
                for key, value in options.items():
                    valid = TARGET_OPTION_RANGES.get(protocol, {}).get(key)
                    if valid is None:
                        continue
                    low, high = valid
                    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                        errors.append(f"targets[{i}].options.{key} must be an integer {low}-{high}, got {value!r}")

        # Validate discovery IP ranges (syntax and size)
        for i, ip_range in enumerate(self.config.get("discovery", {}).get("ip_ranges", []) or []):
            error = ip_range_error(str(ip_range))
            if error:
                errors.append(f"discovery.ip_ranges[{i}]: {error}")

        # An empty filter would be read as "no filter" and probe everything
        protocols_filter = (self.config.get("discovery") or {}).get("protocols")
        if self.is_set("discovery", "protocols") and (not isinstance(protocols_filter, list) or not protocols_filter):
            errors.append("discovery.protocols must list at least one protocol (remove the key to probe all)")
            protocols_filter = []

        errors.extend(parse_port_map((self.config.get("discovery") or {}).get("ports"))[1])

        # Validate discovery protocol filter
        for name in self.config.get("discovery", {}).get("protocols", []) or []:
            if self._parse_protocol(name) is None:
                errors.append(f"discovery.protocols: unknown protocol '{name}'")

        # Validate scan mode: a typo (e.g. "rang") must not silently become
        # a different mode such as a full scan of every device range
        if self.is_set("scan", "mode"):
            mode = self.config["scan"]["mode"]
            if str(mode).strip().lower() not in _SCAN_MODES:
                errors.append(f"scan.mode: unknown mode {mode!r} (allowed: {', '.join(_SCAN_MODES)})")

        # Validate periodic interval
        interval = self.config.get("scan", {}).get("interval_seconds", 0) or 0
        if isinstance(interval, bool) or not isinstance(interval, (int, float)):
            errors.append(f"scan.interval_seconds must be a number, got {interval!r}")
        elif not math.isfinite(interval):
            # NaN slips through every comparison below and would make a
            # periodic scan run without waiting; infinity never wakes up
            errors.append(f"scan.interval_seconds must be a finite number, got {interval!r}")
        elif interval < 0 or 0 < interval < MIN_INTERVAL_SECONDS:
            errors.append(f"scan.interval_seconds must be 0 (single scan) or >= {MIN_INTERVAL_SECONDS:g}")

        tags = self.config.get("scan", {}).get("tags")
        if tags is not None and (not isinstance(tags, list) or not all(isinstance(t, str) for t in tags)):
            errors.append("scan.tags must be a list of tag names")
        members = self.config.get("scan", {}).get("tag_members")
        if members is not None and (
            not isinstance(members, dict)
            or not all(isinstance(v, list) and all(isinstance(m, str) for m in v) for v in members.values())
        ):
            errors.append("scan.tag_members must map variable names to lists of member names")

        # Validate device ranges
        for i, range_def in enumerate(self.config.get("scan", {}).get("device_ranges", []) or []):
            where = f"scan.device_ranges[{i}]"
            if not isinstance(range_def, dict):
                errors.append(f"{where} must be a mapping")
                continue
            unknown_keys = sorted(str(key) for key in set(range_def) - DEVICE_RANGE_KEYS)
            if unknown_keys:
                # An error: with "stop: 200" for "end: 200" the end was the
                # default 999 - more of a production PLC was read than asked
                errors.append(
                    f"{where}: unknown key(s) {', '.join(unknown_keys)}; "
                    f"allowed: {', '.join(sorted(DEVICE_RANGE_KEYS))}"
                )
            start, end = range_def.get("start", 0), range_def.get("end", 999)
            bounds_ok = True
            for key, value in (("start", start), ("end", end)):
                error = integer_error(value, 0)
                if error:
                    errors.append(f"{where}.{key} {error}")
                    bounds_ok = False
            if bounds_ok and start > end:
                errors.append(f"{where}: start must be <= end")
            elif bounds_ok and range_size_error(start, end):
                errors.append(f"{where}: {range_size_error(start, end)}")
            if self._parse_device_type(str(range_def.get("device", "D"))) is None:
                errors.append(f"{where}: unknown device '{range_def.get('device')}'")

        periodic_csv = (self.config.get("output") or {}).get("periodic_csv", "per_cycle")
        if periodic_csv not in ("per_cycle", "daily"):
            errors.append(f"output.periodic_csv: unknown value {periodic_csv!r} (allowed: per_cycle, daily)")
        hex_addresses = (self.config.get("output") or {}).get("hex_addresses", False)
        if not isinstance(hex_addresses, bool):
            errors.append(f"output.hex_addresses must be true or false, got {hex_addresses!r}")

        # Database retention (0 = keep everything / no size limit)
        database = (self.config.get("output") or {}).get("database") or {}
        if isinstance(database, dict):
            if "max_history_days" in database:
                error = integer_error(database["max_history_days"], 0)
                if error:
                    errors.append(f"output.database.max_history_days {error}")
            for key, minimum, exclusive in (("max_size_mb", 0, False), ("cleanup_interval_hours", 0, True)):
                if key in database:
                    error = number_error(database[key], minimum, exclusive)
                    if error:
                        errors.append(f"output.database.{key} {error}")

        errors.extend(self._validate_notifications())

        thresholds = self.config.get("thresholds") or []
        if not isinstance(thresholds, list):
            errors.append("thresholds must be a list")
        else:
            for i, item in enumerate(thresholds):
                try:
                    threshold_from_dict(item, f"thresholds[{i}]")
                except ValueError as e:
                    errors.append(str(e))

        # Validate data type settings (default type/byte order and mappings)
        try:
            DataTypeManager.from_config(self.config.get("data_types"))
        except ValueError as e:
            errors.append(str(e))

        return errors


def number_error(value: Any, minimum: float, exclusive: bool = False) -> Optional[str]:
    """Why value is not a number >= (or > when exclusive) minimum"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"must be a number, got {value!r}"
    if not math.isfinite(value):
        return f"must be a finite number, got {value!r}"
    if value < minimum or (exclusive and value == minimum):
        return f"must be {'>' if exclusive else '>='} {minimum:g}, got {value:g}"
    return None


def load_config(config_path: Optional[str] = None) -> ConfigLoader:
    """
    Convenience function to load configuration.

    Args:
        config_path: Path to configuration file

    Returns:
        ConfigLoader instance with loaded configuration
    """
    loader = ConfigLoader(config_path)
    loader.load()
    return loader


def generate_config_template(path: str = "plc_config.yaml", overwrite: bool = False) -> None:
    """
    Generate a configuration template file.

    Raises:
        FileExistsError: if the file exists and overwrite is False, so an
            edited configuration is never replaced by accident
    """
    if Path(path).suffix.lower() not in (".yaml", ".yml", ".json"):
        # Any other name was written as JSON, which --config then refused
        raise ValueError(f"{path}: the file name must end in .yaml, .yml or .json")
    if Path(path).exists() and not overwrite:
        raise FileExistsError(
            f"{path} already exists; not overwriting it. "
            f"Choose another file name or delete the existing file first."
        )
    loader = ConfigLoader()
    loader.save_template(path)
    print(f"Configuration template saved to: {path}")
