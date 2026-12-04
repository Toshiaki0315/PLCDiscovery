"""
Utility functions for PLC Discovery Tool
"""

import asyncio
import io
import ipaddress
import logging
import logging.handlers
import os
import re
import socket
import stat
import sys
from datetime import datetime
from typing import IO, Any, Awaitable, Dict, Generator, Iterable, List, Optional, Tuple, TypeVar, cast

from .config import MANUFACTURER_OUI, StatusCode

# Library code must not configure the root logger; applications
# (plc_scanner.py, plc_gui.py) set up handlers and levels themselves.
logger = logging.getLogger(__name__)


_T = TypeVar("_T")


def get_local_ip() -> str:
    """Get the local IP address of this machine"""
    try:
        # Create a socket to determine the local IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = str(s.getsockname()[0])
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"


def _networks_from_netifaces() -> Optional[List[Tuple[str, str, str]]]:
    try:
        import netifaces
    except ImportError:
        return None
    result = []
    for iface in netifaces.interfaces():
        for info in netifaces.ifaddresses(iface).get(netifaces.AF_INET, []):
            if info.get("addr") and info.get("netmask"):
                result.append((iface, info["addr"], info["netmask"]))
    return result


_IFCONFIG_INET = re.compile(
    r"\binet (?:addr:)?(\d+\.\d+\.\d+\.\d+)\b.*?(?:netmask|Mask:)\s*(0x[0-9a-fA-F]{8}|\d+\.\d+\.\d+\.\d+)"
)
_CIDR = re.compile(r"\b(\d+\.\d+\.\d+\.\d+)/(\d{1,2})\b")
_IFCONFIG_HEADER = re.compile(r"^([^\s:]+(?::\d+)?):?\s+(?:flags=|Link encap)")
_IP_O_NAME = re.compile(r"^\d+:\s+(\S+)\s+inet\s")


def parse_interfaces(text: str) -> List[Tuple[str, str, str]]:
    """
    Parse (interface name, IPv4 address, netmask) from "ifconfig"
    (macOS/BSD and the old Linux "inet addr: ... Mask:" form),
    "ip -o -4 addr" (Linux) or "alias|address/prefix" lines (Windows
    PowerShell Get-NetIPAddress). The name is "" when not available.
    """
    result = []
    current = ""
    for line in text.splitlines():
        header = _IFCONFIG_HEADER.match(line)
        if header:
            current = header.group(1)
        name = current
        ip_o = _IP_O_NAME.match(line)
        if ip_o:
            name = ip_o.group(1)
        elif "|" in line:  # PowerShell: InterfaceAlias|address/prefix
            name = line.split("|", 1)[0].strip()

        match = _IFCONFIG_INET.search(line)
        if match:
            address, mask = match.groups()
            if mask.lower().startswith("0x"):
                mask = str(ipaddress.IPv4Address(int(mask, 16)))
            result.append((name, address, mask))
            continue
        match = _CIDR.search(line)
        if match and int(match.group(2)) <= 32:
            address, prefix = match.groups()
            result.append((name, address, str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)))
    return result


def parse_interface_listing(text: str) -> List[Tuple[str, str]]:
    """Like parse_interfaces(), returning only (address, netmask) pairs"""
    return [(address, mask) for _, address, mask in parse_interfaces(text)]


# Virtual adapters (VMs, containers, VPNs) that are never a PLC network.
# Matched case-insensitively: Windows interface aliases by substring,
# Unix interface names by prefix.
VIRTUAL_ALIAS_KEYWORDS = (
    "vethernet",
    "hyper-v",
    "wsl",
    "vmware",
    "virtualbox",
    "vbox",
    "docker",
    "loopback",
    "tap-windows",
    "wintun",
    "wireguard",
    "tailscale",
    "zerotier",
    "openvpn",
    "forticlient",
    "cisco anyconnect",
)
VIRTUAL_NAME_PREFIXES = (
    "docker",
    "br-",
    "virbr",
    "veth",
    "vmnet",
    "vboxnet",
    "bridge",
    "utun",
    "tun",
    "tap",
    "wg",
    "zt",
    "tailscale",
    "llw",
    "awdl",
    "anpi",
    "ap1",
    "lxc",
    "lxd",
    "cni",
    "flannel",
)


def is_virtual_interface(name: str) -> bool:
    """True for interface names of VMs, containers and VPN tunnels"""
    lowered = (name or "").strip().lower()
    if not lowered:
        return False
    if any(keyword in lowered for keyword in VIRTUAL_ALIAS_KEYWORDS):
        return True
    return lowered.startswith(VIRTUAL_NAME_PREFIXES)


# Mode of files the tool creates: they hold PLC addresses, models and
# values (an inventory of the plant) or webhook secrets, so they are
# readable by their owner only. Existing files keep their permissions.
PRIVATE_FILE_MODE = 0o600


def open_private(path: Any, mode: str = "w", **kwargs: Any) -> IO[Any]:
    """
    open() for a file the tool writes: a file that does not exist yet is
    created readable and writable by its owner only (PRIVATE_FILE_MODE;
    Windows ignores it). ``mode`` is "w", "a", "wb" or "ab".
    """
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode.startswith("a") else os.O_TRUNC)
    # Windows: always binary at the descriptor, as open() with a path does.
    # A descriptor opened without it translates "\n" to "\r\n" itself, on
    # top of Python's text layer: CSV rows ended in "\r\r\n" (blank rows in
    # Excel) and every other line break was doubled.
    flags |= getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, PRIVATE_FILE_MODE)
    try:
        return open(descriptor, mode, **kwargs)
    except BaseException:
        os.close(descriptor)
        raise


def create_private(path: Any) -> None:
    """Create an empty private file unless it exists (for files that another
    library creates, e.g. an SQLite database or a logging.FileHandler)"""
    open_private(path, "a").close()


def rotate_file(path: Any, backup_count: int) -> None:
    """
    Keep the last ``backup_count`` generations of a log file: path.1 becomes
    path.2 and so on, the oldest is replaced, and path itself becomes
    path.1 (the names logging's RotatingFileHandler uses). The caller
    creates the new path; it must have closed the old one first (Windows
    cannot rename an open file).
    """
    base = os.fspath(path)
    for generation in range(backup_count - 1, 0, -1):
        older = f"{base}.{generation}"
        if os.path.exists(older):
            os.replace(older, f"{base}.{generation + 1}")
    if os.path.exists(base):
        os.replace(base, f"{base}.1")


class PrivateRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """A RotatingFileHandler whose new files (the first one and each one
    started after a rotation) are readable by their owner only"""

    def _open(self) -> io.TextIOWrapper:
        return cast(
            io.TextIOWrapper, open_private(self.baseFilename, self.mode, encoding=self.encoding, errors=self.errors)
        )


def readable_by_others(path: Any) -> bool:
    """True when users other than the owner may read the file (POSIX only)"""
    if sys.platform.startswith("win"):
        return False
    try:
        return bool(os.stat(path).st_mode & (stat.S_IRGRP | stat.S_IROTH))
    except OSError:
        return False


def windows_system_command(name: str) -> str:
    """
    Full path of a Windows system program (``arp.exe``, ...). Windows looks
    for a program given by name in the current folder first, so a program
    of that name placed there (e.g. in a downloads folder) would run instead.
    """
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", name)


def _networks_from_os() -> List[Tuple[str, str, str]]:
    """IPv4 interfaces via the OS's own tools (no extra packages, no admin rights)"""
    import subprocess

    if sys.platform.startswith("win"):
        commands = [
            [
                windows_system_command(r"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                # UTF-8 output so localized aliases (e.g. "イーサネット") survive
                "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
                "Get-NetIPAddress -AddressFamily IPv4 | "
                "ForEach-Object { $_.InterfaceAlias + '|' + $_.IPAddress + '/' + $_.PrefixLength }",
            ]
        ]
    elif sys.platform.startswith("linux"):
        commands = [["ip", "-o", "-4", "addr", "show"], ["ifconfig"]]
    else:
        commands = [["ifconfig"]]
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as e:
            logger.debug(f"{command[0]} failed: {e}")
            continue
        interfaces = parse_interfaces(result.stdout.decode("utf-8", errors="replace"))
        if interfaces:
            return interfaces
    return []


def get_local_networks(include_virtual: bool = False) -> List[Tuple[str, str]]:
    """
    All IPv4 networks this PC is connected to, as (local IP, netmask).

    Considers every interface (e.g. an office LAN and a separate control
    LAN) and works without a default gateway (isolated factory networks).
    Excluded: loopback, link-local (169.254.x.x, an unconfigured interface),
    point-to-point /31-/32 addresses and - unless include_virtual - virtual
    adapters of VMs, containers and VPNs (Hyper-V/WSL vEthernet, VMware,
    VirtualBox, Docker, ...), which would only slow discovery down.
    """
    candidates = _networks_from_netifaces()
    if not candidates:
        candidates = _networks_from_os()
    if not candidates:
        # Last resort: the interface of the default route, assuming /24
        candidates = [("", get_local_ip(), "255.255.255.0")]

    networks: List[Tuple[str, str]] = []
    seen = set()
    for name, address, netmask in candidates:
        try:
            interface = ipaddress.IPv4Interface(f"{address}/{netmask}")
        except ValueError:
            continue
        if interface.ip.is_loopback or interface.ip.is_link_local or interface.network.prefixlen >= 31:
            continue
        if not include_virtual and is_virtual_interface(name):
            logger.info(f"Skipping virtual network adapter {name} ({interface.network})")
            continue
        if interface.network in seen:
            continue
        seen.add(interface.network)
        networks.append((str(interface.ip), str(interface.netmask)))
    return networks


def get_network_info() -> Tuple[str, str, str]:
    """
    Local network information (IP, netmask, broadcast) of the first
    connected network; see get_local_networks() for all of them.
    Falls back to the default-route address with /24.
    """
    networks = get_local_networks()
    if networks:
        ip, netmask = networks[0]
        broadcast = str(ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False).broadcast_address)
        return ip, netmask, broadcast
    local_ip = get_local_ip()
    return local_ip, "255.255.255.0", "255.255.255.255"


def get_subnet_hosts(ip: str, netmask: str) -> Generator[str, None, None]:
    """Generate all host IPs in the subnet"""
    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
    for host in network.hosts():
        yield str(host)


# Largest user-specified range (a /16). A typo such as "/8" for "/24" would
# otherwise probe ~16.7 million hosts across the plant network and build a
# list of that size in memory.
MAX_IP_RANGE_HOSTS = 65536


def _ip_range_hosts(ip_range: str) -> Tuple[Iterable[str], int]:
    """
    Hosts of an IP range specification as an iterable plus its size.

    Raises:
        ValueError: invalid specification
    """
    ip_range = (ip_range or "").strip()
    if "/" in ip_range:
        try:
            network = ipaddress.IPv4Network(ip_range, strict=False)
        except ValueError as e:
            raise ValueError(f"Invalid CIDR notation: {ip_range} - {e}") from None
        if (
            network.is_multicast
            or network.network_address.is_unspecified
            or int(network.broadcast_address) == 0xFFFFFFFF
        ):
            raise ValueError(
                f"Invalid CIDR notation: {ip_range} - not a network of devices (multicast, 0.0.0.0 or broadcast)"
            )
        size = network.num_addresses - 2 if network.prefixlen < 31 else network.num_addresses
        return (str(host) for host in network.hosts()), size

    if "-" in ip_range:
        try:
            first, last = (p.strip() for p in ip_range.split("-", 1))
            start = ipaddress.IPv4Address(first)
            if "." in last:
                end = ipaddress.IPv4Address(last)
            else:
                octet = int(last)
                if not 0 <= octet <= 255:
                    raise ValueError(f"last octet {octet} out of range 0-255")
                end = ipaddress.IPv4Address(int(start) & 0xFFFFFF00 | octet)
            if int(end) < int(start):
                raise ValueError("end address is lower than start address")
            if start.is_multicast or end.is_multicast or start.is_unspecified or int(end) == 0xFFFFFFFF:
                raise ValueError("not a range of device addresses (multicast, 0.0.0.0 or broadcast)")
        except ValueError as e:
            raise ValueError(f"Invalid hyphen notation: {ip_range} - {e}") from None
        return (str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)), int(end) - int(start) + 1

    try:
        single = ipaddress.IPv4Address(ip_range)
    except ValueError as e:
        raise ValueError(f"Invalid IP address: {ip_range} - {e}") from None
    if single.is_multicast or single.is_unspecified or int(single) == 0xFFFFFFFF:
        raise ValueError(f"Invalid IP address: {ip_range} - not a device address (multicast, 0.0.0.0 or broadcast)")
    return iter([ip_range]), 1


def ip_range_error(ip_range: str) -> Optional[str]:
    """Why an IP range cannot be scanned (invalid or too large), or None"""
    try:
        _, size = _ip_range_hosts(ip_range)
    except ValueError as e:
        return str(e)
    if size > MAX_IP_RANGE_HOSTS:
        return (
            f"IP range {ip_range.strip()} has {size:,} hosts; at most {MAX_IP_RANGE_HOSTS:,} "
            f"(a /16) can be scanned at once. Specify the PLC subnet, e.g. a /24."
        )
    return None


def parse_ip_range(ip_range: str) -> List[str]:
    """
    Parse IP range specification and return list of IPs

    Supports:
    - CIDR notation: "192.168.1.0/24"
    - Last-octet range: "192.168.1.1-254"
    - Full range: "192.168.1.10-192.168.1.20"
    - Single IP: "192.168.1.10"

    Invalid specifications and ranges larger than MAX_IP_RANGE_HOSTS are
    logged and return an empty list.
    """
    error = ip_range_error(ip_range)
    if error:
        logger.error(error)
        return []
    hosts, _ = _ip_range_hosts(ip_range)
    return list(hosts)


_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def target_address_error(address: str) -> Optional[str]:
    """
    Why a scan target is not a usable IPv4 address or host name (None when
    it is). Host names are accepted for setups such as docker-compose,
    where the simulators are reached as "simulators".

    Checked before connecting: an empty entry (e.g. "10.0.0.1,,") was
    passed to the protocol libraries, some of which treat an empty host as
    this PC, and an invalid one such as 192.168.1.300 only failed later as
    an unexplained connection error.
    """
    text = (address or "").strip()
    if not text:
        return "empty target address"
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        pass
    else:
        # Not addresses of a single device: connecting can only fail
        if ip.is_multicast or ip.is_unspecified or int(ip) == 0xFFFFFFFF:
            return f"{text} is not a device address (multicast, 0.0.0.0 or broadcast)"
        return None
    labels = text.rstrip(".").split(".")
    looks_numeric = all(label.isdigit() for label in labels)
    if not looks_numeric and len(text) <= 253 and all(_HOST_LABEL.fullmatch(label) for label in labels):
        return None
    return f"'{text}' is not an IPv4 address or host name (e.g. 192.168.1.10)"


def get_manufacturer_from_mac(mac_address: str) -> Optional[str]:
    """Get manufacturer name from MAC address OUI"""
    if not mac_address:
        return None

    # Normalize MAC address format
    mac = mac_address.upper().replace("-", ":")
    oui = mac[:8]  # First 3 bytes (XX:XX:XX)

    return MANUFACTURER_OUI.get(oui)


# An IPv4 address followed later on the same line by a MAC address; other
# columns (e.g. "at", or HW type/flags in /proc/net/arp) may lie in between
_ARP_IP_MAC = re.compile(
    r"(?<![\d.])(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?![\d.]).*?"
    r"(?<![0-9A-Fa-f:-])(?P<mac>[0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})(?![0-9A-Fa-f:-])"
)


def normalize_mac(mac: str) -> Optional[str]:
    """
    Normalize "0:1c:42:a:b:c" / "00-1C-42-0A-0B-0C" to "00:1C:42:0A:0B:0C".
    Returns None for invalid, all-zero and broadcast addresses.
    """
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6 or not all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", p) for p in parts):
        return None
    normalized = ":".join(p.zfill(2).upper() for p in parts)
    if normalized in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return None
    return normalized


def parse_arp_table(text: str) -> Dict[str, str]:
    """
    Parse ARP cache listings into {ip: mac}. Understands the output of
    "arp -an" (macOS/BSD/Linux), "arp -a" (Windows) and /proc/net/arp.
    Incomplete entries are skipped.
    """
    table: Dict[str, str] = {}
    for line in text.splitlines():
        match = _ARP_IP_MAC.search(line)
        if not match:
            continue
        mac = normalize_mac(match.group("mac"))
        if mac:
            table[match.group("ip")] = mac
    return table


def read_arp_cache(timeout: float = 5.0) -> Dict[str, str]:
    """
    Read the operating system's ARP cache ({ip: mac}) without special
    privileges. Hosts on the local segment appear here once they have been
    contacted (e.g. by the protocol probes of a discovery run).
    Returns an empty dict if the cache cannot be read.
    """
    import subprocess

    if sys.platform.startswith("linux"):
        try:
            with open("/proc/net/arp", encoding="ascii", errors="ignore") as f:
                return parse_arp_table(f.read())
        except OSError:
            pass  # fall back to the arp command

    command = [windows_system_command("arp.exe"), "-a"] if sys.platform.startswith("win") else ["arp", "-an"]
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        logger.debug(f"Could not read ARP cache: {e}")
        return {}
    # Only IP and MAC (ASCII) are parsed; localized headers are ignored
    return parse_arp_table(result.stdout.decode("ascii", errors="ignore"))


def format_mac_address(mac_bytes: bytes) -> str:
    """Format MAC address bytes to string"""
    return ":".join(f"{b:02X}" for b in mac_bytes)


async def wait_for(awaitable: Awaitable[_T], timeout: Optional[float]) -> _T:
    """
    asyncio.wait_for() that never loses a cancellation.

    Before Python 3.12, asyncio.wait_for() returns the result - and drops
    the CancelledError - when the caller is cancelled just as the awaited
    future finishes. A read from a PLC finishes all the time, so a request
    to stop (Ctrl+C, the GUI's stop button) was occasionally ignored and the
    scan went on to its end. Same contract otherwise: the result, or
    asyncio.TimeoutError after ``timeout`` seconds with the awaitable
    cancelled.
    """
    task = asyncio.ensure_future(awaitable)
    # Its exception is looked at even when nobody waits for it any more
    task.add_done_callback(lambda done: done.cancelled() or done.exception())
    try:
        finished, _ = await asyncio.wait({task}, timeout=timeout)
    except asyncio.CancelledError:
        task.cancel()
        raise
    if not finished:
        task.cancel()
        await asyncio.wait({task})  # let it end (a coroutine runs its cleanup)
        raise asyncio.TimeoutError()
    return task.result()


def number_text(value: float) -> str:
    """
    A number as people write it: 1234567, 81.5, 0.3 (never 1.23457e+06,
    which "%g" gives from the seventh digit on - a DWORD counter or a limit
    on one was shown wrong, and two limits could look the same).
    """
    if isinstance(value, float) and value.is_integer() and abs(value) < 2**63:
        return str(int(value))  # every digit of a 64-bit counter or limit
    if isinstance(value, int):
        return str(value)
    return f"{value:.15g}"


def value_to_hex(value: int, word_size: int = 1) -> str:
    """Convert integer value to hexadecimal string"""
    if word_size == 1:
        return f"0x{value & 0xFFFF:04X}"
    elif word_size == 2:
        return f"0x{value & 0xFFFFFFFF:08X}"
    else:
        return hex(value)


def hex_to_value(hex_str: str) -> int:
    """Convert hexadecimal string to integer"""
    return int(hex_str, 16)


_ADDRESS_PARTS = re.compile(r"([A-Za-z]*)(\d+)")


def address_sort_key(address: str) -> tuple:
    """Sort key ordering addresses by device, then number ("D17" < "D5000" < "M0")"""
    match = _ADDRESS_PARTS.fullmatch(address or "")
    if not match:
        return ("~", 0, address or "")  # unparseable addresses last
    return (match.group(1).upper(), int(match.group(2)), "")


def sorted_addresses(addresses: Iterable[str]) -> List[str]:
    """Addresses sorted by device and number"""
    return sorted(addresses, key=address_sort_key)


# MELSEC devices numbered in hexadecimal (GX Works notation)
MELSEC_HEX_DEVICES = ("X", "Y", "B", "W")


def melsec_address(address: str) -> str:
    """
    Address in MELSEC (GX Works) notation: X/Y/B/W numbers in hexadecimal
    ("X31" -> "X1F"); other addresses are returned unchanged. The tool
    itself numbers every device in decimal.
    """
    match = _ADDRESS_PARTS.fullmatch(address or "")
    if not match or match.group(1).upper() not in MELSEC_HEX_DEVICES:
        return address
    return f"{match.group(1).upper()}{int(match.group(2)):X}"


def status_counts(points: Iterable[Any]) -> Dict[StatusCode, int]:
    """Number of data points per status (every StatusCode present, 0 if unused)"""
    counts = {status: 0 for status in StatusCode}
    for point in points:
        counts[point.status] = counts.get(point.status, 0) + 1
    return counts


def success_rate_text(success: int, total: int) -> str:
    """Success rate as shown in statistics: "97.50%", or "N/A" without data"""
    return f"{(success / total * 100):.2f}%" if total > 0 else "N/A"


def get_timestamp() -> str:
    """Get current timestamp string"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def get_file_timestamp() -> str:
    """Get timestamp string for filenames"""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def split_range(start: int, end: int) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    """Split address range in half for binary search algorithm"""
    mid = (start + end) // 2
    return (start, mid), (mid + 1, end)


def is_port_open(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a TCP port is open on the target IP"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def async_sleep(ms: int) -> Awaitable[None]:
    """Async-compatible sleep in milliseconds"""
    import asyncio

    return asyncio.sleep(ms / 1000.0)


class RateLimiter:
    """Simple rate limiter for network requests"""

    def __init__(self, interval_ms: int):
        self.interval_ms = interval_ms
        self._last_call = 0.0

    async def wait(self):
        """Wait for the required interval"""
        import asyncio
        import time

        # Monotonic clock: unaffected by system clock changes (NTP, DST)
        now = time.monotonic() * 1000
        elapsed = now - self._last_call

        if self._last_call and elapsed < self.interval_ms:
            await asyncio.sleep((self.interval_ms - elapsed) / 1000.0)

        self._last_call = time.monotonic() * 1000


class SessionCache:
    """
    Cache for inaccessible addresses within a session.

    Stores the status that made each address inaccessible (NG_ILLEGAL_ADDR,
    NG_UNSUPPORTED, or NG_TIMEOUT / NG_COMM_ERROR for an address the PLC was
    confirmed not to answer) so it can be reported accurately.
    """

    def __init__(self):
        self._denied_addresses: Dict[str, Optional[StatusCode]] = {}

    def add_denied(self, address: str, status: Optional[StatusCode] = None) -> None:
        """Mark an address as inaccessible (status defaults to NG_ILLEGAL_ADDR)"""
        self._denied_addresses[address] = status or StatusCode.NG_ILLEGAL_ADDR

    def is_denied(self, address: str) -> bool:
        """Check if an address is known to be inaccessible"""
        return address in self._denied_addresses

    def get_status(self, address: str) -> Optional[StatusCode]:
        """Status recorded for a denied address (None if not denied)"""
        return self._denied_addresses.get(address)

    def __len__(self) -> int:
        return len(self._denied_addresses)

    def get_all_denied(self) -> set:
        """Get all denied addresses"""
        return set(self._denied_addresses)

    def get_all_statuses(self) -> Dict[str, StatusCode]:
        """Get denied addresses with their status"""
        return {address: status or StatusCode.NG_ILLEGAL_ADDR for address, status in self._denied_addresses.items()}

    def clear(self):
        """Clear the cache"""
        self._denied_addresses.clear()
