"""
SLMP Protocol Handler - Mitsubishi MC Protocol (3E / 4E Frame)

Supports:
- Mitsubishi Electric (MELSEC iQ-R, iQ-F, Q series)
- Keyence (KV series)
- Panasonic, Toshiba, Hitachi, Sharp (SLMP compatible)
- 3E or 4E frame, binary or ASCII code (targets[].options.frame / ascii;
  discovery finds the setting the PLC's port answers)
- TCP or UDP (protocol slmp-udp, Protocol.SLMP_UDP): a port opened for UDP
"""

import asyncio
import logging
import socket
from typing import Any, Dict, List, Optional, Tuple

from ..config import PROTOCOL_PORTS, DeviceType, Protocol, StatusCode
from .base import BaseProtocolHandler

logger = logging.getLogger(__name__)

# Device type mapping for pymcprotocol
SLMP_DEVICE_MAP = {
    DeviceType.D: "D",  # Data register
    DeviceType.M: "M",  # Internal relay
    DeviceType.W: "W",  # Link register
    DeviceType.R: "R",  # File register
    DeviceType.X: "X",  # Input
    DeviceType.Y: "Y",  # Output
    DeviceType.B: "B",  # Link relay
    DeviceType.SM: "SM",  # Special relay
    DeviceType.L: "L",  # Latch relay
    DeviceType.ZR: "ZR",  # File register (serial numbers)
    DeviceType.SD: "SD",  # Special register
    DeviceType.TN: "TN",  # Timer current value
    DeviceType.CN: "CN",  # Counter current value
}

# Bit devices (read with batch read in bit units)
SLMP_BIT_DEVICES = frozenset({DeviceType.M, DeviceType.X, DeviceType.Y, DeviceType.B, DeviceType.SM, DeviceType.L})

# Devices whose numbers are hexadecimal on MELSEC (pymcprotocol parses the
# number after the device name in base 16 for these)
SLMP_HEX_DEVICES = (DeviceType.X, DeviceType.Y, DeviceType.B, DeviceType.W)
SLMP_HEX_NAMES = frozenset(d.value for d in SLMP_HEX_DEVICES)
# ZR numbers are decimal on MELSEC (GX Works, and in this tool's output),
# but SLMP in ASCII code writes them in hexadecimal and pymcprotocol parses
# the number after "ZR" in base 16 in binary code as well
SLMP_HEX_REQUEST_DEVICES = (*SLMP_HEX_DEVICES, DeviceType.ZR)


# Words per batch read in ASCII code (see SLMPHandler.max_read_size)
SLMP_ASCII_READ_WORDS = 480


class SLMPFramingError(ConnectionError):
    """
    The peer answered, but not with the SLMP frame expected (another frame
    or code setting, or another service). A ConnectionError, so the
    connection is re-established like after any transport failure.
    """


def slmp_head_device(device_type: DeviceType, address: int) -> str:
    """
    pymcprotocol head device string for an address.

    Addresses are integers throughout the tool. X/Y/B/W and ZR numbers are
    parsed as hexadecimal by pymcprotocol, so "W100" would read W256 and
    "ZR100" ZR256; format them in hex with a leading 0 (pymcprotocol reads
    "WA0" as device "WA").
    """
    name = SLMP_DEVICE_MAP[device_type]
    if device_type in SLMP_HEX_REQUEST_DEVICES:
        return f"{name}0{address:X}"
    return f"{name}{address}"


# SLMP end codes meaning the requested device/address/size is invalid
# (the PLC answered; the address range itself is the problem)
SLMP_ADDRESS_END_CODES = (
    "c051",
    "c052",
    "c053",
    "c054",  # number of points out of range
    "c055",  # file/device data error
    "c056",  # request exceeds the maximum address
    "c05b",  # CPU cannot access the specified device
    "c05c",  # request content error (device specification)
    # Detected by the CPU itself (Q/L/iQ-R built-in Ethernet answers these
    # instead of C056 for a device outside the configured range)
    "4030",  # the specified device name cannot be handled
    "4031",  # the specified device number is outside the range
)


# Response framing: (header size, subheader, offset of the data length,
# size of the data length field)
#   3E binary: D0 00 | net | pc | io(2) | station | length(2)                     -> 9 bytes
#   4E binary: D4 00 | serial(2) | 00 00 | net | pc | io(2) | station | length(2) -> 13 bytes
#   ASCII: the same fields as hexadecimal text ("D000" ... length as 4 characters)
_FRAME_LAYOUT = {
    ("3E", False): (9, b"\xd0\x00", 7, 2),
    ("4E", False): (13, b"\xd4\x00", 11, 2),
    ("3E", True): (18, b"D000", 14, 4),
    ("4E", True): (26, b"D400", 22, 4),
}


# Largest datagram read over UDP (an answer of 960 words in ASCII is ~3.9 KB)
SLMP_UDP_MAX_DATAGRAM = 65535


def _framed_client_class(frame: str, ascii_code: bool = False, udp: bool = False) -> Any:
    """
    pymcprotocol client whose _recv() reads exactly one complete response.

    pymcprotocol reads a response with a single recv(). A response split over
    several TCP segments (e.g. 900 words = ~1.8 KB on a 1.5 KB MTU LAN) was
    then decoded with the missing bytes as 0 and reported as valid data, and
    the rest of the response was read as the next reply. A closed connection
    (recv() == b"") was decoded as all-zero data as well.

    In ASCII code the device number of X/Y/B/W is written in hexadecimal
    (as GX Works shows it); pymcprotocol writes it in decimal, so X1F would
    read X31. The number is formatted here instead.

    Over UDP (pymcprotocol speaks TCP only) one datagram carries one whole
    answer. UDP has no connection: connect() cannot tell whether the PLC is
    there, a request that is not answered times out, and an answer that
    comes late could be taken for the next one - which is why the handler
    opens a new socket (new local port) after every timeout, as it
    reconnects TCP.
    """
    if frame == "4E":
        from pymcprotocol import Type4E as Base
    else:
        from pymcprotocol import Type3E as Base
    header_size, subheader, length_offset, length_size = _FRAME_LAYOUT[(frame, ascii_code)]

    class FramedClient(Base):
        def connect(self, ip: str, port: int) -> None:
            if not udp:
                super().connect(ip, port)
                return
            self._ip, self._port = ip, port
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.settimeout(self.soc_timeout)
            self._sock.connect((ip, port))  # fixes the peer: datagrams from others are dropped
            self._is_connected = True

        def _recv_exact(self, size: int) -> bytes:
            buf = bytearray()
            while len(buf) < size:
                chunk = self._sock.recv(size - len(buf))
                if not chunk:
                    raise ConnectionError("SLMP connection closed by the PLC")
                buf += chunk
            return bytes(buf)

        def _recv(self) -> bytes:
            if udp:
                return self._recv_datagram()
            header = self._recv_exact(header_size)
            if header[: len(subheader)].upper() != subheader:
                raise SLMPFramingError(f"unexpected SLMP response header: {header[: len(subheader)].hex()}")
            field = header[length_offset : length_offset + length_size]
            if ascii_code:
                try:
                    length = int(field.decode("ascii"), 16)
                except ValueError:
                    raise SLMPFramingError(f"unexpected SLMP response length: {field!r}") from None
            else:
                length = int.from_bytes(field, "little")
            return header + self._recv_exact(length)

        def _recv_datagram(self) -> bytes:
            datagram = self._sock.recv(SLMP_UDP_MAX_DATAGRAM)
            if datagram[: len(subheader)].upper() != subheader or len(datagram) < header_size:
                raise SLMPFramingError(f"unexpected SLMP response: {datagram[: len(subheader)].hex()}")
            field = datagram[length_offset : length_offset + length_size]
            try:
                length = int(field.decode("ascii"), 16) if ascii_code else int.from_bytes(field, "little")
            except ValueError:
                raise SLMPFramingError(f"unexpected SLMP response length: {field!r}") from None
            if len(datagram) != header_size + length:
                raise SLMPFramingError(f"SLMP datagram of {len(datagram)} bytes, {header_size + length} expected")
            return bytes(datagram)

        def _make_devicedata(self, device: str) -> bytes:
            # slmp_head_device() names X/Y/B/W with one letter ("B" is
            # also a hex digit, so the name cannot be split off the number)
            # ZR is the one two-letter name with a hexadecimal number.
            # pymcprotocol writes the number of such a device in decimal
            # digits in ASCII code, which the PLC reads as hexadecimal.
            upper = device.upper()
            name = "ZR" if upper.startswith("ZR") else upper[:1]
            if not ascii_code or (name != "ZR" and name not in SLMP_HEX_NAMES):
                data: bytes = super()._make_devicedata(device)
                return data
            # Device code (2 characters, "X*" / "ZR") and the number in hexadecimal
            number = upper[len(name) :].lstrip("0") or "0"
            return name.ljust(2, "*").encode() + number.rjust(6, "0").encode()

    FramedClient.__name__ = f"Framed{Base.__name__}"
    return FramedClient


# Exceptions raised when the PLC answered with an end code: the connection is fine
_PLC_ANSWER_ERRORS = ("MCProtocolError", "UnsupportedComandError")


class SLMPHandler(BaseProtocolHandler):
    """
    SLMP (Seamless Message Protocol) / MC Protocol Handler

    Implements communication with SLMP-compatible PLCs using
    the 3E frame format.
    """

    protocol = Protocol.SLMP
    FRAME = "3E"
    # Device number field: 3 bytes for the Q/L series command format that
    # pymcprotocol uses by default (a larger number raises OverflowError)
    MAX_ADDRESS = 0xFFFFFF

    def __init__(
        self,
        ip_address: str,
        port: Optional[int] = None,
        frame: Optional[int] = None,
        ascii: Optional[int] = None,
        udp: int = 0,
        **kwargs: Any,
    ):
        """
        Args:
            frame: 3 or 4 (targets[].options.frame): the frame the PLC's
                port is set to.
            ascii: 1 when the port's communication data code is ASCII
                (targets[].options.ascii); 0 = binary
            udp: 1 for a port opened for UDP (protocol slmp-udp); 0 = TCP

        Without frame and ascii the setting is detected (Read CPU Model
        Name in each setting) before connecting, and again on every later
        connection until it was found - a PLC that was off when the scan
        started is then read the way its port answers once it is back.
        Until then 3E binary is used. A read the PLC answers also settles
        it: a device that reads fine but ignores Read CPU Model Name is not
        probed again on every reconnect (up to four timeouts each).
        """
        super().__init__(ip_address, port or PROTOCOL_PORTS[Protocol.SLMP], **kwargs)
        self._client: Any = None
        self._detect = frame is None and ascii is None
        # A detection of this scan got no answer (begin_scan() clears it) /
        # connect() is the reconnect of a read (after a request that was not
        # answered), see connect()
        self._detect_failed = False
        self._reconnect_in_read = False
        # begin_scan() was called: a scan has started since the handler was
        # made (the first connection detects for the first scan)
        self._scan_begun = False
        self.detected_options: Dict[str, int] = {}
        # Answer to Read CPU Model Name when the settings were detected
        self.identity: Optional[Dict[str, Any]] = None
        # The PLC answered a read on some connection of this handler / closed
        # a connection without having answered anything since (connections
        # all in use; cleared once it answers)
        self._answered = False
        self.closed_before_answer = False
        if frame:
            self.FRAME = f"{frame}E"
        self._ascii = bool(ascii)
        self._udp = bool(udp)
        if self._udp:
            self.protocol = Protocol.SLMP_UDP

    @property
    def max_read_size(self) -> int:
        """
        Words per request. In ASCII code at most SLMP_ASCII_READ_WORDS: the
        manuals give 480 points for a batch read in ASCII code where they
        tell the codes apart (960 in binary). A larger request would be
        refused (C051) and read again in halves - correct, but several
        requests and an error answer per chunk.
        """
        size = super().max_read_size
        return min(size, SLMP_ASCII_READ_WORDS) if self._ascii else size

    @property
    def settings_text(self) -> str:
        """The frame, data code and transport, e.g. "3E" or "4E ASCII UDP" """
        return self.FRAME + (" ASCII" if self._ascii else "") + (" UDP" if self._udp else "")

    async def _detect_settings(self) -> None:
        """Adopt the frame / data code the port answers (see __init__)"""
        from .. import probes

        identify = probes.identify_slmp_udp if self._udp else probes.identify_slmp
        identity = await asyncio.get_running_loop().run_in_executor(
            None,
            identify,
            self.ip_address,
            self.port or PROTOCOL_PORTS[Protocol.SLMP],
            self.config.discovery_timeout_ms / 1000,
            self.config.packet_interval_ms / 1000,
        )
        if not identity:
            logger.debug(f"SLMP settings of {self.ip_address}:{self.port} not detected; trying 3E binary")
            self._detect_failed = True
            return
        self.identity = identity
        self.FRAME, self._ascii = identity["frame"], bool(identity["ascii"])
        self._settings_confirmed()
        if self.settings_text not in ("3E", "3E UDP"):
            logger.info(f"{self.ip_address}:{self.port} answers SLMP {self.settings_text}")

    def _settings_confirmed(self) -> None:
        """The PLC answers in the current settings: stop detecting, keep them"""
        self._detect = False
        # Kept by the collector for its next connections (targets[].options)
        self.detected_options = {"frame": int(self.FRAME[0]), "ascii": int(self._ascii)}

    def begin_scan(self) -> None:
        """A new scan or cycle may detect the settings once more (see connect())"""
        if self._scan_begun:
            self._detect_failed = False
        # The first scan keeps a failure of the first connection, made just
        # before it: clearing it there detected twice in the first scan
        # (that connection, then the first reconnect of a read)
        self._scan_begun = True

    async def connect(self) -> bool:
        """Establish SLMP connection"""
        # Not in the reconnect of a read once a detection of this scan got
        # no answer: every unanswered request reconnects, and the detection
        # (up to four probes, each with its own timeout and connection)
        # would be added to each of them - an unanswered request must cost
        # one timeout. The next scan or cycle (begin_scan) and the recovery
        # of a lost link detect again: a port that was silent and answers
        # later, in whatever frame and data code, is still found. The
        # handler stays connected to a port that is open but silent, so
        # without begin_scan() the reconnect of a read would be the only
        # one left and the settings were never detected again.
        if self._detect and not (self._reconnect_in_read and self._detect_failed):
            await self._detect_settings()
        try:
            client_class = _framed_client_class(self.FRAME, self._ascii, self._udp)

            def _connect():
                client = client_class()
                if self._ascii:
                    client.setaccessopt(commtype="ascii")
                # Socket timeout follows the configured request timeout
                # (pymcprotocol's own default is 2 s)
                client.soc_timeout = self.config.request_timeout_ms / 1000
                client.connect(self.ip_address, self.port)
                return client

            loop = asyncio.get_running_loop()
            self._client = await loop.run_in_executor(None, _connect)
            self._connected = True
            logger.info(f"SLMP ({self.settings_text}) connected to {self.ip_address}:{self.port}")
            return True

        except ImportError:
            logger.error("pymcprotocol library not installed")
            return False
        except Exception as e:
            logger.error(f"SLMP connection failed: {e}")
            self._connected = False
            return False

    async def disconnect(self):
        """Close SLMP connection"""
        if self._client:
            try:

                def _disconnect():
                    self._client.close()

                loop = asyncio.get_running_loop()
                await loop.run_in_executor(None, _disconnect)
            except Exception as e:
                logger.debug(f"SLMP disconnect error: {e}")
            finally:
                self._client = None
                self._connected = False
                logger.info(f"SLMP disconnected from {self.ip_address}")

    async def read_device_raw(
        self, device_type: DeviceType, start_address: int, count: int
    ) -> Tuple[Optional[List[int]], StatusCode]:
        """
        Read device data using SLMP protocol.

        Args:
            device_type: Device type (D, M, W, etc.)
            start_address: Starting address
            count: Number of points to read

        Returns:
            Tuple of (data list or None, status code)
        """
        self._reconnect_in_read = True
        try:
            fresh = await self._ensure_fresh_connection()
        finally:
            self._reconnect_in_read = False
        if not fresh:
            return self._not_sent(StatusCode.NG_COMM_ERROR)
        if not self._connected or not self._client:
            return self._not_sent(StatusCode.NG_COMM_ERROR)

        # Get SLMP device name
        slmp_device = SLMP_DEVICE_MAP.get(device_type)
        if not slmp_device:
            logger.warning(f"Unsupported device type for SLMP: {device_type}")
            return None, StatusCode.NG_UNSUPPORTED

        headdevice = slmp_head_device(device_type, start_address)

        try:

            def _read():
                # Bit devices are read in bit units, every other device in words
                if device_type in SLMP_BIT_DEVICES:
                    return self._client.batchread_bitunits(headdevice=headdevice, readsize=count)
                return self._client.batchread_wordunits(headdevice=headdevice, readsize=count)

            data = await self._run_blocking(_read)

            if data is not None:
                self._answered = True
                self.closed_before_answer = False
                if self._detect:
                    self._settings_confirmed()
                # pymcprotocol decodes words as signed; report raw 16-bit
                # values (0-65535) like the other protocols
                return [v & 0xFFFF for v in data], StatusCode.OK
            else:
                return None, StatusCode.NG_COMM_ERROR

        except (asyncio.TimeoutError, TimeoutError) as e:
            # Includes pymcprotocol's socket timeout (distinct from
            # asyncio.TimeoutError on Python 3.10): the late reply may still
            # arrive, so never reuse this connection
            self._needs_reconnect = True
            logger.debug(f"SLMP read timeout: {device_type.value}{start_address} ({e})")
            return None, StatusCode.NG_TIMEOUT
        except Exception as e:
            if type(e).__name__ not in _PLC_ANSWER_ERRORS:
                # Transport-level failure (closed/reset connection, framing
                # error): re-establish the connection before the next request
                self._needs_reconnect = True
                # TCP only: over UDP "refused" means nothing listens on the port
                # (ICMP port unreachable), there are no connections to be in use
                # Not an answer that is no SLMP frame (wrong frame / code
                # setting, another service): that is not a busy PLC
                if (
                    isinstance(e, ConnectionError)
                    and not isinstance(e, SLMPFramingError)
                    and not self._udp
                    and not self._answered
                    and not self.closed_before_answer
                ):
                    self.closed_before_answer = True
                    logger.warning(
                        f"{self.ip_address}:{self.port} closed the connection without answering: "
                        "its connections may all be in use (e.g. by DeviceGateway or a GOT)"
                    )
            else:
                self._answered = True
                self.closed_before_answer = False
                if self._detect:
                    self._settings_confirmed()  # answered with an end code: the format is right
            return None, self._classify_error(e, device_type, start_address)

    @staticmethod
    def _classify_error(e: Exception, device_type: DeviceType, start_address: int) -> StatusCode:
        """Map a pymcprotocol exception to a status code"""
        if type(e).__name__ == "UnsupportedComandError":
            logger.debug(f"SLMP command not supported: {device_type.value}")
            return StatusCode.NG_UNSUPPORTED

        error_str = str(e).lower()
        end_code = getattr(e, "errorcode", None)
        code_str = str(end_code).lower() if end_code is not None else error_str

        if any(c in code_str for c in SLMP_ADDRESS_END_CODES) or "illegal" in error_str:
            logger.debug(f"SLMP illegal address: {device_type.value}{start_address} ({e})")
            return StatusCode.NG_ILLEGAL_ADDR

        logger.debug(f"SLMP read error: {e}")
        return StatusCode.NG_COMM_ERROR


class SLMPBinaryHandler(SLMPHandler):
    """
    SLMP Binary protocol handler (4E Frame).

    For high-speed communication with newer PLCs.
    """

    FRAME = "4E"

    def __init__(self, ip_address: str, port: Optional[int] = None, **kwargs: Any):
        kwargs.setdefault("frame", 4)
        super().__init__(ip_address, port or 5000, **kwargs)
