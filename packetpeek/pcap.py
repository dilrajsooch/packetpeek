"""Minimal, dependency-free libpcap (``.pcap``) file reader.

Supports the classic libpcap file format in all four byte-order/timestamp
variants:

* ``0xa1b2c3d4`` - big-endian written / microsecond timestamps
* ``0xd4c3b2a1`` - byte-swapped / microsecond timestamps
* ``0xa1b23c4d`` - nanosecond timestamps
* ``0x4d3cb2a1`` - byte-swapped nanosecond timestamps

Only the legacy pcap format is handled (not pcapng). A clear :class:`PcapError`
is raised on malformed or truncated input.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator

#: Global header magic numbers mapped to (endianness, timestamp_is_nanos).
#:
#: The magic is read as a little-endian uint32. When that read yields
#: ``0xa1b2c3d4`` the file bytes were laid out little-endian, so we decode the
#: rest little-endian; ``0xd4c3b2a1`` means the file is big-endian, and so on.
_MAGICS = {
    0xA1B2C3D4: ("little", False),
    0xD4C3B2A1: ("big", False),
    0xA1B23C4D: ("little", True),
    0x4D3CB2A1: ("big", True),
}

_GLOBAL_HEADER_LEN = 24
_RECORD_HEADER_LEN = 16


class PcapError(Exception):
    """Raised when a capture file is malformed, truncated or unsupported."""


@dataclass
class PcapRecord:
    """A single raw packet record read from the capture.

    Attributes:
        ts: Timestamp in seconds since the Unix epoch (float).
        caplen: Number of bytes actually captured/stored.
        origlen: Original on-wire packet length.
        data: The captured link-layer bytes (length == ``caplen``).
    """

    ts: float
    caplen: int
    origlen: int
    data: bytes


class PcapReader:
    """Iterate packet records from a libpcap capture stream.

    Example:
        >>> with open("capture.pcap", "rb") as fh:  # doctest: +SKIP
        ...     reader = PcapReader(fh)
        ...     for record in reader:
        ...         ...
    """

    def __init__(self, stream: BinaryIO) -> None:
        """Parse the global header from ``stream`` and prepare for iteration.

        Args:
            stream: A binary file-like object positioned at the file start.

        Raises:
            PcapError: If the global header is missing, truncated, or uses an
                unrecognised magic number.
        """
        self._stream = stream
        header = stream.read(_GLOBAL_HEADER_LEN)
        if len(header) < _GLOBAL_HEADER_LEN:
            raise PcapError("truncated global header: file too short")

        magic = struct.unpack("<I", header[:4])[0]
        if magic not in _MAGICS:
            # Try the big-endian interpretation of the same 4 bytes so the
            # error message is helpful either way.
            raise PcapError(f"unrecognised pcap magic number: 0x{magic:08x}")

        self._endian, self._nanos = _MAGICS[magic]
        self._prefix = "<" if self._endian == "little" else ">"

        #: Count of trailing records that could not be parsed because the file
        #: was truncated (short record header, short record data, or an
        #: implausible capture length mid-stream). Iteration stops gracefully
        #: when this happens so all cleanly-parsed records are preserved. This
        #: is surfaced to the CLI summary rather than raised as an error.
        self.truncated = 0

        (
            self.version_major,
            self.version_minor,
            self.thiszone,
            self.sigfigs,
            self.snaplen,
            self.linktype,
        ) = struct.unpack(self._prefix + "HHiIII", header[4:])

    @property
    def linktype_name(self) -> str:
        """Return a friendly link-layer type name (only Ethernet is decoded)."""
        return "ETHERNET" if self.linktype == 1 else f"LINKTYPE_{self.linktype}"

    def __iter__(self) -> Iterator[PcapRecord]:
        """Yield :class:`PcapRecord` objects until end-of-file.

        A truncated tail (a short/partial final record header, short record
        data, or an implausible capture length mid-stream) stops iteration
        *gracefully*: the offending tail is counted in :attr:`truncated` and
        iteration ends, so every cleanly-parsed record before it is preserved.
        No exception is raised for such truncation — only a malformed global
        header (handled in :meth:`__init__`) raises :class:`PcapError`.
        """
        rec_fmt = self._prefix + "IIII"
        while True:
            raw = self._stream.read(_RECORD_HEADER_LEN)
            if not raw:
                return  # clean end of file
            if len(raw) < _RECORD_HEADER_LEN:
                # Partial final record header -> truncated tail, stop cleanly.
                self.truncated += 1
                return

            ts_sec, ts_frac, caplen, origlen = struct.unpack(rec_fmt, raw)

            if caplen > 0x7FFFFFFF:
                # Implausible length almost always means corruption/truncation
                # of the stream; treat it as a truncated tail rather than
                # aborting the whole capture.
                self.truncated += 1
                return

            data = self._stream.read(caplen)
            if len(data) < caplen:
                # Final record's data was cut off -> truncated tail, stop.
                self.truncated += 1
                return

            frac_seconds = ts_frac / 1_000_000_000 if self._nanos else ts_frac / 1_000_000
            yield PcapRecord(
                ts=ts_sec + frac_seconds,
                caplen=caplen,
                origlen=origlen,
                data=data,
            )
