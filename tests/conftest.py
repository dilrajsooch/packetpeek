"""Shared pytest fixtures and raw-pcap crafting helpers for PacketPeek tests.

Everything here is stdlib-only. The builders assemble byte-exact libpcap
captures so tests never depend on ``sample.pcap`` (except the dedicated sample
test). CLI behaviour is exercised by calling :func:`packetpeek.cli.main` and
catching :class:`SystemExit`, with stdout/stderr captured in-process.
"""

from __future__ import annotations

import contextlib
import io
import socket
import struct
from io import BytesIO
from typing import Iterable, List, Optional, Tuple

import pytest

from packetpeek.cli import _iter_packets, main
from packetpeek.pcap import _MAGICS, PcapReader

# --- Magic numbers --------------------------------------------------------

MAGIC_LE_MICRO = 0xA1B2C3D4
MAGIC_BE_MICRO = 0xD4C3B2A1
MAGIC_LE_NANO = 0xA1B23C4D
MAGIC_BE_NANO = 0x4D3CB2A1
ALL_MAGICS = (MAGIC_LE_MICRO, MAGIC_BE_MICRO, MAGIC_LE_NANO, MAGIC_BE_NANO)

# pcapng section-header magic - deliberately NOT a legacy pcap magic.
MAGIC_PCAPNG = 0x0A0D0D0A

# --- TCP flag bits --------------------------------------------------------

FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20

# --- Default MACs ---------------------------------------------------------

DEFAULT_DST_MAC = bytes.fromhex("aabbccddee02")
DEFAULT_SRC_MAC = bytes.fromhex("aabbccddee01")

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100

LINKTYPE_ETHERNET = 1


def _endian_prefix(magic: int) -> str:
    """Return the struct byte-order prefix implied by a pcap ``magic``."""
    endian, _ = _MAGICS[magic]
    return "<" if endian == "little" else ">"


# --- Global header / record framing --------------------------------------


def build_global_header(
    magic: int = MAGIC_LE_MICRO,
    linktype: int = LINKTYPE_ETHERNET,
    snaplen: int = 65535,
    version_major: int = 2,
    version_minor: int = 4,
) -> bytes:
    """Build a 24-byte libpcap global header for ``magic``.

    The magic itself is always stored so it reads back as this exact value via
    ``struct.unpack('<I', ...)`` (matching :class:`PcapReader`); the remaining
    fields are packed in the byte order the magic implies.
    """
    prefix = _endian_prefix(magic)
    return struct.pack("<I", magic) + struct.pack(
        prefix + "HHiIII",
        version_major,
        version_minor,
        0,  # thiszone
        0,  # sigfigs
        snaplen,
        linktype,
    )


def build_record(
    ts_sec: int,
    ts_frac: int,
    data: bytes,
    magic: int = MAGIC_LE_MICRO,
    caplen: Optional[int] = None,
    origlen: Optional[int] = None,
) -> bytes:
    """Build a single pcap record (16-byte header + captured ``data``).

    ``ts_frac`` is microseconds for micro-magics and nanoseconds for
    nano-magics. ``caplen``/``origlen`` default to ``len(data)`` but may be set
    independently to craft truncated records.
    """
    prefix = _endian_prefix(magic)
    caplen = len(data) if caplen is None else caplen
    origlen = len(data) if origlen is None else origlen
    return struct.pack(prefix + "IIII", ts_sec, ts_frac, caplen, origlen) + data


def build_pcap(
    frames: Iterable[bytes],
    magic: int = MAGIC_LE_MICRO,
    linktype: int = LINKTYPE_ETHERNET,
    ts_sec: int = 1_600_000_000,
    ts_frac: int = 0,
) -> bytes:
    """Assemble a full capture: global header + one record per frame."""
    out = bytearray(build_global_header(magic, linktype=linktype))
    frac = ts_frac
    for frame in frames:
        out += build_record(ts_sec, frac, frame, magic=magic)
        frac += 1000
    return bytes(out)


# --- Protocol frame builders ---------------------------------------------


def build_ethernet(
    payload: bytes,
    ethertype: int = ETHERTYPE_IPV4,
    dst_mac: bytes = DEFAULT_DST_MAC,
    src_mac: bytes = DEFAULT_SRC_MAC,
) -> bytes:
    """Wrap ``payload`` in an Ethernet II header."""
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


def build_vlan_ethernet(
    payload: bytes,
    inner_ethertype: int = ETHERTYPE_IPV4,
    vlan_id: int = 100,
    dst_mac: bytes = DEFAULT_DST_MAC,
    src_mac: bytes = DEFAULT_SRC_MAC,
) -> bytes:
    """Wrap ``payload`` in an Ethernet frame carrying a single 802.1Q tag."""
    tci = struct.pack("!H", vlan_id & 0x0FFF)
    return (
        dst_mac
        + src_mac
        + struct.pack("!H", ETHERTYPE_VLAN)
        + tci
        + struct.pack("!H", inner_ethertype)
        + payload
    )


def build_ipv4(
    src: str,
    dst: str,
    payload: bytes,
    proto: int = 6,
    ihl_bytes: int = 20,
    total_length: Optional[int] = None,
    trailer: bytes = b"",
) -> bytes:
    """Build an IPv4 header (+ optional options padding) followed by payload.

    ``ihl_bytes`` >20 inserts that many zero option bytes so transport headers
    land at a non-default offset. ``trailer`` appends bytes after the payload
    (useful for exercising the ``total_length`` payload trim).
    """
    if ihl_bytes % 4 or ihl_bytes < 20:
        raise ValueError("ihl_bytes must be a multiple of 4 and >= 20")
    ihl_words = ihl_bytes // 4
    version_ihl = (4 << 4) | ihl_words
    options = b"\x00" * (ihl_bytes - 20)
    if total_length is None:
        total_length = ihl_bytes + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,  # tos
        total_length,
        0,  # identification
        0,  # flags/fragment
        64,  # ttl
        proto,
        0,  # checksum (unverified by PacketPeek)
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + options + payload + trailer


def build_tcp(
    src_port: int,
    dst_port: int,
    flags: int = SYN,
    seq: int = 0,
    ack: int = 0,
    data_offset_words: int = 5,
    window: int = 8192,
    payload: bytes = b"",
) -> bytes:
    """Build a TCP header (20 bytes when ``data_offset_words`` == 5)."""
    offset_flags = (data_offset_words << 12) | (flags & 0x01FF)
    return (
        struct.pack(
            "!HHIIHHHH",
            src_port,
            dst_port,
            seq,
            ack,
            offset_flags,
            window,
            0,  # checksum
            0,  # urgent
        )
        + payload
    )


def build_udp(
    src_port: int,
    dst_port: int,
    length: Optional[int] = None,
    payload: bytes = b"",
) -> bytes:
    """Build an 8-byte UDP header + optional payload."""
    if length is None:
        length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def build_eth_ipv4_tcp(
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 40000,
    dst_port: int = 9999,
    flags: int = SYN,
    ihl_bytes: int = 20,
    ethertype: int = ETHERTYPE_IPV4,
    total_length: Optional[int] = None,
    trailer: bytes = b"",
) -> bytes:
    """Assemble a complete Ethernet / IPv4 / TCP frame."""
    tcp = build_tcp(src_port, dst_port, flags)
    ip = build_ipv4(
        src_ip, dst_ip, tcp, proto=6, ihl_bytes=ihl_bytes,
        total_length=total_length, trailer=trailer,
    )
    return build_ethernet(ip, ethertype=ethertype)


def build_eth_ipv4_udp(
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 40000,
    dst_port: int = 9999,
    ihl_bytes: int = 20,
    ethertype: int = ETHERTYPE_IPV4,
) -> bytes:
    """Assemble a complete Ethernet / IPv4 / UDP frame."""
    udp = build_udp(src_port, dst_port)
    ip = build_ipv4(src_ip, dst_ip, udp, proto=17, ihl_bytes=ihl_bytes)
    return build_ethernet(ip, ethertype=ethertype)


# --- Decode helper --------------------------------------------------------


def decode_capture(data: bytes):
    """Run raw pcap ``data`` through the reader + packet decoder.

    Returns ``(packets, skipped, truncated)`` exactly as the CLI would see it.
    """
    reader = PcapReader(BytesIO(data))
    return _iter_packets(reader)


# --- CLI harness ----------------------------------------------------------


def run_cli(argv) -> Tuple[int, str, str]:
    """Invoke :func:`packetpeek.cli.main` in-process.

    Returns ``(exit_code, stdout, stderr)``. ``SystemExit`` raised by argparse
    (``--version``, missing arg) is caught and its code normalised to an int.
    """
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:  # argparse exits this way
            if exc.code is None:
                code = 0
            elif isinstance(exc.code, int):
                code = exc.code
            else:
                code = 1
    return code, out.getvalue(), err.getvalue()


# --- Fixtures (expose helpers to test modules) ---------------------------


@pytest.fixture
def write_pcap(tmp_path):
    """Return a callable that writes raw bytes to a temp file and yields its path."""

    counter = {"n": 0}

    def _write(data: bytes, name: Optional[str] = None) -> str:
        if name is None:
            counter["n"] += 1
            name = f"capture_{counter['n']}.pcap"
        path = tmp_path / name
        path.write_bytes(data)
        return str(path)

    return _write
