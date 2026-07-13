"""Generate ``sample_data/sample.pcap`` for demoing PacketPeek.

This stdlib-only script crafts raw libpcap bytes containing:

* A **vertical port scan**: 10.0.0.66 sends bare TCP SYNs to 20 distinct ports
  on 10.0.0.10.
* A **cleartext Telnet session**: 10.0.0.5 <-> 10.0.0.20 on TCP/23.

Running it writes a small, deterministic ``sample.pcap`` next to this file. It
performs no network activity.
"""

from __future__ import annotations

import os
import struct

# Standard libpcap magic (microsecond timestamps, native/LE here).
PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1

# TCP flag bits.
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10

SRC_MAC = bytes.fromhex("aabbccddee01")
DST_MAC = bytes.fromhex("aabbccddee02")


def _ipv4_to_bytes(addr: str) -> bytes:
    """Convert a dotted-quad string to 4 network-order bytes."""
    return bytes(int(part) for part in addr.split("."))


def _checksum(data: bytes) -> int:
    """Compute the standard 16-bit one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ethernet(payload: bytes) -> bytes:
    """Wrap an IPv4 payload in an Ethernet II frame (ethertype 0x0800)."""
    return DST_MAC + SRC_MAC + struct.pack("!H", 0x0800) + payload


def build_ipv4(src: str, dst: str, payload: bytes, proto: int = 6) -> bytes:
    """Build an IPv4 header + payload with a valid header checksum."""
    version_ihl = (4 << 4) | 5
    tos = 0
    total_length = 20 + len(payload)
    identification = 0
    flags_fragment = 0
    ttl = 64
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        identification,
        flags_fragment,
        ttl,
        proto,
        0,  # checksum placeholder
        _ipv4_to_bytes(src),
        _ipv4_to_bytes(dst),
    )
    checksum = _checksum(header)
    header = header[:10] + struct.pack("!H", checksum) + header[12:]
    return header + payload


def build_tcp(src_port: int, dst_port: int, flags: int, seq: int = 0) -> bytes:
    """Build a minimal 20-byte TCP header (no options, no payload)."""
    ack_num = 0
    data_offset = (5 << 4)
    window = 8192
    urgent = 0
    return struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack_num,
        data_offset,
        flags,
        window,
        0,  # checksum (left zero; PacketPeek does not verify it)
        urgent,
    )


def tcp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, flags: int) -> bytes:
    """Assemble a full Ethernet/IPv4/TCP link-layer frame."""
    tcp = build_tcp(src_port, dst_port, flags)
    ip = build_ipv4(src_ip, dst_ip, tcp, proto=6)
    return build_ethernet(ip)


def pcap_record(ts_sec: int, ts_usec: int, frame: bytes) -> bytes:
    """Build a pcap record header + captured frame."""
    return struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)) + frame


def build_capture() -> bytes:
    """Produce the full pcap byte stream for the sample capture."""
    out = bytearray()
    # Global header (little-endian, microsecond).
    out += struct.pack(
        "<IHHiIII",
        PCAP_MAGIC,
        2,  # version_major
        4,  # version_minor
        0,  # thiszone
        0,  # sigfigs
        65535,  # snaplen
        LINKTYPE_ETHERNET,
    )

    ts = 1_600_000_000
    usec = 0

    # 1) Vertical scan: 10.0.0.66 -> 10.0.0.10, 20 distinct dst ports, bare SYN.
    scanner = "10.0.0.66"
    target = "10.0.0.10"
    for i, port in enumerate(range(20, 40)):
        frame = tcp_packet(scanner, target, 40000 + i, port, SYN)
        out += pcap_record(ts, usec, frame)
        usec += 1000

    # 2) Cleartext Telnet session: 10.0.0.5 <-> 10.0.0.20 on TCP/23.
    client, server = "10.0.0.5", "10.0.0.20"
    telnet_flows = [
        (client, server, 50501, 23, SYN),
        (server, client, 23, 50501, SYN | ACK),
        (client, server, 50501, 23, ACK),
        (client, server, 50501, 23, PSH | ACK),
        (server, client, 23, 50501, PSH | ACK),
        (client, server, 50501, 23, FIN | ACK),
    ]
    for src_ip, dst_ip, sp, dp, flags in telnet_flows:
        frame = tcp_packet(src_ip, dst_ip, sp, dp, flags)
        out += pcap_record(ts, usec, frame)
        usec += 1000

    return bytes(out)


def main() -> None:
    """Write ``sample.pcap`` next to this script."""
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "sample.pcap")
    data = build_capture()
    with open(path, "wb") as fh:
        fh.write(data)
    print(f"wrote {path} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
