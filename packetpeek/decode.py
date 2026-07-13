"""Protocol header decoders for Ethernet II / IPv4 / TCP / UDP.

Each decoder returns a small dataclass or ``None`` when the layer is not present
or cannot be parsed (e.g. a non-IPv4 ethertype, an IPv6 packet, or a transport
protocol other than TCP/UDP). Truncated input yields ``None`` rather than an
exception so a single bad packet never aborts a whole capture.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Optional

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100  # 802.1Q VLAN tag
IPPROTO_TCP = 6
IPPROTO_UDP = 17

_ETH_HEADER_LEN = 14
_VLAN_TAG_LEN = 4


@dataclass
class EthernetFrame:
    """Decoded Ethernet II header plus its payload."""

    dst_mac: bytes
    src_mac: bytes
    ethertype: int
    payload: bytes


@dataclass
class IPv4Packet:
    """Decoded IPv4 header plus its transport payload."""

    src_ip: str
    dst_ip: str
    protocol: int
    ihl_bytes: int
    total_length: int
    payload: bytes


@dataclass
class TCPSegment:
    """Decoded TCP header fields (payload not retained; not needed here)."""

    src_port: int
    dst_port: int
    seq: int
    ack: int
    flags: int
    window: int


@dataclass
class UDPDatagram:
    """Decoded UDP header fields."""

    src_port: int
    dst_port: int
    length: int


def decode_ethernet(data: bytes) -> Optional[EthernetFrame]:
    """Decode an Ethernet II frame.

    Args:
        data: Raw link-layer bytes.

    Returns:
        An :class:`EthernetFrame`, or ``None`` if the input is too short.
    """
    if len(data) < _ETH_HEADER_LEN:
        return None
    dst_mac = data[0:6]
    src_mac = data[6:12]
    (ethertype,) = struct.unpack("!H", data[12:14])
    payload = data[_ETH_HEADER_LEN:]

    # Transparently unwrap a single 802.1Q VLAN tag so an inner IPv4 packet can
    # still be decoded. The 4-byte tag sits between the ethertype and the real
    # (inner) ethertype: [outer 0x8100][2-byte TCI][inner ethertype][payload].
    if ethertype == ETHERTYPE_VLAN and len(data) >= _ETH_HEADER_LEN + _VLAN_TAG_LEN:
        (ethertype,) = struct.unpack("!H", data[16:18])
        payload = data[_ETH_HEADER_LEN + _VLAN_TAG_LEN:]

    return EthernetFrame(
        dst_mac=dst_mac,
        src_mac=src_mac,
        ethertype=ethertype,
        payload=payload,
    )


def decode_ipv4(data: bytes) -> Optional[IPv4Packet]:
    """Decode an IPv4 packet header.

    Args:
        data: The Ethernet payload (should begin with the IPv4 header).

    Returns:
        An :class:`IPv4Packet`, or ``None`` if the input is not a well-formed
        IPv4 header (wrong version, truncated, or bad header length).
    """
    if len(data) < 20:
        return None
    version_ihl = data[0]
    version = version_ihl >> 4
    if version != 4:
        return None
    ihl_words = version_ihl & 0x0F
    ihl_bytes = ihl_words * 4
    if ihl_bytes < 20 or len(data) < ihl_bytes:
        return None

    total_length = struct.unpack("!H", data[2:4])[0]
    protocol = data[9]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])

    # Trim the transport payload to the IP total_length when it is sane so that
    # trailing Ethernet padding (common on small frames) is not mistaken for
    # transport data. Fall back to "everything after the header" otherwise.
    if ihl_bytes <= total_length <= len(data):
        payload = data[ihl_bytes:total_length]
    else:
        payload = data[ihl_bytes:]

    return IPv4Packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        ihl_bytes=ihl_bytes,
        total_length=total_length,
        payload=payload,
    )


def decode_tcp(data: bytes) -> Optional[TCPSegment]:
    """Decode a TCP segment header.

    Args:
        data: The IPv4 payload (should begin with the TCP header).

    Returns:
        A :class:`TCPSegment`, or ``None`` if the header is truncated.
    """
    if len(data) < 20:
        return None
    src_port, dst_port, seq, ack, offset_flags, window = struct.unpack(
        "!HHIIHH", data[:16]
    )
    flags = offset_flags & 0x01FF  # low 9 bits carry the control flags
    return TCPSegment(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        flags=flags,
        window=window,
    )


def decode_udp(data: bytes) -> Optional[UDPDatagram]:
    """Decode a UDP datagram header.

    Args:
        data: The IPv4 payload (should begin with the UDP header).

    Returns:
        A :class:`UDPDatagram`, or ``None`` if the header is truncated.
    """
    if len(data) < 8:
        return None
    src_port, dst_port, length, _checksum = struct.unpack("!HHHH", data[:8])
    return UDPDatagram(src_port=src_port, dst_port=dst_port, length=length)
