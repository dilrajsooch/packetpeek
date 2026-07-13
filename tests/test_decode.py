"""Tests for protocol decoding and record->Packet extraction."""

from __future__ import annotations

import pytest

import conftest as h
from packetpeek.decode import decode_ethernet, decode_ipv4, decode_tcp, decode_udp


# 7) Non-IPv4 ethertypes (ARP, IPv6) -> skipped.
def test_non_ipv4_ethertypes_are_skipped():
    arp = h.build_ethernet(b"\x00" * 28, ethertype=h.ETHERTYPE_ARP)
    ipv6 = h.build_ethernet(b"\x00" * 40, ethertype=h.ETHERTYPE_IPV6)
    data = h.build_pcap([arp, ipv6])
    packets, skipped, truncated = h.decode_capture(data)
    assert packets == []
    assert skipped == 2
    assert truncated == 0


# 8) IPv4 options (IHL>5) -> ports/flags decoded at correct offset.
def test_ipv4_options_ihl_gt_5_decode_correct_offset():
    frame = h.build_eth_ipv4_tcp(
        src_ip="10.1.1.1",
        dst_ip="10.1.1.2",
        src_port=1111,
        dst_port=2222,
        flags=h.SYN | h.ACK,
        ihl_bytes=24,  # 4 bytes of IP options
    )
    packets, skipped, _ = h.decode_capture(h.build_pcap([frame]))
    assert skipped == 0
    assert len(packets) == 1
    pkt = packets[0]
    assert pkt.src_port == 1111
    assert pkt.dst_port == 2222
    assert pkt.has_ack is True
    assert pkt.is_syn is False  # ACK set alongside SYN


# 9) Non-Ethernet linktype (!= 1) -> all records skipped, 0 packets.
def test_non_ethernet_linktype_skips_everything():
    frames = [h.build_eth_ipv4_tcp(dst_port=9999) for _ in range(3)]
    data = h.build_pcap(frames, linktype=101)  # LINKTYPE_RAW
    packets, skipped, truncated = h.decode_capture(data)
    assert packets == []
    assert skipped == 3
    assert truncated == 0


# 10) Non-TCP/UDP proto (ICMP=1) -> skipped, no bogus-port packet.
def test_icmp_protocol_is_skipped():
    icmp_payload = b"\x08\x00" + b"\x00" * 30  # echo request-ish bytes
    ip = h.build_ipv4("10.0.0.1", "10.0.0.2", icmp_payload, proto=1)
    frame = h.build_ethernet(ip)
    packets, skipped, _ = h.decode_capture(h.build_pcap([frame]))
    assert packets == []
    assert skipped == 1


# 11) Truncated TCP (<20) / UDP (<8) -> decode None -> skipped.
def test_truncated_tcp_header_skipped():
    short_tcp = b"\x11\x22\x33\x44" + b"\x00" * 6  # only 10 bytes
    ip = h.build_ipv4("10.0.0.1", "10.0.0.2", short_tcp, proto=6)
    frame = h.build_ethernet(ip)
    packets, skipped, _ = h.decode_capture(h.build_pcap([frame]))
    assert packets == []
    assert skipped == 1


def test_truncated_udp_header_skipped():
    short_udp = b"\x11\x22\x33\x44"  # only 4 bytes
    ip = h.build_ipv4("10.0.0.1", "10.0.0.2", short_udp, proto=17)
    frame = h.build_ethernet(ip)
    packets, skipped, _ = h.decode_capture(h.build_pcap([frame]))
    assert packets == []
    assert skipped == 1


# --- decoder unit tests ---------------------------------------------------


def test_decode_ethernet_too_short_returns_none():
    assert decode_ethernet(b"\x00" * 10) is None


def test_decode_ipv4_rejects_non_v4_and_bad_ihl():
    # version 6 nibble
    assert decode_ipv4(b"\x60" + b"\x00" * 19) is None
    # IHL words = 4 -> 16 bytes header (< 20) is invalid
    assert decode_ipv4(b"\x44" + b"\x00" * 19) is None
    assert decode_ipv4(b"\x00" * 10) is None  # too short


def test_decode_tcp_and_udp_too_short_return_none():
    assert decode_tcp(b"\x00" * 19) is None
    assert decode_udp(b"\x00" * 7) is None


# P2: IPv4 payload trimmed to total_length when valid (trailing padding dropped).
def test_ipv4_payload_trimmed_to_total_length():
    tcp = h.build_tcp(1111, 2222, flags=h.SYN)  # 20 bytes
    ip = h.build_ipv4(
        "10.0.0.1", "10.0.0.2", tcp, proto=6,
        total_length=20 + 20, trailer=b"\xAA" * 12,  # 12 bytes of L2 padding
    )
    parsed = decode_ipv4(ip)
    assert parsed is not None
    assert parsed.total_length == 40
    # Payload is exactly the TCP header, not the trailing padding.
    assert len(parsed.payload) == 20
    assert b"\xAA" not in parsed.payload


def test_ipv4_payload_falls_back_when_total_length_bogus():
    tcp = h.build_tcp(1111, 2222, flags=h.SYN)
    # total_length larger than available data -> fall back to data[ihl:]
    ip = h.build_ipv4("10.0.0.1", "10.0.0.2", tcp, proto=6, total_length=9000)
    parsed = decode_ipv4(ip)
    assert parsed is not None
    assert len(parsed.payload) == 20


# P2 bonus: single 802.1Q VLAN tag is unwrapped to decode inner IPv4.
def test_vlan_tag_unwrapped_to_inner_ipv4():
    tcp = h.build_tcp(5555, 6666, flags=h.SYN)
    ip = h.build_ipv4("10.9.9.1", "10.9.9.2", tcp, proto=6)
    frame = h.build_vlan_ethernet(ip, inner_ethertype=h.ETHERTYPE_IPV4)

    eth = decode_ethernet(frame)
    assert eth is not None
    assert eth.ethertype == h.ETHERTYPE_IPV4  # inner type surfaced

    packets, skipped, _ = h.decode_capture(h.build_pcap([frame]))
    assert skipped == 0
    assert len(packets) == 1
    assert packets[0].src_port == 5555
    assert packets[0].dst_port == 6666
