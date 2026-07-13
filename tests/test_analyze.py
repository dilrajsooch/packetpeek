"""Tests for the detection engine (packetpeek.analyze)."""

from __future__ import annotations

import pytest

from packetpeek import rules
from packetpeek.analyze import Analyzer
from packetpeek.models import Packet

SYN = 0x02
ACK = 0x10


def _tcp(src, dst, sport, dport, flags):
    return Packet(
        ts=0.0, src_ip=src, dst_ip=dst, proto="TCP",
        src_port=sport, dst_port=dport, tcp_flags=flags, length=60,
    )


def _udp(src, dst, sport, dport):
    return Packet(
        ts=0.0, src_ip=src, dst_ip=dst, proto="UDP",
        src_port=sport, dst_port=dport, tcp_flags=0, length=60,
    )


def _codes(findings):
    return [f.code for f in findings]


# 12) Threshold boundaries: N-1 (no finding) vs N (finding); >= semantics.
def test_vertical_scan_boundary():
    t = rules.DEFAULT_VERTICAL_THRESHOLD  # 15
    # N-1 distinct ports -> no finding.
    below = Analyzer()
    for port in range(1000, 1000 + (t - 1)):
        below.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, port, SYN))
    assert rules.VERTICAL_SCAN not in _codes(below.findings())

    # Exactly N distinct ports -> finding (>= boundary).
    at = Analyzer()
    for port in range(1000, 1000 + t):
        at.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, port, SYN))
    vfindings = [f for f in at.findings() if f.code == rules.VERTICAL_SCAN]
    assert len(vfindings) == 1
    assert vfindings[0].severity == "HIGH"
    assert vfindings[0].evidence["port_count"] == t


def test_horizontal_scan_boundary():
    t = rules.DEFAULT_HORIZONTAL_THRESHOLD  # 15
    below = Analyzer()
    for i in range(t - 1):
        below.ingest(_tcp("1.1.1.1", f"10.0.0.{i}", 40000, 1000, SYN))
    assert rules.HORIZONTAL_SCAN not in _codes(below.findings())

    at = Analyzer()
    for i in range(t):
        at.ingest(_tcp("1.1.1.1", f"10.0.0.{i}", 40000, 1000, SYN))
    hf = [f for f in at.findings() if f.code == rules.HORIZONTAL_SCAN]
    assert len(hf) == 1
    assert hf[0].evidence["host_count"] == t


def test_syn_flood_boundary():
    t = rules.DEFAULT_SYN_FLOOD_THRESHOLD  # 100
    # N-1 SYNs to a single port -> no flood.
    below = Analyzer()
    for _ in range(t - 1):
        below.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, 9999, SYN))
    assert rules.SYN_FLOOD not in _codes(below.findings())

    # N SYNs -> flood (no ACKs).
    at = Analyzer()
    for _ in range(t):
        at.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, 9999, SYN))
    sf = [f for f in at.findings() if f.code == rules.SYN_FLOOD]
    assert len(sf) == 1
    assert sf[0].severity == "MEDIUM"
    assert sf[0].evidence["syn_count"] == t


# 13) SYN-flood ACK suppression.
def test_syn_flood_suppressed_by_ack():
    t = rules.DEFAULT_SYN_FLOOD_THRESHOLD
    a = Analyzer()
    for _ in range(t + 5):
        a.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, 9999, SYN))
    # One established ACK on the same (src,dst) suppresses the flood finding.
    a.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, 9999, ACK))
    assert rules.SYN_FLOOD not in _codes(a.findings())


# 14) Vertical vs horizontal disambiguation.
def test_vertical_and_horizontal_are_disambiguated():
    # Many ports, one host -> vertical only.
    vert = Analyzer()
    for port in range(1000, 1000 + rules.DEFAULT_VERTICAL_THRESHOLD):
        vert.ingest(_tcp("9.9.9.9", "8.8.8.8", 40000, port, SYN))
    codes = _codes(vert.findings())
    assert rules.VERTICAL_SCAN in codes
    assert rules.HORIZONTAL_SCAN not in codes

    # Many hosts, one port -> horizontal only.
    horiz = Analyzer()
    for i in range(rules.DEFAULT_HORIZONTAL_THRESHOLD):
        horiz.ingest(_tcp("9.9.9.9", f"172.16.0.{i}", 40000, 1000, SYN))
    codes = _codes(horiz.findings())
    assert rules.HORIZONTAL_SCAN in codes
    assert rules.VERTICAL_SCAN not in codes


# 15) Per-tuple dedup -> a single finding for repeated identical flows.
def test_repeated_identical_flow_dedups_to_one_finding():
    a = Analyzer()
    for _ in range(50):
        a.ingest(_tcp("5.5.5.5", "6.6.6.6", 40000, 80, SYN | ACK))
    cleartext = [f for f in a.findings() if f.code == rules.CLEARTEXT_PROTOCOL]
    assert len(cleartext) == 1
    assert cleartext[0].evidence["flow_count"] == 1


# 16) Cleartext severities + UDP/80 does NOT flag cleartext.
@pytest.mark.parametrize(
    "port,severity",
    [(21, "MEDIUM"), (23, "MEDIUM"), (80, "LOW"), (110, "LOW"), (143, "INFO")],
)
def test_cleartext_port_severities(port, severity):
    a = Analyzer()
    a.ingest(_tcp("10.0.0.1", "10.0.0.2", 40000, port, SYN | ACK))
    matches = [
        f for f in a.findings()
        if f.code == rules.CLEARTEXT_PROTOCOL and f.evidence["dst_port"] == port
    ]
    assert len(matches) == 1
    assert matches[0].severity == severity


def test_udp_to_port_80_is_not_cleartext():
    a = Analyzer()
    a.ingest(_udp("10.0.0.1", "10.0.0.2", 40000, 80))
    assert rules.CLEARTEXT_PROTOCOL not in _codes(a.findings())


# 17) Suspicious ports fire for both TCP and UDP.
def test_suspicious_ports_fire_for_tcp_and_udp():
    a = Analyzer()
    a.ingest(_tcp("10.0.0.1", "10.0.0.2", 40000, 4444, SYN))  # TCP
    a.ingest(_udp("10.0.0.3", "10.0.0.4", 40000, 4444))       # UDP, same port
    a.ingest(_udp("10.0.0.5", "10.0.0.6", 40000, 31337))      # UDP other port
    susp = [f for f in a.findings() if f.code == rules.SUSPICIOUS_PORT]
    by_port = {f.evidence["dst_port"]: f for f in susp}
    assert 4444 in by_port and 31337 in by_port
    assert by_port[4444].evidence["proto"] == ["TCP", "UDP"]
    assert by_port[31337].evidence["proto"] == ["UDP"]


def test_findings_sorted_by_descending_severity():
    a = Analyzer()
    # HIGH vertical scan
    for port in range(1000, 1000 + rules.DEFAULT_VERTICAL_THRESHOLD):
        a.ingest(_tcp("1.1.1.1", "2.2.2.2", 40000, port, SYN))
    # LOW cleartext (HTTP)
    a.ingest(_tcp("3.3.3.3", "4.4.4.4", 40000, 80, SYN | ACK))
    findings = a.findings()
    ranks = [rules.severity_rank(f.severity) for f in findings]
    assert ranks == sorted(ranks, reverse=True)
