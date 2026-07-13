"""End-to-end CLI tests (packetpeek.cli.main), invoked in-process."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

import conftest as h

SAMPLE_PCAP = Path(__file__).resolve().parent.parent / "sample_data" / "sample.pcap"


def _http_low_capture():
    """A capture whose only finding is a LOW cleartext-HTTP flow."""
    frame = h.build_eth_ipv4_tcp(
        src_ip="10.0.0.5", dst_ip="10.0.0.6",
        src_port=40000, dst_port=80, flags=h.SYN | h.ACK,
    )
    return h.build_pcap([frame])


def _vertical_scan_capture():
    frames = [
        h.build_eth_ipv4_tcp(
            src_ip="10.0.0.66", dst_ip="10.0.0.10",
            src_port=40000 + i, dst_port=1000 + i, flags=h.SYN,
        )
        for i in range(20)
    ]
    return h.build_pcap(frames)


# 2) Empty pcap -> 0 packets, grade A/100, exit 0.
def test_empty_capture_cli(write_pcap):
    path = write_pcap(h.build_global_header(h.MAGIC_LE_MICRO))
    code, out, err = h.run_cli([path])
    assert code == 0
    assert "Packets parsed: 0" in out
    assert "Grade: A (100/100)" in out
    assert "No suspicious behaviour detected." in out


# 9) Non-Ethernet linktype via CLI -> 0 packets, exit 0.
def test_non_ethernet_linktype_cli(write_pcap):
    frames = [h.build_eth_ipv4_tcp(dst_port=9999) for _ in range(3)]
    path = write_pcap(h.build_pcap(frames, linktype=101))
    code, out, _ = h.run_cli([path])
    assert code == 0
    assert "Packets parsed: 0" in out
    assert "Skipped: 3" in out


# 3/5) Malformed captures via CLI -> exit 2.
def test_truncated_global_header_cli_exit2(write_pcap):
    path = write_pcap(b"\x00" * 10)
    code, _out, err = h.run_cli([path])
    assert code == 2
    assert "failed to parse pcap" in err


def test_pcapng_magic_cli_exit2(write_pcap):
    import struct

    path = write_pcap(struct.pack("<I", h.MAGIC_PCAPNG) + b"\x00" * 20)
    code, _out, err = h.run_cli([path])
    assert code == 2


# 4) Truncated final record via CLI -> good prefix analyzed, exit 0/1 (never 2).
def test_truncated_final_record_cli_exit_not_2(write_pcap):
    benign = h.build_eth_ipv4_tcp(dst_port=9999)
    data = (
        h.build_global_header(h.MAGIC_LE_MICRO)
        + h.build_record(1, 0, benign)
        + h.build_record(2, 0, benign)
        + b"\x00\x00\x00"  # partial final record header
    )
    path = write_pcap(data)
    code, out, _ = h.run_cli([path])
    assert code == 0  # benign traffic, no findings
    assert "Packets parsed: 2" in out
    assert "Truncated: 1" in out


def test_truncated_tail_still_reports_findings_exit1(write_pcap):
    data = bytearray(_vertical_scan_capture())
    data += b"\x00\x00\x00\x00\x00"  # truncated trailing record header
    path = write_pcap(bytes(data))
    code, out, _ = h.run_cli([path])
    assert code == 1  # HIGH vertical scan still fires
    assert "VERTICAL_SCAN" in out
    assert "Truncated: 1" in out


def test_truncated_count_in_json(write_pcap):
    benign = h.build_eth_ipv4_tcp(dst_port=9999)
    data = (
        h.build_global_header(h.MAGIC_LE_MICRO)
        + h.build_record(1, 0, benign)
        + b"\x00\x00"  # partial record header
    )
    path = write_pcap(data)
    code, out, _ = h.run_cli([path, "--json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["summary"]["truncated"] == 1
    assert payload["summary"]["packets_parsed"] == 1


# 6) Fuzzed body via CLI -> never a raw traceback; exit is well-defined.
def test_fuzzed_capture_cli_no_traceback(write_pcap):
    rng = random.Random(2024)
    header = h.build_global_header(h.MAGIC_LE_MICRO)
    for _ in range(50):
        body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 96)))
        path = write_pcap(header + body, name="fuzz.pcap")
        code, _out, _err = h.run_cli([path])
        assert code in (0, 1, 2)


# 19) --fail-on gating.
@pytest.mark.parametrize(
    "fail_on,expected",
    [("info", 1), ("low", 1), ("medium", 0), ("high", 0)],
)
def test_fail_on_gating_low_finding(write_pcap, fail_on, expected):
    path = write_pcap(_http_low_capture())
    code, out, _ = h.run_cli([path, "--fail-on", fail_on])
    assert "CLEARTEXT_PROTOCOL" in out
    assert code == expected


def test_fail_on_high_triggers_on_high_finding(write_pcap):
    path = write_pcap(_vertical_scan_capture())
    code, out, _ = h.run_cli([path, "--fail-on", "high"])
    assert code == 1
    assert "VERTICAL_SCAN" in out


# 19) --json shape is stable and sort_keys-ordered.
def test_json_shape_and_sort_keys(write_pcap):
    path = write_pcap(_http_low_capture())
    # Only a LOW finding is present; default --fail-on high -> clean exit 0.
    code, out, _ = h.run_cli([path, "--json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["tool"] == "packetpeek"
    assert payload["version"] == "0.1.0"
    summary = payload["summary"]
    for key in (
        "packets_parsed", "flows", "skipped", "truncated",
        "grade", "score", "severity_counts", "finding_count",
    ):
        assert key in summary
    assert isinstance(payload["findings"], list)
    # Output must already be sorted (sort_keys=True) and reproducible.
    assert out.rstrip("\n") == json.dumps(payload, indent=2, sort_keys=True)


# 19) --version.
def test_version_flag():
    code, out, _ = h.run_cli(["--version"])
    assert code == 0
    assert "packetpeek 0.1.0" in out


# 19) Missing / dir / nonexistent path -> exit 2.
def test_missing_capture_arg_exit2():
    code, _out, err = h.run_cli([])
    assert code == 2


def test_nonexistent_path_exit2():
    code, _out, err = h.run_cli(["/no/such/packetpeek_capture.pcap"])
    assert code == 2
    assert "not found" in err


def test_directory_path_exit2(tmp_path):
    code, _out, err = h.run_cli([str(tmp_path)])
    assert code == 2


# 20) Real sample pcap -> vertical scan HIGH + cleartext, exit 1 (default).
def test_sample_pcap_end_to_end():
    assert SAMPLE_PCAP.exists(), f"missing sample capture: {SAMPLE_PCAP}"
    code, out, _ = h.run_cli([str(SAMPLE_PCAP)])
    assert code == 1
    assert "VERTICAL_SCAN" in out
    assert "HIGH" in out
    assert "CLEARTEXT_PROTOCOL" in out


def test_sample_pcap_json():
    code, out, _ = h.run_cli([str(SAMPLE_PCAP), "--json"])
    assert code == 1
    payload = json.loads(out)
    codes = {f["code"] for f in payload["findings"]}
    assert "VERTICAL_SCAN" in codes
    assert payload["summary"]["truncated"] == 0
