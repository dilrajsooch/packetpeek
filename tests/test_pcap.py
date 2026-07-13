"""Tests for the raw libpcap reader (packetpeek.pcap)."""

from __future__ import annotations

import random
from io import BytesIO

import pytest

import conftest as h
from packetpeek.pcap import _MAGICS, PcapError, PcapReader


def _read_records(data: bytes):
    return list(PcapReader(BytesIO(data)))


# 1) All four magics parse to identical logical records; ns timestamps handled.
def test_all_magics_produce_identical_logical_records():
    frame = h.build_eth_ipv4_tcp(dst_port=9999, flags=h.SYN)

    logical_sets = []
    for magic in h.ALL_MAGICS:
        _, is_nanos = _MAGICS[magic]
        # Choose a fractional value that means exactly 0.5s in each time base
        # so the resulting float timestamp is identical across all magics.
        frac = 500_000_000 if is_nanos else 500_000
        data = h.build_global_header(magic) + h.build_record(
            1_600_000_000, frac, frame, magic=magic
        )
        records = _read_records(data)
        logical_sets.append(
            [(r.ts, r.caplen, r.origlen, r.data) for r in records]
        )

    first = logical_sets[0]
    assert first == [(1_600_000_000.5, len(frame), len(frame), frame)]
    for other in logical_sets[1:]:
        assert other == first


def test_nanosecond_fraction_scaled_correctly():
    frame = h.build_eth_ipv4_tcp()
    data = h.build_global_header(h.MAGIC_LE_NANO) + h.build_record(
        10, 250_000_000, frame, magic=h.MAGIC_LE_NANO
    )
    (record,) = _read_records(data)
    assert record.ts == pytest.approx(10.25)


# 2) Empty pcap (header only) -> zero records, clean iteration.
def test_empty_capture_yields_no_records():
    data = h.build_global_header(h.MAGIC_LE_MICRO)
    reader = PcapReader(BytesIO(data))
    assert list(reader) == []
    assert reader.truncated == 0
    assert reader.linktype == 1
    assert reader.linktype_name == "ETHERNET"


# 3) Truncated global header (<24 bytes) -> PcapError.
@pytest.mark.parametrize("size", [0, 1, 10, 23])
def test_truncated_global_header_raises(size):
    data = b"\x00" * size
    with pytest.raises(PcapError):
        PcapReader(BytesIO(data))


# 5) Unrecognised / pcapng magic -> PcapError.
def test_unrecognised_pcapng_magic_raises():
    import struct

    data = struct.pack("<I", h.MAGIC_PCAPNG) + b"\x00" * 20
    with pytest.raises(PcapError):
        PcapReader(BytesIO(data))


def test_arbitrary_bad_magic_raises():
    import struct

    data = struct.pack("<I", 0xDEADBEEF) + b"\x00" * 20
    with pytest.raises(PcapError):
        PcapReader(BytesIO(data))


# 4) Truncated FINAL record -> graceful stop, good prefix preserved, counted.
def test_truncated_final_record_header_stops_gracefully():
    good = h.build_eth_ipv4_tcp(dst_port=9999)
    data = (
        h.build_global_header(h.MAGIC_LE_MICRO)
        + h.build_record(1, 0, good)
        + h.build_record(2, 0, good)
        + b"\x00\x00\x00"  # partial (3-byte) final record header
    )
    reader = PcapReader(BytesIO(data))
    records = list(reader)
    assert len(records) == 2
    assert reader.truncated == 1


def test_truncated_final_record_data_stops_gracefully():
    good = h.build_eth_ipv4_tcp(dst_port=9999)
    # Record header claims caplen=200 but only 5 bytes of data follow.
    truncated_tail = h.build_record(3, 0, b"", caplen=200) + b"\x01\x02\x03\x04\x05"
    data = (
        h.build_global_header(h.MAGIC_LE_MICRO)
        + h.build_record(1, 0, good)
        + truncated_tail
    )
    reader = PcapReader(BytesIO(data))
    records = list(reader)
    assert len(records) == 1
    assert reader.truncated == 1


def test_implausible_caplen_stops_gracefully_not_raises():
    good = h.build_eth_ipv4_tcp(dst_port=9999)
    data = (
        h.build_global_header(h.MAGIC_LE_MICRO)
        + h.build_record(1, 0, good)
        + h.build_record(2, 0, b"", caplen=0xFFFFFFFF)
    )
    reader = PcapReader(BytesIO(data))
    records = list(reader)  # must not raise
    assert len(records) == 1
    assert reader.truncated == 1


# 6) Fuzzed random body -> never a raw traceback (only PcapError or clean stop).
def test_fuzzed_body_never_raises_uncontrolled():
    rng = random.Random(1337)
    header = h.build_global_header(h.MAGIC_LE_MICRO)
    for _ in range(300):
        body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
        reader = PcapReader(BytesIO(header + body))
        try:
            for _ in reader:
                pass
        except PcapError:
            pass  # acceptable
        except Exception as exc:  # noqa: BLE001 - this is the thing we forbid
            pytest.fail(f"unexpected exception from fuzzed body: {exc!r}")


def test_fuzzed_full_random_only_pcaperror():
    rng = random.Random(7)
    for _ in range(200):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        try:
            reader = PcapReader(BytesIO(blob))
            for _ in reader:
                pass
        except PcapError:
            pass
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"unexpected exception from fuzz: {exc!r}")
