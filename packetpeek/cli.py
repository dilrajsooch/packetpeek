"""Command-line interface for PacketPeek.

Parses a capture file, runs the detection engine, and renders either a human
readable summary + findings table or structured JSON. The process exit code
reflects whether any finding meets the ``--fail-on`` severity threshold.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Iterator, List, Optional, Sequence, Tuple

from packetpeek import __version__, rules
from packetpeek.analyze import Analyzer
from packetpeek.decode import (
    ETHERTYPE_IPV4,
    IPPROTO_TCP,
    IPPROTO_UDP,
    decode_ethernet,
    decode_ipv4,
    decode_tcp,
    decode_udp,
)
from packetpeek.grade import grade_findings
from packetpeek.models import Finding, Packet
from packetpeek.pcap import PcapError, PcapReader

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _iter_packets(reader: PcapReader) -> Tuple[List[Packet], int, int]:
    """Decode records from ``reader`` into :class:`Packet` objects.

    Returns:
        A tuple of ``(packets, skipped, truncated)`` where ``skipped`` counts
        records that could not be decoded into an IPv4 TCP/UDP packet
        (non-Ethernet link types, non-IPv4 ethertypes, other protocols, or
        undersized headers), and ``truncated`` counts trailing record(s) lost
        to a truncated capture (surfaced from :attr:`PcapReader.truncated`).
    """
    packets: List[Packet] = []
    skipped = 0

    # Only Ethernet II (linktype 1) is decoded; everything else is skipped.
    ethernet_capture = reader.linktype == 1

    for record in reader:
        if not ethernet_capture:
            skipped += 1
            continue

        frame = decode_ethernet(record.data)
        if frame is None or frame.ethertype != ETHERTYPE_IPV4:
            skipped += 1
            continue

        ip = decode_ipv4(frame.payload)
        if ip is None:
            skipped += 1
            continue

        if ip.protocol == IPPROTO_TCP:
            tcp = decode_tcp(ip.payload)
            if tcp is None:
                skipped += 1
                continue
            packets.append(
                Packet(
                    ts=record.ts,
                    src_ip=ip.src_ip,
                    dst_ip=ip.dst_ip,
                    proto="TCP",
                    src_port=tcp.src_port,
                    dst_port=tcp.dst_port,
                    tcp_flags=tcp.flags,
                    length=record.origlen,
                )
            )
        elif ip.protocol == IPPROTO_UDP:
            udp = decode_udp(ip.payload)
            if udp is None:
                skipped += 1
                continue
            packets.append(
                Packet(
                    ts=record.ts,
                    src_ip=ip.src_ip,
                    dst_ip=ip.dst_ip,
                    proto="UDP",
                    src_port=udp.src_port,
                    dst_port=udp.dst_port,
                    tcp_flags=0,
                    length=record.origlen,
                )
            )
        else:
            skipped += 1

    return packets, skipped, reader.truncated


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser for the CLI."""
    parser = argparse.ArgumentParser(
        prog="packetpeek",
        description="Offline PCAP triage analyzer (stdlib-only, zero network).",
    )
    parser.add_argument(
        "capture",
        nargs="?",
        help="path to a libpcap .pcap capture file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit structured JSON instead of the text report",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.lower() for s in rules.SEVERITY_ORDER],
        default="high",
        help="minimum finding severity that causes a non-zero exit (default: high)",
    )
    parser.add_argument(
        "--vertical-threshold",
        type=int,
        default=rules.DEFAULT_VERTICAL_THRESHOLD,
        metavar="N",
        help="distinct ports for a vertical scan (default: %(default)s)",
    )
    parser.add_argument(
        "--horizontal-threshold",
        type=int,
        default=rules.DEFAULT_HORIZONTAL_THRESHOLD,
        metavar="M",
        help="distinct hosts for a horizontal scan (default: %(default)s)",
    )
    parser.add_argument(
        "--syn-flood-threshold",
        type=int,
        default=rules.DEFAULT_SYN_FLOOD_THRESHOLD,
        metavar="K",
        help="SYN packets for a SYN flood (default: %(default)s)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"packetpeek {__version__}",
    )
    return parser


def _render_text(
    capture: str,
    packet_count: int,
    flow_count: int,
    skipped: int,
    truncated: int,
    findings: Sequence[Finding],
    grade,
) -> str:
    """Render the human-readable summary + findings table."""
    lines: List[str] = []
    lines.append(f"PacketPeek {__version__} — {capture}")
    lines.append("=" * 60)
    lines.append(
        f"Packets parsed: {packet_count}    Flows: {flow_count}    "
        f"Skipped: {skipped}    Truncated: {truncated}"
    )
    if truncated:
        lines.append(
            f"warning: capture appears truncated; {truncated} trailing "
            f"record(s) were dropped."
        )
    lines.append(f"Grade: {grade.letter} ({grade.score}/100)")
    counts = "  ".join(
        f"{name}:{grade.counts.get(name, 0)}" for name in reversed(rules.SEVERITY_ORDER)
    )
    lines.append(f"Findings: {len(findings)}  [{counts}]")
    lines.append("")

    if not findings:
        lines.append("No suspicious behaviour detected.")
        return "\n".join(lines)

    header = f"{'CODE':<20} {'SEVERITY':<8} {'TITLE':<28} EVIDENCE"
    lines.append(header)
    lines.append("-" * len(header))
    for finding in findings:
        lines.append(
            f"{finding.code:<20} {finding.severity:<8} "
            f"{finding.title[:28]:<28} {finding.evidence_summary()}"
        )
    return "\n".join(lines)


def _render_json(
    capture: str,
    packet_count: int,
    flow_count: int,
    skipped: int,
    truncated: int,
    findings: Sequence[Finding],
    grade,
) -> str:
    """Render the structured JSON report."""
    payload = {
        "tool": "packetpeek",
        "version": __version__,
        "capture": capture,
        "summary": {
            "packets_parsed": packet_count,
            "flows": flow_count,
            "skipped": skipped,
            "truncated": truncated,
            "grade": grade.letter,
            "score": grade.score,
            "severity_counts": grade.counts,
            "finding_count": len(findings),
        },
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point.

    Args:
        argv: Optional argument vector (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code: 0 (clean), 1 (findings at/above threshold),
        2 (usage or parse error).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.capture:
        parser.error("a capture file path is required")
        return EXIT_USAGE  # pragma: no cover - parser.error exits

    config = rules.RuleConfig(
        vertical_threshold=args.vertical_threshold,
        horizontal_threshold=args.horizontal_threshold,
        syn_flood_threshold=args.syn_flood_threshold,
    )

    try:
        with open(args.capture, "rb") as stream:
            reader = PcapReader(stream)
            packets, skipped, truncated = _iter_packets(reader)
    except FileNotFoundError:
        print(f"error: capture file not found: {args.capture}", file=sys.stderr)
        return EXIT_USAGE
    except IsADirectoryError:
        print(f"error: not a file: {args.capture}", file=sys.stderr)
        return EXIT_USAGE
    except PcapError as exc:
        print(f"error: failed to parse pcap: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:  # pragma: no cover - defensive
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    analyzer = Analyzer(config)
    findings = analyzer.analyze(packets)
    grade = grade_findings(findings)

    if args.json:
        report = _render_json(
            args.capture,
            analyzer.packet_count,
            analyzer.flow_count,
            skipped,
            truncated,
            findings,
            grade,
        )
    else:
        report = _render_text(
            args.capture,
            analyzer.packet_count,
            analyzer.flow_count,
            skipped,
            truncated,
            findings,
            grade,
        )
    print(report)

    fail_rank = rules.severity_rank(args.fail_on)
    triggered = any(rules.severity_rank(f.severity) >= fail_rank for f in findings)
    return EXIT_FINDINGS if triggered else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
