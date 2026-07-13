"""Detection engine: turn a stream of :class:`Packet` objects into findings.

The analyzer is fully deterministic. It aggregates per-source behaviour in a
single pass, then emits explainable :class:`Finding` objects. Each finding is
emitted at most once per distinct ``(rule, src, dst[, port])`` tuple, and the
final list is sorted by descending severity then rule code for stable output.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List, Set, Tuple

from packetpeek import rules
from packetpeek.models import Finding, Packet


class Analyzer:
    """Consume packets and produce a sorted list of :class:`Finding` objects."""

    def __init__(self, config: rules.RuleConfig | None = None) -> None:
        """Create an analyzer.

        Args:
            config: Threshold configuration. Defaults to :class:`RuleConfig`.
        """
        self.config = config or rules.RuleConfig()

        # Aggregation state ------------------------------------------------
        # src -> dst -> set of dst_ports seen with a bare SYN
        self._vscan: Dict[str, Dict[str, Set[int]]] = defaultdict(
            lambda: defaultdict(set)
        )
        # src -> dst_port -> set of dst_ips seen with a bare SYN
        self._hscan: Dict[str, Dict[int, Set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        # src -> dst -> count of bare SYN packets
        self._syn_counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: defaultdict(int)
        )
        # src -> dst -> count of ACK packets (to discount established sessions)
        self._ack_counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: defaultdict(int)
        )
        # cleartext port -> set of (src, dst) flows
        self._cleartext: Dict[int, Set[Tuple[str, str]]] = defaultdict(set)
        # suspicious port -> set of (src, dst, proto) flows
        self._suspicious: Dict[int, Set[Tuple[str, str, str]]] = defaultdict(set)

        self._packet_count = 0
        self._flows: Set[Tuple[str, str, int, int, str]] = set()

    @property
    def packet_count(self) -> int:
        """Number of packets ingested by :meth:`ingest`."""
        return self._packet_count

    @property
    def flow_count(self) -> int:
        """Number of distinct 5-tuple flows observed."""
        return len(self._flows)

    def ingest(self, packet: Packet) -> None:
        """Fold a single packet into the aggregation state."""
        self._packet_count += 1
        self._flows.add(
            (packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port, packet.proto)
        )

        if packet.proto == "TCP":
            if packet.is_syn:
                self._vscan[packet.src_ip][packet.dst_ip].add(packet.dst_port)
                self._hscan[packet.src_ip][packet.dst_port].add(packet.dst_ip)
                self._syn_counts[packet.src_ip][packet.dst_ip] += 1
            if packet.has_ack:
                self._ack_counts[packet.src_ip][packet.dst_ip] += 1

            if packet.dst_port in rules.CLEARTEXT_PORTS:
                self._cleartext[packet.dst_port].add((packet.src_ip, packet.dst_ip))

        if packet.dst_port in rules.SUSPICIOUS_PORTS:
            self._suspicious[packet.dst_port].add(
                (packet.src_ip, packet.dst_ip, packet.proto)
            )

    def analyze(self, packets: Iterable[Packet]) -> List[Finding]:
        """Ingest ``packets`` then return the sorted findings list."""
        for packet in packets:
            self.ingest(packet)
        return self.findings()

    def findings(self) -> List[Finding]:
        """Evaluate all rules against accumulated state and sort the results."""
        findings: List[Finding] = []
        findings.extend(self._vertical_scans())
        findings.extend(self._horizontal_scans())
        findings.extend(self._syn_floods())
        findings.extend(self._cleartext_findings())
        findings.extend(self._suspicious_findings())
        return self._sort(findings)

    # --- individual rules -------------------------------------------------

    def _vertical_scans(self) -> List[Finding]:
        out: List[Finding] = []
        threshold = self.config.vertical_threshold
        for src, dsts in self._vscan.items():
            for dst, ports in dsts.items():
                if len(ports) >= threshold:
                    sample = sorted(ports)[: self.config.sample_size]
                    out.append(
                        Finding(
                            code=rules.VERTICAL_SCAN,
                            severity="HIGH",
                            title="Vertical port scan",
                            description=(
                                f"{src} sent SYN probes to {len(ports)} distinct "
                                f"ports on {dst} (threshold {threshold})."
                            ),
                            evidence={
                                "src": src,
                                "dst": dst,
                                "port_count": len(ports),
                                "sample_ports": sample,
                            },
                        )
                    )
        return out

    def _horizontal_scans(self) -> List[Finding]:
        out: List[Finding] = []
        threshold = self.config.horizontal_threshold
        for src, ports in self._hscan.items():
            for port, dsts in ports.items():
                if len(dsts) >= threshold:
                    sample = sorted(dsts)[: self.config.sample_size]
                    out.append(
                        Finding(
                            code=rules.HORIZONTAL_SCAN,
                            severity="HIGH",
                            title="Horizontal port scan",
                            description=(
                                f"{src} sent SYN probes on port {port} to "
                                f"{len(dsts)} distinct hosts (threshold "
                                f"{threshold})."
                            ),
                            evidence={
                                "src": src,
                                "dst_port": port,
                                "host_count": len(dsts),
                                "sample_hosts": sample,
                            },
                        )
                    )
        return out

    def _syn_floods(self) -> List[Finding]:
        out: List[Finding] = []
        threshold = self.config.syn_flood_threshold
        for src, dsts in self._syn_counts.items():
            for dst, syn_count in dsts.items():
                acks = self._ack_counts.get(src, {}).get(dst, 0)
                if syn_count >= threshold and acks == 0:
                    out.append(
                        Finding(
                            code=rules.SYN_FLOOD,
                            severity="MEDIUM",
                            title="Possible SYN flood",
                            description=(
                                f"{src} sent {syn_count} SYN packets to {dst} "
                                f"with no observed ACKs (threshold {threshold})."
                            ),
                            evidence={
                                "src": src,
                                "dst": dst,
                                "syn_count": syn_count,
                                "ack_count": acks,
                            },
                        )
                    )
        return out

    def _cleartext_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for port, flows in self._cleartext.items():
            name, severity = rules.CLEARTEXT_PORTS[port]
            out.append(
                Finding(
                    code=rules.CLEARTEXT_PROTOCOL,
                    severity=severity,
                    title=f"Cleartext protocol ({name})",
                    description=(
                        f"{len(flows)} flow(s) used cleartext {name} on port "
                        f"{port}; credentials/data may be exposed."
                    ),
                    evidence={
                        "protocol": name,
                        "dst_port": port,
                        "flow_count": len(flows),
                    },
                )
            )
        return out

    def _suspicious_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for port, flows in self._suspicious.items():
            label = rules.SUSPICIOUS_PORTS[port]
            protos = sorted({proto for _, _, proto in flows})
            out.append(
                Finding(
                    code=rules.SUSPICIOUS_PORT,
                    severity="HIGH",
                    title=f"Suspicious port {port} ({label})",
                    description=(
                        f"{len(flows)} flow(s) targeted port {port} commonly "
                        f"associated with {label}."
                    ),
                    evidence={
                        "dst_port": port,
                        "label": label,
                        "proto": protos,
                        "flow_count": len(flows),
                    },
                )
            )
        return out

    @staticmethod
    def _sort(findings: List[Finding]) -> List[Finding]:
        """Sort by descending severity, then by code for stable ordering."""
        return sorted(
            findings,
            key=lambda f: (-rules.severity_rank(f.severity), f.code, str(f.evidence)),
        )
