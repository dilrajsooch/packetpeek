"""Core data models shared across PacketPeek modules.

These dataclasses are intentionally small and immutable-ish value objects. They
carry no behaviour beyond simple helpers so they remain trivially serialisable
to JSON and easy to reason about.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class Packet:
    """A normalised network packet extracted from a capture record.

    Attributes:
        ts: Packet timestamp in seconds since the Unix epoch (float).
        src_ip: Source IPv4 address in dotted-quad form.
        dst_ip: Destination IPv4 address in dotted-quad form.
        proto: Transport protocol name, one of ``"TCP"`` or ``"UDP"``.
        src_port: Transport source port.
        dst_port: Transport destination port.
        tcp_flags: TCP flag bits (0 for UDP packets).
        length: Total captured length of the packet in bytes.
    """

    ts: float
    src_ip: str
    dst_ip: str
    proto: str
    src_port: int
    dst_port: int
    tcp_flags: int
    length: int

    # TCP flag bit masks (kept here so callers can interpret ``tcp_flags``).
    FIN: int = field(default=0x01, init=False, repr=False, compare=False)
    SYN: int = field(default=0x02, init=False, repr=False, compare=False)
    RST: int = field(default=0x04, init=False, repr=False, compare=False)
    PSH: int = field(default=0x08, init=False, repr=False, compare=False)
    ACK: int = field(default=0x10, init=False, repr=False, compare=False)
    URG: int = field(default=0x20, init=False, repr=False, compare=False)

    @property
    def is_syn(self) -> bool:
        """Return True for a bare SYN (SYN set, ACK not set)."""
        return bool(self.tcp_flags & 0x02) and not bool(self.tcp_flags & 0x10)

    @property
    def has_ack(self) -> bool:
        """Return True when the ACK flag is set."""
        return bool(self.tcp_flags & 0x10)


@dataclass
class Finding:
    """An explainable detection result produced by the analyzer.

    Attributes:
        code: Stable machine-readable rule identifier (e.g. ``VERTICAL_SCAN``).
        severity: One of ``INFO``, ``LOW``, ``MEDIUM``, ``HIGH``.
        title: Short human-readable headline.
        description: Longer explanation of what was observed and why it matters.
        evidence: Structured supporting data (JSON-serialisable).
    """

    code: str
    severity: str
    title: str
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain-dict representation suitable for JSON output."""
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
        }

    def evidence_summary(self, max_len: Optional[int] = 60) -> str:
        """Return a compact ``k=v`` summary of the evidence for table output."""
        parts = []
        for key, value in self.evidence.items():
            if isinstance(value, (list, tuple)):
                rendered = ",".join(str(v) for v in value)
            else:
                rendered = str(value)
            parts.append(f"{key}={rendered}")
        summary = " ".join(parts)
        if max_len is not None and len(summary) > max_len:
            summary = summary[: max_len - 1] + "…"
        return summary
