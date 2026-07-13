"""Detection rule constants, thresholds and severity ordering.

All tunables live here so behaviour is transparent and overridable from the CLI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Tuple

# --- Severity model -------------------------------------------------------

#: Canonical severity names ordered from least to most severe.
SEVERITY_ORDER: Tuple[str, ...] = ("INFO", "LOW", "MEDIUM", "HIGH")

#: Numeric rank for a severity (higher == more severe). Used for sorting and
#: for the ``--fail-on`` threshold comparison.
SEVERITY_RANK: Dict[str, int] = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}


def severity_rank(severity: str) -> int:
    """Return the numeric rank for ``severity`` (unknown -> -1)."""
    return SEVERITY_RANK.get(severity.upper(), -1)


# --- Rule codes -----------------------------------------------------------

VERTICAL_SCAN = "VERTICAL_SCAN"
HORIZONTAL_SCAN = "HORIZONTAL_SCAN"
CLEARTEXT_PROTOCOL = "CLEARTEXT_PROTOCOL"
SUSPICIOUS_PORT = "SUSPICIOUS_PORT"
SYN_FLOOD = "SYN_FLOOD"


# --- Default thresholds ---------------------------------------------------

#: Distinct destination ports from one src->dst to flag a vertical scan.
DEFAULT_VERTICAL_THRESHOLD = 15

#: Distinct destination hosts from one src on one port to flag a horizontal scan.
DEFAULT_HORIZONTAL_THRESHOLD = 15

#: SYN packets from one src to one dst (without ACKs) to flag a SYN flood.
DEFAULT_SYN_FLOOD_THRESHOLD = 100


@dataclass
class RuleConfig:
    """Runtime-overridable thresholds for the detection engine."""

    vertical_threshold: int = DEFAULT_VERTICAL_THRESHOLD
    horizontal_threshold: int = DEFAULT_HORIZONTAL_THRESHOLD
    syn_flood_threshold: int = DEFAULT_SYN_FLOOD_THRESHOLD

    #: Number of sample ports/hosts to embed in evidence (deterministic).
    sample_size: int = field(default=8)


# --- Port catalogues ------------------------------------------------------

#: Cleartext protocols keyed by TCP port -> (protocol name, severity).
CLEARTEXT_PORTS: Dict[int, Tuple[str, str]] = {
    21: ("FTP", "MEDIUM"),
    23: ("Telnet", "MEDIUM"),
    80: ("HTTP", "LOW"),
    110: ("POP3", "LOW"),
    143: ("IMAP", "INFO"),
}

#: Known backdoor / C2 / abuse ports keyed by port -> descriptive label.
SUSPICIOUS_PORTS: Dict[int, str] = {
    1337: "leet/backdoor",
    4444: "Metasploit default",
    6667: "IRC (C2)",
    12345: "NetBus",
    31337: "Back Orifice",
}
