"""Convert a list of findings into a numeric score and letter grade.

The score starts at 100 and is reduced by a per-severity penalty for every
finding. The result is clamped to ``0..100`` and mapped to a letter grade,
giving analysts an at-a-glance sense of how alarming a capture is.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List

from packetpeek import rules
from packetpeek.models import Finding

#: Points deducted per finding, keyed by severity.
_PENALTIES = {
    "HIGH": 30,
    "MEDIUM": 15,
    "LOW": 6,
    "INFO": 2,
}


@dataclass
class Grade:
    """A scored assessment of a capture.

    Attributes:
        score: Integer 0-100 (higher is safer).
        letter: Letter grade ``A``-``F``.
        counts: Mapping of severity name -> number of findings.
    """

    score: int
    letter: str
    counts: dict


def _letter_for(score: int) -> str:
    """Map a 0-100 score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def grade_findings(findings: Iterable[Finding]) -> Grade:
    """Compute a :class:`Grade` from ``findings``.

    Args:
        findings: The findings produced by the analyzer.

    Returns:
        A :class:`Grade` with numeric score, letter and per-severity counts.
    """
    findings_list: List[Finding] = list(findings)
    counts = {name: 0 for name in rules.SEVERITY_ORDER}
    score = 100
    for finding in findings_list:
        severity = finding.severity.upper()
        counts[severity] = counts.get(severity, 0) + 1
        score -= _PENALTIES.get(severity, 0)

    score = max(0, min(100, score))
    return Grade(score=score, letter=_letter_for(score), counts=counts)
