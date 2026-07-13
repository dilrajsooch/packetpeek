"""Tests for scoring / grading math (packetpeek.grade)."""

from __future__ import annotations

import pytest

from packetpeek.grade import _letter_for, grade_findings
from packetpeek.models import Finding


def _finding(severity):
    return Finding(
        code="X", severity=severity, title="t", description="d", evidence={}
    )


# 18) Grade math: penalties, clamps, letter boundaries.
def test_empty_findings_is_perfect_score():
    grade = grade_findings([])
    assert grade.score == 100
    assert grade.letter == "A"
    assert grade.counts == {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0}


@pytest.mark.parametrize(
    "severity,expected_score",
    [("HIGH", 70), ("MEDIUM", 85), ("LOW", 94), ("INFO", 98)],
)
def test_single_finding_penalty(severity, expected_score):
    grade = grade_findings([_finding(severity)])
    assert grade.score == expected_score


def test_penalties_accumulate_and_count():
    findings = [_finding("HIGH"), _finding("MEDIUM"), _finding("LOW"), _finding("INFO")]
    grade = grade_findings(findings)
    # 100 - 30 - 15 - 6 - 2 = 47
    assert grade.score == 47
    assert grade.letter == "F"
    assert grade.counts == {"HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 1}


def test_score_clamped_to_zero():
    findings = [_finding("HIGH") for _ in range(10)]  # 300 points of penalty
    grade = grade_findings(findings)
    assert grade.score == 0
    assert grade.letter == "F"
    assert grade.counts["HIGH"] == 10


@pytest.mark.parametrize(
    "score,letter",
    [
        (100, "A"), (90, "A"),
        (89, "B"), (80, "B"),
        (79, "C"), (70, "C"),
        (69, "D"), (60, "D"),
        (59, "F"), (0, "F"),
    ],
)
def test_letter_boundaries(score, letter):
    assert _letter_for(score) == letter
