"""Turn a list of findings into a 0-100 health score and a letter grade."""

from __future__ import annotations

from typing import Iterable

from .models import Finding, Severity

PENALTY = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
}


def score(findings: Iterable[Finding]) -> int:
    total = sum(PENALTY[f.severity] for f in findings)
    return max(0, 100 - total)


def grade(value: int) -> str:
    if value >= 90:
        return "A"
    if value >= 80:
        return "B"
    if value >= 70:
        return "C"
    if value >= 50:
        return "D"
    return "F"


def counts(findings: Iterable[Finding]) -> dict[str, int]:
    result = {s.name: 0 for s in sorted(Severity, reverse=True)}
    for f in findings:
        result[f.severity.name] += 1
    return result
