"""Core data types shared by checks, scoring and reports."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Unknown severity {value!r}. Choose one of: {valid}") from exc


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: Severity
    resource: str
    title: str
    detail: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "severity": self.severity.name,
            "resource": self.resource,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
        }
