"""Core data models for agent-fence."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity with total ordering (LOW < MEDIUM < HIGH < CRITICAL)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def sarif_score(self) -> str:
        scores = {
            Severity.LOW: "3.0",
            Severity.MEDIUM: "5.5",
            Severity.HIGH: "7.8",
            Severity.CRITICAL: "9.5",
        }
        return scores[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


@dataclass(frozen=True)
class Rule:
    """Metadata describing a security detection rule."""

    rule_id: str
    title: str
    severity: Severity
    cwe: str
    description: str
    remediation: str
    tags: tuple[str, ...] = ()
    precision: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "cwe": self.cwe,
            "description": self.description,
            "remediation": self.remediation,
            "tags": list(self.tags),
            "precision": self.precision,
        }


@dataclass(frozen=True)
class Finding:
    """A single security finding emitted during a scan."""

    rule_id: str
    title: str
    severity: Severity
    cwe: str
    file_path: str
    line: int
    column: int
    message: str
    snippet: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "cwe": self.cwe,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    """Aggregated result of scanning a target path."""

    target: str
    files_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def counts_by_severity(self) -> dict[str, int]:
        counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
        }
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_scanned_count": len(self.files_scanned),
            "findings_count": len(self.findings),
            "summary": self.counts_by_severity(),
            "duration_ms": round(self.duration_ms, 2),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
