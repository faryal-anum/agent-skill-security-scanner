"""Core data models for the agent skill security scanner."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]

    @property
    def weight(self) -> int:
        return {"info": 1, "low": 3, "medium": 8, "high": 15, "critical": 25}[self.value]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            raise ValueError(
                f"Unknown severity {value!r}; expected one of "
                + ", ".join(s.value for s in cls)
            ) from exc


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: Severity
    title: str
    path: str
    line: int
    evidence: str
    remediation: str
    column: int = 1

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class FileReport:
    path: str
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int]:
        result = {s.value: 0 for s in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    @property
    def category_counts(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for finding in self.findings:
            result[finding.category] = result.get(finding.category, 0) + 1
        return dict(sorted(result.items()))

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts,
            "category_counts": self.category_counts,
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanReport:
    files: list[FileReport] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        return [f for file in self.files for f in file.findings]

    @property
    def score(self) -> int:
        if not self.files:
            return 100
        return round(sum(f.score for f in self.files) / len(self.files))

    @property
    def grade(self) -> str:
        return grade_for_score(self.score)

    @property
    def counts(self) -> dict[str, int]:
        result = {s.value: 0 for s in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    @property
    def category_counts(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for finding in self.findings:
            result[finding.category] = result.get(finding.category, 0) + 1
        return dict(sorted(result.items()))

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict:
        return {
            "tool": "agent-skill-security-scanner",
            "version": "1.0.0",
            "score": self.score,
            "grade": self.grade,
            "files_scanned": len(self.files),
            "total_findings": len(self.findings),
            "counts": self.counts,
            "category_counts": self.category_counts,
            "files": [f.to_dict() for f in self.files],
        }


def grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
