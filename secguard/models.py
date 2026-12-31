from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    def downgrade(self) -> "Severity":
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        return order[min(order.index(self) + 1, len(order) - 1)]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls(value.strip().lower())


_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SEVERITY_LABELS = {
    Severity.CRITICAL: "严重",
    Severity.HIGH: "高危",
    Severity.MEDIUM: "中危",
    Severity.LOW: "低危",
    Severity.INFO: "提示",
}

_PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 5,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    message: str
    remediation: str = ""
    path: str | None = None
    line: int | None = None
    evidence: str = ""

    @property
    def location(self) -> str:
        if self.path and self.line:
            return f"{self.path}:{self.line}"
        if self.path:
            return self.path
        return "-"

    @property
    def sort_key(self) -> tuple:
        return (-self.severity.rank, self.category, self.path or "", self.line or 0, self.rule_id)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["location"] = self.location
        return data


@dataclass
class AuditReport:
    target: str
    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    checks_run: list[str] = field(default_factory=list)
    duration_ms: int = 0
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    )

    @property
    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key)

    @property
    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def score(self) -> int:
        """0-100 的安全评分：按严重程度加权后指数衰减，发现越多扣分越重但不会一刀切归零。"""
        penalty = sum(_PENALTY[f.severity] for f in self.findings)
        return round(100 * (0.985 ** penalty))

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "score": self.score,
            "counts": self.counts,
            "scanned_files": self.scanned_files,
            "checks_run": self.checks_run,
            "duration_ms": self.duration_ms,
            "findings": [f.to_dict() for f in self.sorted_findings],
        }
