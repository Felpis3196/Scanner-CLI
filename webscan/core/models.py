"""Shared data models for scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Finding:
    """A normalized security finding returned by scanner modules."""

    module: str
    title: str
    severity: str
    description: str
    evidence: str | None = None
    recommendation: str | None = None
    url: str | None = None
    status_code: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return {key: value for key, value in data.items() if value not in (None, {}, [])}


@dataclass(frozen=True)
class ScanError:
    """Non-fatal module error captured in scan output."""

    module: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    """Complete result returned by CLI and API."""

    target: str
    modules: list[str]
    findings_by_module: dict[str, list[Finding]]
    errors: list[ScanError] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None

    @property
    def findings(self) -> list[Finding]:
        all_findings: list[Finding] = []
        for findings in self.findings_by_module.values():
            all_findings.extend(findings)
        return all_findings

    @property
    def summary(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in self.findings:
            severity = finding.severity.lower()
            counts[severity] = counts.get(severity, 0) + 1
        counts["total"] = len(self.findings)
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "modules": self.modules,
            "summary": self.summary,
            "findings_by_module": {
                module: [finding.to_dict() for finding in findings]
                for module, findings in self.findings_by_module.items()
            },
            "errors": [error.to_dict() for error in self.errors],
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }
