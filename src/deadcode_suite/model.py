"""Stable report primitives shared by all analyzers."""
from dataclasses import asdict, dataclass
from typing import Literal

Severity = Literal["info", "low", "medium", "high"]
SEVERITIES = ("info", "low", "medium", "high")


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    severity: Severity
    path: str
    line: int
    message: str
    recommendation: str
    confidence: Literal["high", "medium", "low"] = "high"


@dataclass(frozen=True)
class ScanError:
    path: str
    message: str


@dataclass(frozen=True)
class Report:
    checks: tuple[str, ...]
    files_analyzed: int
    findings: tuple[Finding, ...]
    errors: tuple[ScanError, ...]

    @property
    def complete(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "checks": list(self.checks),
            "files_analyzed": self.files_analyzed,
            "complete": self.complete,
            "findings": [asdict(item) for item in self.findings],
            "errors": [asdict(item) for item in self.errors],
            "summary": {
                level: sum(item.severity == level for item in self.findings)
                for level in SEVERITIES
            },
        }
