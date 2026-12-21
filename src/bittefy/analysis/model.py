"""Static analysis results: the behaviour axis of a verdict (spec §4, §5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    file: str
    line: int
    evidence: str  # what was seen, e.g. the offending source line, trimmed


@dataclass(frozen=True)
class AnalysisReport:
    """``status`` is ``CLEAN``, ``FLAGGED(n)``, or ``NO_CODE`` when there was nothing to scan."""

    findings: tuple[Finding, ...]
    files_scanned: int
    parse_errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def status(self) -> str:
        if self.findings:
            return f"FLAGGED({len(self.findings)})"
        return "CLEAN" if self.files_scanned else "NO_CODE"

    @property
    def flagged(self) -> bool:
        return bool(self.findings)

    def by_rule(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.findings:
            out.setdefault(f.rule_id, []).append(f)
        return out
