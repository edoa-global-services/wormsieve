"""Finding, skipped item and report types."""

import enum
from collections.abc import Iterable
from dataclasses import dataclass, field


class Confidence(enum.StrEnum):
    IOC = "ioc"
    BEHAVIOR = "behavior"
    HEURISTIC = "heuristic"


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    rule_id: str
    confidence: Confidence
    message: str
    evidence: str = ""


@dataclass(frozen=True, order=True)
class Skipped:
    """Something that was NOT analysed. Always shown to the user."""

    path: str
    reason: str


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)

    def extend(self, findings: Iterable[Finding]) -> None:
        self.findings.extend(findings)

    def skip(self, path: str, reason: str) -> None:
        self.skipped.append(Skipped(path, reason))

    def normalized(self) -> "Report":
        """Deduplicated and sorted, so that two identical scans give identical output."""
        return Report(sorted(set(self.findings)), sorted(set(self.skipped)))
