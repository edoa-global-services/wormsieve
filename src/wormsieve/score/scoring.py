"""Risk score from 0 to 100 per package and per repository. It ranks; it is not a probability."""

import re
from collections.abc import Iterable
from dataclasses import dataclass

from wormsieve.core.models import Confidence, Finding

_WEIGHTS = {Confidence.IOC: 95, Confidence.BEHAVIOR: 40, Confidence.HEURISTIC: 8}
_HEURISTIC_CEILING = 40
# Known to use install scripts or native code. Lowers weak signals only, never a known indicator.
KNOWN_LEGITIMATE = frozenset({"esbuild", "sharp", "node-gyp", "puppeteer"})
_INSTALLED = re.compile(r"node_modules/((?:@[^/]+/)?[^/!]+)(?!.*node_modules/)")


@dataclass(frozen=True)
class Score:
    target: str
    value: int
    confidence: Confidence
    evidence: tuple[str, ...]


def package_of(finding: Finding) -> str:
    match = _INSTALLED.search(finding.path)
    return match.group(1) if match else "(projet)"


def _combine(target: str, findings: list[Finding]) -> Score:
    # One rule counts once: many files of the same package must not inflate the score.
    best: dict[str, Finding] = {}
    for finding in sorted(findings):
        current = best.get(finding.rule_id)
        if current is None or _WEIGHTS[finding.confidence] > _WEIGHTS[current.confidence]:
            best[finding.rule_id] = finding
    remaining = 1.0
    for finding in best.values():
        weight = _WEIGHTS[finding.confidence]
        if target in KNOWN_LEGITIMATE and finding.confidence != Confidence.IOC:
            weight //= 2
        remaining *= 1 - weight / 100
    value = round(100 * (1 - remaining))
    strongest = max((f.confidence for f in best.values()), key=_WEIGHTS.__getitem__)
    if strongest == Confidence.HEURISTIC:
        value = min(value, _HEURISTIC_CEILING)
    lines = sorted(f"{f.rule_id} {f.message} [{f.path}]" for f in best.values())
    return Score(target, value, strongest, tuple(lines))


def score(findings: Iterable[Finding]) -> tuple[Score, list[Score]]:
    """The repository score (its worst package) and the package scores, highest first."""
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(package_of(finding), []).append(finding)
    packages = sorted((_combine(n, g) for n, g in groups.items()), key=lambda s: (-s.value, s.target))
    if not packages:
        return Score("(dépôt)", 0, Confidence.HEURISTIC, ()), []
    top = packages[0]
    return Score("(dépôt)", top.value, top.confidence, top.evidence), packages
