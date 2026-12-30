"""Publication anomalies visible in registry metadata.

No cryptographic verification is done here: the presence of an attestation is read, not proven. For
registry signatures, run `npm audit signatures`. A valid provenance does not prove a package is safe.
"""

import datetime as dt
from collections.abc import Iterable, Mapping
from typing import Any

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.parsing import as_dict, as_str
from wormsieve.core.redact import evidence
from wormsieve.guard import semver
from wormsieve.guard.registry import published_at


def _has_attestation(manifest: Any) -> bool:
    return bool(as_dict(as_dict(manifest).get("dist")).get("attestations"))


def _publisher(manifest: Any) -> str:
    return as_str(as_dict(as_dict(manifest).get("_npmUser")).get("name"))


def _maintainers(manifest: Any) -> set[str]:
    entries = as_dict(manifest).get("maintainers")
    return {as_str(as_dict(m).get("name")) for m in entries} if isinstance(entries, list) else set()


def analyze(name: str, version: str, packument: Any, git_tags: Iterable[str] | None = None) -> list[Finding]:
    """Compare `version` with the ten releases published before it."""
    versions = as_dict(as_dict(packument).get("versions"))
    moment = published_at(packument, version)
    if version not in versions or moment is None:
        return []
    earlier = sorted(
        ((when, v) for v in versions if (when := published_at(packument, v)) and when < moment), reverse=True
    )[:10]
    where = evidence(f"{name}@{version}")
    findings: list[Finding] = []
    current = versions[version]

    def add(rule: str, confidence: Confidence, message: str, detail: str = "") -> None:
        findings.append(Finding(where, rule, confidence, message, evidence(detail)))

    previous = [versions[v] for _, v in earlier]
    if (
        previous
        and not _has_attestation(current)
        and sum(map(_has_attestation, previous)) * 2 > len(previous)
    ):
        add(
            "WS-PRV-002",
            Confidence.BEHAVIOR,
            "Provenance absente alors que les versions précédentes en avaient",
        )
    known = {p for p in map(_publisher, previous) if p}
    if known and _publisher(current) and _publisher(current) not in known:
        add(
            "WS-PRV-001",
            Confidence.HEURISTIC,
            "Publié par un compte jamais vu sur les versions précédentes",
            _publisher(current),
        )
    if previous and _maintainers(current) - _maintainers(previous[0]):
        add(
            "WS-PRV-001",
            Confidence.HEURISTIC,
            "Nouveau mainteneur",
            ", ".join(sorted(_maintainers(current) - _maintainers(previous[0]))),
        )
    if git_tags is not None and semver.parse(version):
        tags = set(git_tags)
        if not {version, f"v{version}", f"{name}@{version}"} & tags:
            add("WS-PRV-001", Confidence.HEURISTIC, "Version sans tag git correspondant")
    return findings


def bursts(
    packuments: Mapping[str, Any], *, minimum: int = 5, window: dt.timedelta = dt.timedelta(hours=1)
) -> list[Finding]:
    """One account releasing many different packages in a short time."""
    releases: dict[str, list[tuple[dt.datetime, str]]] = {}
    for name, packument in packuments.items():
        for version, manifest in as_dict(as_dict(packument).get("versions")).items():
            moment, who = published_at(packument, version), _publisher(manifest)
            if moment and who:
                releases.setdefault(who, []).append((moment, name))
    findings = []
    for who, items in sorted(releases.items()):
        items.sort()
        start = 0
        for end in range(len(items)):
            while items[end][0] - items[start][0] > window:
                start += 1
            names = {name for _, name in items[start : end + 1]}
            if len(names) >= minimum:
                findings.append(
                    Finding(
                        evidence(who),
                        "WS-PRV-001",
                        Confidence.HEURISTIC,
                        f"Publications en rafale sur au moins {minimum} paquets",
                        evidence(f"{items[start][0]:%Y-%m-%d %H:%M} : {', '.join(sorted(names))}"),
                    )
                )
                break
    return findings
