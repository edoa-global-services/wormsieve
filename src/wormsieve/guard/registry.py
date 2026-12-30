"""Decide whether a registry version may be installed."""

import datetime as dt
import hashlib
import urllib.request
from collections.abc import Callable
from typing import Any

from wormsieve.core.archive import ArchiveError, read_tgz
from wormsieve.core.models import Confidence, Finding
from wormsieve.core.parsing import ParseError, as_dict, as_str, load_json
from wormsieve.core.redact import evidence
from wormsieve.detect import lifecycle
from wormsieve.guard.policy import Policy
from wormsieve.intel.feed import Feed

NPM_REGISTRY = "https://registry.npmjs.org"
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")  # `prepare` does not run for registry packages
Fetch = Callable[[str], bytes]


def https_fetch(url: str, limit: int = 200 * 1024 * 1024) -> bytes:
    if not url.startswith("https://"):
        raise OSError("seul https est autorisé")
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "wormsieve"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - https enforced above
        data: bytes = response.read(limit + 1)
    if len(data) > limit:
        raise OSError("réponse trop volumineuse")
    return data


def published_at(packument: Any, version: str) -> dt.datetime | None:
    text = as_str(as_dict(as_dict(packument).get("time")).get(version))
    try:
        moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=dt.UTC)


def _hooks(name: str, manifest: Any, where: str) -> list[Finding]:
    """Install hooks that run code. Well-known packages are kept but flagged as expected."""
    scripts = {k: v for k, v in lifecycle.hook_commands(manifest).items() if k in _INSTALL_HOOKS}
    found = lifecycle.analyze_manifest(where, {"name": name, "scripts": scripts}, is_dependency=True)
    return [Finding(where, "WS-GRD-003", f.confidence, f.message, f.evidence) for f in found]


def evaluate(
    name: str, version: str, packument: Any, feed: Feed, policy: Policy, now: dt.datetime
) -> list[Finding]:
    """Findings for one version, from registry metadata. Confidence IOC or BEHAVIOR blocks."""
    where = evidence(f"{name}@{version}")
    findings = [
        Finding(
            where, "WS-GRD-002", Confidence.IOC, f"Version connue comme malveillante ({i.campaign}, {i.id})"
        )
        for i in feed.match_package("npm", name, version)
    ]
    allowance = policy.excepted(name, version, now.date())
    if allowance:
        return findings  # the documented exception covers age and hooks, never a known indicator
    moment = published_at(packument, version)
    if policy.min_age_days and (moment is None or now - moment < dt.timedelta(days=policy.min_age_days)):
        detail = (
            "date de publication inconnue" if moment is None else f"publiée le {moment:%Y-%m-%d %H:%M} UTC"
        )
        findings.append(
            Finding(
                where,
                "WS-GRD-001",
                Confidence.BEHAVIOR,
                f"Version plus récente que le délai de {policy.min_age_days} jours",
                detail,
            )
        )
    manifest = as_dict(as_dict(as_dict(packument).get("versions")).get(version))
    findings += _hooks(name, manifest, where)
    for section in ("dependencies", "optionalDependencies"):
        for dependency, spec in as_dict(manifest.get(section)).items():
            if lifecycle.is_remote_spec(as_str(spec)) and as_str(spec) not in policy.allow_remote:
                findings.append(
                    Finding(
                        where,
                        "WS-GRD-004",
                        Confidence.BEHAVIOR,
                        "Dépendance git ou URL distante",
                        evidence(f"{dependency}: {spec}"),
                    )
                )
    return findings


def inspect_tarball(
    name: str, version: str, data: bytes, feed: Feed, policy: Policy, now: dt.datetime
) -> list[Finding]:
    """What is really in the archive, which can differ from the registry metadata."""
    where = evidence(f"{name}@{version}")
    try:
        files = read_tgz(data)
        manifest = as_dict(load_json(files.get("package.json", b"").decode("utf-8-sig", "replace")))
    except (ArchiveError, ParseError) as error:
        return [Finding(where, "WS-GRD-003", Confidence.BEHAVIOR, f"Archive non vérifiable : {error}")]
    findings = []
    for path, content in sorted(files.items()):
        indicator = feed.match_hash(hashlib.sha256(content).hexdigest())
        if indicator:
            findings.append(
                Finding(
                    where,
                    "WS-GRD-002",
                    Confidence.IOC,
                    f"Fichier malveillant connu ({indicator.campaign}, {indicator.id})",
                    evidence(path),
                )
            )
    if not policy.excepted(name, version, now.date()):
        findings += _hooks(name, manifest, where)
    return findings


def blocks(findings: list[Finding]) -> bool:
    return any(f.confidence in (Confidence.IOC, Confidence.BEHAVIOR) for f in findings)
