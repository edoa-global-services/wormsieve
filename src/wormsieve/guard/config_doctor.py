"""Check package manager settings and SUGGEST changes. Never writes anything.

A setting is only suggested when the installed version is known and is at least the version for
which its existence was confirmed in public documentation or release notes (2026-12-30).
"""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wormsieve.core.parsing import ParseError, as_dict, load_json, load_yaml
from wormsieve.core.safefs import Unreadable, read_bytes
from wormsieve.guard import semver

_LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True)
class Advice:
    rule_id: str
    manager: str
    setting: str
    current: str
    suggestion: str  # empty when nothing may be suggested
    note: str


def _read(project: Path, name: str) -> str | None:
    path = project / name
    if not path.exists():
        return None
    try:
        return read_bytes(project, path, _LIMIT).decode("utf-8-sig", "replace")
    except Unreadable:
        return None


def detect_managers(project: Path) -> list[str]:
    marks = {
        "npm": ("package-lock.json", "npm-shrinkwrap.json", ".npmrc"),
        "pnpm": ("pnpm-lock.yaml", "pnpm-workspace.yaml"),
        "yarn": ("yarn.lock", ".yarnrc.yml"),
        "bun": ("bun.lock", "bunfig.toml"),
    }
    found = [m for m, names in marks.items() if any((project / n).exists() for n in names)]
    if not found and (project / "package.json").exists():
        found = ["npm"]
    return found


def parse_npmrc(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if line and line[0] not in "#;" and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip("\"'")
    return values


def _advice(
    rule: str,
    manager: str,
    setting: str,
    current: Any,
    suggestion: str,
    version: str,
    minimum: str | None,
    note: str = "",
) -> Advice:
    shown = "absent" if current is None else str(current)
    if minimum is None:
        return Advice(rule, manager, setting, shown, "", f"Version d'introduction à vérifier. {note}".strip())
    if not semver.at_least(version, minimum):
        reason = f"Demande {manager} >= {minimum} (version installée : {version or 'inconnue'})."
        return Advice(rule, manager, setting, shown, "", f"{reason} {note}".strip())
    return Advice(rule, manager, setting, shown, suggestion, note)


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def check_npm(project: Path, version: str) -> list[Advice]:
    rc = parse_npmrc(_read(project, ".npmrc") or "")
    out: list[Advice] = []
    if version and not semver.at_least(version, "12.0.0"):
        out.append(
            Advice(
                "WS-CFG-001",
                "npm",
                "version",
                version,
                "npm 12 ou plus récent",
                "npm 12 bloque par défaut les scripts des dépendances et les sources git ou URL.",
            )
        )
    if _number(rc.get("min-release-age")) < 3:
        out.append(
            _advice(
                "WS-CFG-001",
                "npm",
                "min-release-age",
                rc.get("min-release-age"),
                "min-release-age=3",
                version,
                "11.10.0",
                "Unité : jours.",
            )
        )
    for key, minimum in (("allow-git", "11.9.0"), ("allow-remote", "11.14.0")):
        # npm 12 already defaults to "none": only an explicit widening matters there.
        widened = rc.get(key) in ("all", "root")
        if widened or (rc.get(key) is None and not semver.at_least(version, "12.0.0")):
            out.append(_advice("WS-CFG-001", "npm", key, rc.get(key), f"{key}=none", version, minimum))
    if rc.get("strict-allow-scripts") != "true":
        # Documented for npm 12; the 11.x introduction version is not confirmed.
        out.append(
            _advice(
                "WS-CFG-001",
                "npm",
                "strict-allow-scripts",
                rc.get("strict-allow-scripts"),
                "strict-allow-scripts=true",
                version,
                "12.0.0",
            )
        )
    if not semver.at_least(version, "12.0.0") and rc.get("ignore-scripts") != "true":
        out.append(
            _advice(
                "WS-CFG-001",
                "npm",
                "ignore-scripts",
                rc.get("ignore-scripts"),
                "ignore-scripts=true",
                version,
                "1.0.0",
                "Certains paquets natifs en ont besoin.",
            )
        )
    if (project / "package.json").exists() and not any(
        (project / n).exists() for n in ("package-lock.json", "npm-shrinkwrap.json")
    ):
        out.append(
            Advice(
                "WS-CFG-001",
                "npm",
                "lockfile",
                "absent",
                "créer puis versionner le lockfile",
                "En CI, utiliser `npm ci`.",
            )
        )
    return out


def check_pnpm(project: Path, version: str) -> list[Advice]:
    config = as_dict(load_yaml(_read(project, "pnpm-workspace.yaml") or "{}"))
    out: list[Advice] = []
    checks: list[tuple[str, bool, str, str]] = [
        (
            "minimumReleaseAge",
            _number(config.get("minimumReleaseAge")) < 4320,
            "minimumReleaseAge: 4320",
            "Unité : minutes.",
        ),
        ("strictDepBuilds", config.get("strictDepBuilds") is False, "strictDepBuilds: true", ""),
        ("trustPolicy", config.get("trustPolicy") != "no-downgrade", "trustPolicy: no-downgrade", ""),
        ("blockExoticSubdeps", config.get("blockExoticSubdeps") is False, "blockExoticSubdeps: true", ""),
    ]
    for key, needed, suggestion, note in checks:
        if needed:
            # Current documentation (pnpm 12) lists these; earlier introduction versions are unconfirmed.
            out.append(
                _advice("WS-CFG-002", "pnpm", key, config.get(key), suggestion, version, "12.0.0", note)
            )
    for name, allowed in as_dict(config.get("allowBuilds")).items():
        if allowed is True and "*" in name:
            out.append(
                _advice(
                    "WS-CFG-002",
                    "pnpm",
                    "allowBuilds",
                    name,
                    "lister les paquets un par un",
                    version,
                    "11.0.0",
                )
            )
    return out


def check_yarn(project: Path, version: str) -> list[Advice]:
    config = as_dict(load_yaml(_read(project, ".yarnrc.yml") or "{}"))
    out: list[Advice] = []
    if "npmMinimalAgeGate" not in config or str(config["npmMinimalAgeGate"]) in ("0", "0d"):
        out.append(
            _advice(
                "WS-CFG-003",
                "yarn",
                "npmMinimalAgeGate",
                config.get("npmMinimalAgeGate"),
                'npmMinimalAgeGate: "3d"',
                version,
                "4.10.0",
            )
        )
    scripts = config.get("enableScripts")
    if scripts is True or (scripts is None and not semver.at_least(version, "4.14.0")):
        out.append(
            _advice("WS-CFG-003", "yarn", "enableScripts", scripts, "enableScripts: false", version, "4.10.0")
        )
    if config.get("enableHardenedMode") is not True:
        out.append(
            _advice(
                "WS-CFG-003",
                "yarn",
                "enableHardenedMode",
                config.get("enableHardenedMode"),
                "enableHardenedMode: true",
                version,
                None,
            )
        )
    return out


def check_bun(project: Path, version: str) -> list[Advice]:
    try:
        config = tomllib.loads(_read(project, "bunfig.toml") or "")
    except tomllib.TOMLDecodeError as error:
        raise ParseError("bunfig.toml illisible") from error
    age = as_dict(config.get("install")).get("minimumReleaseAge")
    out: list[Advice] = []
    if _number(age) < 259200:
        out.append(
            _advice(
                "WS-CFG-004",
                "bun",
                "install.minimumReleaseAge",
                age,
                "[install] minimumReleaseAge = 259200",
                version,
                "1.3.0",
                "Unité : secondes. En CI : `bun install --frozen-lockfile`.",
            )
        )
    manifest = as_dict(load_json(_read(project, "package.json") or "{}"))
    trusted = manifest.get("trustedDependencies")
    if isinstance(trusted, list) and trusted:
        out.append(
            Advice(
                "WS-CFG-004",
                "bun",
                "trustedDependencies",
                ", ".join(map(str, trusted[:10])),
                "",
                "Ces paquets peuvent exécuter leurs scripts : vérifier que c'est voulu.",
            )
        )
    return out


_CHECKS = {"npm": check_npm, "pnpm": check_pnpm, "yarn": check_yarn, "bun": check_bun}


def diagnose(project: Path, versions: dict[str, str]) -> tuple[list[Advice], list[str]]:
    """Advice for every package manager of the project, and what could not be checked."""
    advice: list[Advice] = []
    problems: list[str] = []
    for manager in detect_managers(project):
        version = versions.get(manager, "")
        version = version if re.match(r"v?\d", version) else ""
        try:
            advice += _CHECKS[manager](project, version)
        except ParseError as error:
            problems.append(f"{manager} : {error}")
    return advice, problems
