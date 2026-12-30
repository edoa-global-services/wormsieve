"""Persistence in AI agent files, editors, CI workflows, git hooks and the user profile."""

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from wormsieve.core.models import Confidence, Finding, Report
from wormsieve.core.parsing import ParseError, as_dict, as_list, as_str, load_json
from wormsieve.core.redact import evidence
from wormsieve.core.safefs import Limits, Unreadable, read_bytes
from wormsieve.detect.lifecycle import DOWNLOADER
from wormsieve.intel.feed import Feed

_WORM_SCRIPTS = re.compile(
    r"(?i)\b(?:setup\.mjs|setup_bun\.js|bun_environment\.js|math_init\.js|"
    r"math_symbol\.js|router_runtime\.js|router_init\.js)\b"
)
_BUN = re.compile(r"(?i)\bbun\s+(?:run\s+)?\S+\.[cm]?[jt]s\b")
_DROPPED = (".claude/setup.mjs", ".claude/math_init.js", ".claude/router_runtime.js", ".vscode/setup.mjs")
_AGENT_SETTINGS = {
    ".claude/settings.json": "WS-PER-001",
    ".claude/settings.local.json": "WS-PER-001",
    ".gemini/settings.json": "WS-PER-006",
}
_MONITOR = "gh-token-monitor"


def suspicious_command(command: str) -> bool:
    return bool(DOWNLOADER.search(command) or _WORM_SCRIPTS.search(command) or _BUN.search(command))


def _ends_with(path: str, suffix: str) -> bool:
    return path == suffix or path.endswith("/" + suffix)


def is_target(path: str) -> bool:
    """Whether `path` (relative, with forward slashes) is a file this module analyses."""
    return (
        any(
            _ends_with(path, s)
            for s in (*_AGENT_SETTINGS, *_DROPPED, ".vscode/tasks.json", ".cursor/hooks.json")
        )
        or "/.cursor/rules/" in "/" + path
        or bool(re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", path))
    )


def _commands(value: Any, depth: int = 0) -> Iterator[str]:
    """Every "command" string below `value`."""
    if depth > 20:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "command" and isinstance(item, str):
                yield item
            else:
                yield from _commands(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _commands(item, depth + 1)


def _agent_settings(path: str, data: Any, rule: str) -> list[Finding]:
    findings = []
    for event, groups in as_dict(as_dict(data).get("hooks")).items():
        for command in _commands(groups):
            bad = suspicious_command(command)
            if not bad and event != "SessionStart":
                continue
            findings.append(
                Finding(
                    path,
                    rule,
                    Confidence.BEHAVIOR if bad else Confidence.HEURISTIC,
                    "Hook d'agent suspect" if bad else "Hook exécuté à chaque session : à vérifier",
                    evidence(f"{event}: {command}"),
                )
            )
    return findings


def _vscode_tasks(path: str, data: Any) -> list[Finding]:
    findings = []
    for task in as_list(as_dict(data).get("tasks")):
        entry = as_dict(task)
        if as_str(as_dict(entry.get("runOptions")).get("runOn")) != "folderOpen":
            continue
        parts = [as_str(entry.get("command")), *(str(a) for a in as_list(entry.get("args")))]
        for platform in ("windows", "linux", "osx"):
            parts.extend(_commands(entry.get(platform)))
        command = " ".join(p for p in parts if p)
        bad = suspicious_command(command)
        findings.append(
            Finding(
                path,
                "WS-PER-002",
                Confidence.BEHAVIOR if bad else Confidence.HEURISTIC,
                "Tâche lancée à l'ouverture du dossier",
                evidence(command),
            )
        )
    return findings


def _workflow(path: str, text: str) -> list[Finding]:
    if not re.search(r"toJSON\(\s*secrets\s*\)", text):
        return []
    exported = "upload-artifact" in text
    return [
        Finding(
            path,
            "WS-PER-005",
            Confidence.BEHAVIOR if exported else Confidence.HEURISTIC,
            "Workflow qui exporte tous les secrets en artefact"
            if exported
            else "Workflow qui lit tous les secrets d'un coup",
        )
    ]


def analyze_file(path: str, text: str) -> tuple[list[Finding], str]:
    """Findings for one target file, and a reason when it could not be fully parsed."""
    findings: list[Finding] = []
    problem = ""
    if any(_ends_with(path, s) for s in _DROPPED):
        findings.append(
            Finding(
                path,
                "WS-PER-003",
                Confidence.BEHAVIOR,
                "Script au nom et à l'emplacement utilisés par des vers",
            )
        )
    try:
        for suffix, rule in _AGENT_SETTINGS.items():
            if _ends_with(path, suffix):
                findings += _agent_settings(path, load_json(text, jsonc=True), rule)
        if _ends_with(path, ".vscode/tasks.json"):
            findings += _vscode_tasks(path, load_json(text, jsonc=True))
        if _ends_with(path, ".cursor/hooks.json"):
            findings += [
                Finding(
                    path,
                    "WS-PER-007",
                    Confidence.BEHAVIOR if suspicious_command(c) else Confidence.HEURISTIC,
                    "Hook Cursor (format à vérifier)",
                    evidence(c),
                )
                for c in _commands(load_json(text, jsonc=True))
            ]
    except ParseError as error:
        problem = str(error)
        if suspicious_command(text):
            findings.append(
                Finding(
                    path,
                    "WS-PER-003",
                    Confidence.HEURISTIC,
                    "Fichier de configuration illisible contenant une commande suspecte",
                )
            )
    if "/.cursor/rules/" in "/" + path and DOWNLOADER.search(text):
        findings.append(
            Finding(path, "WS-PER-007", Confidence.HEURISTIC, "Règle Cursor qui mentionne un téléchargement")
        )
    if "/.github/workflows/" in "/" + path:
        findings += _workflow(path, text)
    return findings, problem


def analyze_git_hook(path: str, text: str) -> list[Finding]:
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    return [
        Finding(
            path,
            "WS-PER-008",
            Confidence.HEURISTIC,
            "Hook git qui télécharge ou lance un script suspect",
            evidence(line.strip()),
        )
        for line in lines
        if suspicious_command(line)
    ][:5]


# --- user profile -----------------------------------------------------------

_MONITOR_PATHS = (
    ".local/bin/gh-token-monitor.sh",
    ".config/gh-token-monitor",
    ".config/systemd/user/gh-token-monitor.service",
    "Library/LaunchAgents/com.user.gh-token-monitor.plist",
    "AppData/Local/gh-token-monitor",
)
_PROFILE_FILES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/setup.mjs",
    ".claude/math_init.js",
    ".claude/router_runtime.js",
    ".gemini/settings.json",
    ".cursor/hooks.json",
    ".vscode/setup.mjs",
)
_STARTUP_DIRS = (".config/systemd/user", "Library/LaunchAgents")
_RC_FILES = (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile")
_RC_SUSPECT = re.compile(r"(?i)(?:curl|wget)[^\n|]*\|\s*(?:ba|z)?sh\b|\bbun\s+(?:run\s+)?[\"']?[~$/]\S*")


def _exists(path: Path) -> bool:
    try:
        path.lstat()
    except OSError:
        return False
    return True


def _text(home: Path, path: Path, limits: Limits, report: Report) -> str | None:
    try:
        return read_bytes(home, path, limits.max_file_bytes).decode("utf-8", "replace")
    except Unreadable as error:
        report.skip(str(path), str(error))
        return None


def scan_host(home: Path, feed: Feed, temp: Path | None = None, limits: Limits | None = None) -> Report:
    """Read-only check of the user profile. Nothing is stopped, removed or changed."""
    limits = limits or Limits()
    report = Report()
    report.skip("crontab", "non lu : demanderait d'exécuter une commande système")
    report.skip("tâches planifiées Windows", "non interrogées : vérifier la tâche gh-token-monitor")
    for relative in _MONITOR_PATHS:
        if _exists(home / relative):
            report.findings.append(
                Finding(
                    str(home / relative),
                    "WS-PER-004",
                    Confidence.IOC,
                    "Surveillant de jeton : NE PAS révoquer le jeton GitHub avant de l'avoir retiré",
                )
            )
    for relative in _PROFILE_FILES:
        path = home / relative
        if not _exists(path):
            continue
        text = _text(home, path, limits, report)
        if text is None:
            continue
        findings, problem = analyze_file(path.as_posix(), text)
        report.extend(findings)
        report.extend(_feed_text(path, text, feed))
        if problem:
            report.skip(str(path), problem)
    for relative in _STARTUP_DIRS:
        directory = home / relative
        if not directory.is_dir():
            continue
        for path in sorted(directory.iterdir()):
            if path.is_dir():
                continue
            text = _text(home, path, limits, report)
            if text is not None and (_MONITOR in text or suspicious_command(text)):
                report.findings.append(
                    Finding(str(path), "WS-PER-008", Confidence.HEURISTIC, "Service au démarrage à vérifier")
                )
    for relative in _RC_FILES:
        path = home / relative
        text = _text(home, path, limits, report) if _exists(path) else None
        for line in (text or "").splitlines():
            if not line.lstrip().startswith("#") and _RC_SUSPECT.search(line):
                report.findings.append(
                    Finding(
                        str(path),
                        "WS-PER-008",
                        Confidence.HEURISTIC,
                        "Fichier de démarrage du shell à vérifier",
                        evidence(line.strip()),
                    )
                )
    if temp is not None and temp.is_dir():
        for path in sorted(temp.glob("bun-dl-*")):
            report.findings.append(
                Finding(str(path), "WS-LIF-002", Confidence.HEURISTIC, "Dossier de téléchargement de Bun")
            )
    return report.normalized()


def _feed_text(path: Path, text: str, feed: Feed) -> list[Finding]:
    return [
        Finding(
            str(path),
            "WS-IOC-002",
            Confidence.IOC,
            f"Indicateur connu ({i.campaign}, {i.id})",
            evidence(i.value),
        )
        for i in feed.match_text(text)
    ]
