"""Install hooks, downloaders and remote dependencies. Commands are read, never run."""

import re
from typing import Any

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.parsing import as_dict, as_str
from wormsieve.core.redact import evidence
from wormsieve.inventory.lockfiles import Inventory, manifest_dependencies

HOOKS = ("preinstall", "install", "postinstall", "prepare")

# Packages whose install script is expected. It lowers the confidence, it never hides the finding.
KNOWN_INSTALL_SCRIPTS = frozenset({"esbuild", "sharp", "node-gyp", "puppeteer"})

DOWNLOADER = re.compile(
    r"(?i)\b(?:curl|wget|invoke-webrequest|iwr|irm|invoke-restmethod|certutil|bitsadmin)\b"
    r"|bun\.sh/install|oven-sh/bun/releases|-executionpolicy\s+bypass|\|\s*(?:ba|z)?sh\b"
)
_RUNS_FILE = re.compile(
    r"(?i)(?:^|[\s;&|(])(?:node|bun(?:\s+run)?|deno(?:\s+run)?|sh|bash|python3?|powershell|pwsh)\s+"
    r"(?:-[^\s]*\s+)*[\"']?[\w./\\$@{}-]+\.(?:[cm]?[jt]s|sh|py|ps1)\b"
)
_INLINE_CODE = re.compile(r"(?i)\b(?:node|bun)\s+(?:-e|-p|--eval|--print)\b")
_REMOTE_SPEC = re.compile(
    r"(?i)^(?:git\+|git:|git@|github:|gitlab:|bitbucket:|https?:|ssh:)|^(?![.~])[\w.-]+/[\w.-]+(?:#.*)?$"
)


def hook_commands(manifest: Any) -> dict[str, str]:
    scripts = as_dict(as_dict(manifest).get("scripts"))
    return {hook: as_str(scripts[hook]) for hook in HOOKS if as_str(scripts.get(hook))}


def is_remote_spec(spec: str) -> bool:
    return bool(_REMOTE_SPEC.search(spec))


def analyze_manifest(path: str, manifest: Any, *, is_dependency: bool) -> list[Finding]:
    findings: list[Finding] = []
    name = as_str(as_dict(manifest).get("name"))
    for hook, command in hook_commands(manifest).items():
        if is_dependency and hook == "prepare":
            continue  # npm does not run it for a package installed from a registry
        excerpt = evidence(f"{hook}: {command}")
        if DOWNLOADER.search(command):
            findings.append(
                Finding(
                    path,
                    "WS-LIF-002",
                    Confidence.BEHAVIOR,
                    "Hook d'installation qui télécharge du code",
                    excerpt,
                )
            )
        elif _RUNS_FILE.search(command) or _INLINE_CODE.search(command):
            # A project's own scripts are usual; a dependency's scripts run on the user's machine.
            expected = not is_dependency or name in KNOWN_INSTALL_SCRIPTS
            findings.append(
                Finding(
                    path,
                    "WS-LIF-004",
                    Confidence.HEURISTIC if expected else Confidence.BEHAVIOR,
                    "Hook d'installation qui exécute du code" + (" (usage courant ici)" if expected else ""),
                    excerpt,
                )
            )
    for dependency in manifest_dependencies(manifest):
        if is_dependency and dependency.section == "devDependencies":
            continue  # never installed for a dependency
        if is_remote_spec(dependency.spec):
            findings.append(
                Finding(
                    path,
                    "WS-LIF-003",
                    Confidence.BEHAVIOR,
                    "Dépendance git ou URL distante",
                    evidence(f"{dependency.name}: {dependency.spec}"),
                )
            )
    return findings


def diff_hooks(path: str, old: Any, new: Any) -> list[Finding]:
    """Hooks added or changed between two versions of the same manifest."""
    before = hook_commands(old)
    return [
        Finding(
            path,
            "WS-LIF-001",
            Confidence.BEHAVIOR,
            "Hook d'installation ajouté" if hook not in before else "Hook d'installation modifié",
            evidence(f"{hook}: {command}"),
        )
        for hook, command in hook_commands(new).items()
        if before.get(hook) != command
    ]


def remote_sources(path: str, inventory: Inventory) -> list[Finding]:
    """Lockfile entries resolved from git instead of a registry."""
    return [
        Finding(
            path,
            "WS-LIF-003",
            Confidence.BEHAVIOR,
            "Paquet résolu depuis git",
            evidence(f"{p.name}: {p.source}"),
        )
        for p in inventory.packages
        if re.match(r"(?i)(?:git\+|git:|git@|github:|ssh:)", p.source)
    ]
