"""`wormsieve npm install`: simulation by default, real installation only with --apply and a yes."""

import datetime as dt
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.parsing import ParseError, as_dict, load_json
from wormsieve.core.redact import evidence
from wormsieve.core.safefs import Unreadable, read_bytes
from wormsieve.detect import lifecycle
from wormsieve.guard import registry, tools, typosquat
from wormsieve.guard.config_doctor import parse_npmrc
from wormsieve.guard.policy import Policy
from wormsieve.guard.proxy import Gate, Mirror
from wormsieve.intel.feed import Feed
from wormsieve.inventory.lockfiles import Package, manifest_dependencies, parse_lockfile, split_spec

_SUBCOMMANDS = {"install", "i", "add", "ci"}
# Anything else is refused: a flag could switch a protection off.
_FLAGS = {
    "-D",
    "--save-dev",
    "-E",
    "--save-exact",
    "-O",
    "--save-optional",
    "--save-peer",
    "--no-save",
    "--omit=dev",
    "--omit=optional",
    "--omit=peer",
    "--legacy-peer-deps",
}
_LIMIT = 50 * 1024 * 1024
Runner = Callable[[list[str], Path], int]


class Refused(Exception):
    pass


@dataclass
class Outcome:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    exit_code: int = 0
    installed: bool = False


def run_npm(command: list[str], cwd: Path) -> int:
    return subprocess.run(command, cwd=cwd, env=tools.safe_env(), check=False).returncode  # noqa: S603


def split_arguments(arguments: list[str], policy: Policy) -> tuple[str, list[str], list[str]]:
    if not arguments or arguments[0] not in _SUBCOMMANDS:
        raise Refused("commandes prises en charge : install, add, ci")
    flags = [a for a in arguments[1:] if a.startswith("-")]
    specs = [a for a in arguments[1:] if not a.startswith("-")]
    unknown = [f for f in flags if f not in _FLAGS]
    if unknown:
        raise Refused(f"option non autorisée : {evidence(unknown[0])}")
    for spec in specs:
        name, version = split_spec(spec)
        local_or_remote = (
            lifecycle.is_remote_spec(version)
            or ":" in version
            or (not name.startswith("@") and ("/" in name or name.startswith(".")))
        )
        if (local_or_remote or ":" in name) and spec not in policy.allow_remote:
            raise Refused(f"source git, URL ou fichier hors liste blanche : {evidence(spec)}")
    return arguments[0], flags, specs


def _text(project: Path, name: str) -> str:
    path = project / name
    if not path.exists():
        return ""
    try:
        return read_bytes(project, path, _LIMIT).decode("utf-8-sig", "replace")
    except Unreadable as error:
        raise Refused(f"{name} : {error}") from error


def _locked(text: str) -> set[Package]:
    return set(parse_lockfile("package-lock.json", text).packages) if text else set()


def precheck(project: Path, home: Path, policy: Policy, upstream: str) -> list[Finding]:
    """What would bypass the mirror: other registries, git or URL dependencies."""
    findings = []
    for label, directory in (("projet", project), ("utilisateur", home)):
        rc = parse_npmrc(_text(directory, ".npmrc"))
        for key, value in rc.items():
            if (key == "registry" or key.endswith(":registry")) and value.rstrip("/") != upstream:
                findings.append(
                    Finding(
                        ".npmrc",
                        "WS-GRD-004",
                        Confidence.BEHAVIOR,
                        f"Autre registre ({label}) : non contrôlé par le miroir",
                        evidence(f"{key}={value}"),
                    )
                )
    manifest = as_dict(load_json(_text(project, "package.json") or "{}"))
    for dependency in manifest_dependencies(manifest):
        if lifecycle.is_remote_spec(dependency.spec) and dependency.spec not in policy.allow_remote:
            findings.append(
                Finding(
                    "package.json",
                    "WS-GRD-004",
                    Confidence.BEHAVIOR,
                    "Dépendance git ou URL distante",
                    evidence(f"{dependency.name}: {dependency.spec}"),
                )
            )
    for package in _locked(_text(project, "package-lock.json")):
        if package.source and not package.source.startswith(upstream + "/"):
            findings.append(
                Finding(
                    "package-lock.json",
                    "WS-GRD-004",
                    Confidence.BEHAVIOR,
                    "Paquet verrouillé hors du registre contrôlé",
                    evidence(f"{package.name}: {package.source}"),
                )
            )
    return findings


def _review(gate: Gate, packages: set[Package], direct: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    popular = typosquat.popular_names()
    for package in sorted(packages):
        try:
            document = gate.packument(package.name)
        except (OSError, ParseError):
            findings.append(
                Finding(
                    evidence(package.name),
                    "WS-GRD-001",
                    Confidence.BEHAVIOR,
                    "Métadonnées indisponibles : version non vérifiée",
                )
            )
            continue
        findings += registry.evaluate(
            package.name, package.version, document, gate.feed, gate.policy, gate.now
        )
        if package.name in direct:
            findings += typosquat.check(
                evidence(package.name),
                package.name,
                popular,
                registry.published_at(document, package.version),
                gate.now,
            )
    return findings


def guard_npm(
    project: Path,
    arguments: list[str],
    feed: Feed,
    *,
    policy: Policy | None = None,
    apply: bool = False,
    enforce: bool = True,
    confirm: Callable[[str], bool] = lambda _question: False,
    runner: Runner = run_npm,
    fetch: registry.Fetch = registry.https_fetch,
    npm: str | None = None,
    home: Path | None = None,
    now: dt.datetime | None = None,
) -> Outcome:
    policy = policy or Policy()
    subcommand, flags, specs = split_arguments(arguments, policy)
    npm = npm or tools.find_tool("npm", project)
    if not npm:
        raise Refused("npm introuvable hors du projet")
    gate = Gate(feed, policy, enforce=enforce, fetch=fetch, now=now or dt.datetime.now(dt.UTC))
    outcome = Outcome()
    outcome.notes.append(f"Réseau : les noms des paquets sont demandés à {gate.upstream}.")
    outcome.notes.append("Les scripts d'installation (du projet aussi) sont désactivés.")
    popular = typosquat.popular_names()
    for spec in specs:
        outcome.findings += typosquat.check(evidence(spec), split_spec(spec)[0], popular)
    try:
        before = precheck(project, home or Path.home(), policy, gate.upstream)
        outcome.findings += before
        if enforce and registry.blocks(before):
            outcome.exit_code = 1
            outcome.notes.append("Refusé avant tout appel à npm.")
            return outcome
        original = _locked(_text(project, "package-lock.json"))
        with Mirror(gate), tempfile.TemporaryDirectory() as temporary:
            options = [
                f"--registry={gate.base}/",
                "--ignore-scripts",
                "--allow-git=none",
                "--allow-remote=none",
                "--no-audit",
                "--no-fund",
                f"--cache={temporary}/cache",
            ]
            if apply:
                if not confirm(f"Lancer « npm {' '.join(arguments)} » dans {project} ?"):
                    outcome.notes.append("Non confirmé : rien n'a été modifié.")
                    outcome.exit_code = 1
                    return outcome
                outcome.exit_code = runner([npm, subcommand, *flags, *specs, *options], project)
                outcome.installed = outcome.exit_code == 0
                _restore_urls(project, gate)
            else:
                copy = Path(temporary) / "simulation"
                copy.mkdir()
                for name in ("package.json", "package-lock.json"):
                    if (project / name).exists():
                        (copy / name).write_text(_text(project, name), encoding="utf-8", newline="\n")
                verb = "install" if subcommand == "ci" else subcommand
                outcome.exit_code = runner([npm, verb, *flags, *specs, *options, "--package-lock-only"], copy)
                if outcome.exit_code == 0:
                    locked = _locked(_text(copy, "package-lock.json").replace(gate.base, gate.upstream))
                    manifest = as_dict(load_json(_text(copy, "package.json") or "{}"))
                    direct = {d.name for d in manifest_dependencies(manifest)}
                    new = {
                        p
                        for p in locked
                        if (p.name, p.version) not in {(o.name, o.version) for o in original}
                    }
                    outcome.findings += _review(gate, locked if subcommand == "ci" else new, direct)
                outcome.notes.append("Simulation : le projet n'a pas été modifié (ajouter --apply).")
    except ParseError as error:
        raise Refused(f"fichier du projet illisible : {error}") from error
    for findings in gate.journal.values():
        outcome.findings += findings
    outcome.findings = sorted(set(outcome.findings))
    outcome.notes += [f"Registre inaccessible pour {e}" for e in gate.errors]
    if outcome.exit_code and enforce:
        outcome.notes.append("npm a échoué : aucune version autorisée ne convient peut-être.")
    return outcome


def _restore_urls(project: Path, gate: Gate) -> None:
    """npm recorded the mirror address in the lockfiles: put the real registry back."""
    for path in (project / "package-lock.json", project / "node_modules" / ".package-lock.json"):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            if gate.base.encode() in data:
                temporary = path.with_name(path.name + ".wormsieve-tmp")
                temporary.write_bytes(data.replace(gate.base.encode(), gate.upstream.encode()))
                shutil.move(temporary, path)
