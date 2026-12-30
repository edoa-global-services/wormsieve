"""Repository scan: asynchronous, bounded, deterministic, read-only."""

import asyncio
import dataclasses
import datetime as dt
import hashlib
import time
from pathlib import Path, PurePosixPath

from wormsieve.core.archive import ArchiveError, read_tgz
from wormsieve.core.models import Confidence, Finding, Report
from wormsieve.core.parsing import ParseError, as_dict, load_json
from wormsieve.core.redact import evidence, neutralize
from wormsieve.core.safefs import Limits, Unreadable, read_bytes, walk
from wormsieve.detect import ci_hardening, git_forensics, lifecycle, persistence, reachability, static
from wormsieve.intel.feed import Feed, Indicator
from wormsieve.inventory.lockfiles import PARSERS, Inventory, chain_to, manifest_dependencies, parse_lockfile
from wormsieve.score import scoring

_HASHED = frozenset({".js", ".mjs", ".cjs", ".ts", ".sh", ".ps1", ".py"})
_TARBALLS = (".tgz", ".tar.gz")
_ARCHIVES = (".tar", ".zip", ".whl")
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")


def _ioc(path: str, rule: str, indicator: Indicator, message: str, detail: str, today: dt.date) -> Finding:
    stale = " (indicateur à réévaluer)" if indicator.stale(today) else ""
    confidence = Confidence.IOC if indicator.confidence == "confirmed" else Confidence.BEHAVIOR
    return Finding(
        path, rule, confidence, f"{message} ({indicator.campaign}, {indicator.id}){stale}", evidence(detail)
    )


def _lockfile(path: str, name: str, text: str, feed: Feed, today: dt.date) -> tuple[list[Finding], Inventory]:
    inventory = parse_lockfile(name, text)
    findings = lifecycle.remote_sources(path, inventory)
    for package in inventory.packages:
        for indicator in feed.match_package(package.ecosystem, package.name, package.version):
            chain = " > ".join(chain_to(inventory, package.name))
            findings.append(
                _ioc(
                    path,
                    "WS-IOC-003",
                    indicator,
                    "Version compromise verrouillée",
                    f"{package.name}@{package.version} via {chain}",
                    today,
                )
            )
    return findings, inventory


def _tarball(shown: str, data: bytes, feed: Feed, today: dt.date) -> Report:
    """Members of an npm tarball, read in memory and never extracted."""
    report = Report()
    try:
        files = read_tgz(data)
    except ArchiveError as error:
        report.skip(shown, str(error))
        return report
    for name, content in sorted(files.items()):
        inner = neutralize(f"{shown}!/{name}")
        indicator = feed.match_hash(hashlib.sha256(content).hexdigest())
        if indicator:
            report.findings.append(
                _ioc(inner, "WS-IOC-001", indicator, "Fichier malveillant connu", name, today)
            )
        text = content[: static.MAX_ANALYSED].decode("utf-8-sig", "replace")
        if name == "package.json":
            try:
                report.extend(lifecycle.analyze_manifest(inner, load_json(text), is_dependency=True))
            except ParseError as error:
                report.skip(inner, str(error))
        elif name.endswith(static.CODE_SUFFIXES):
            report.extend(static.analyze_code(inner, text))
    return report


def _analyze(root: Path, path: Path, feed: Feed, limits: Limits, today: dt.date) -> Report:
    report = Report()
    relative = path.relative_to(root).as_posix()
    shown = neutralize(relative)
    name, parts = path.name, PurePosixPath(relative).parts
    installed = "node_modules" in parts
    target = persistence.is_target(relative)
    lockfile = name in PARSERS and (not installed or name == ".package-lock.json")
    if name.endswith(_ARCHIVES):
        report.skip(shown, "archive non ouverte (seuls les .tgz sont lus)")
        return report
    tarball = name.endswith(_TARBALLS)
    if not (target or lockfile or tarball or name == "package.json" or path.suffix in _HASHED):
        return report
    try:
        data = read_bytes(root, path, limits.max_file_bytes)
    except Unreadable as error:
        report.skip(shown, str(error))
        return report
    indicator = feed.match_hash(hashlib.sha256(data).hexdigest())
    if indicator:
        report.findings.append(_ioc(shown, "WS-IOC-001", indicator, "Fichier malveillant connu", name, today))
    if tarball:
        inner = _tarball(shown, data, feed, today)
        report.findings += inner.findings
        report.skipped += inner.skipped
        return report
    if installed and path.suffix in static.CODE_SUFFIXES:
        if len(data) > static.MAX_ANALYSED:
            report.skip(shown, "trop volumineux pour l'analyse statique")
        else:
            report.extend(static.analyze_code(shown, data.decode("utf-8", "replace")))
    if not (target or lockfile or name == "package.json"):
        return report
    text = data.decode("utf-8-sig", "replace")
    if target or name == "package.json":
        report.extend(
            _ioc(shown, "WS-IOC-002", i, "Indicateur connu", i.value, today) for i in feed.match_text(text)
        )
    try:
        if target:
            findings, problem = persistence.analyze_file(shown, text)
            report.extend(findings)
            if problem:
                report.skip(shown, problem)
            if "/.github/workflows/" in "/" + relative and not installed:  # a dependency's CI never runs here
                workflow, reason = ci_hardening.analyze_workflow(shown, text)
                report.extend(workflow)
                if reason:
                    report.skip(shown, reason)
        if lockfile:
            report.extend(_lockfile(shown, name, text, feed, today)[0])
        if name == "package.json":
            manifest = as_dict(load_json(text))
            report.extend(lifecycle.analyze_manifest(shown, manifest, is_dependency=installed))
            version = str(manifest.get("version", ""))
            report.extend(
                _ioc(
                    shown,
                    "WS-IOC-003",
                    i,
                    "Version compromise installée",
                    f"{manifest.get('name')}@{version}",
                    today,
                )
                for i in feed.match_package("npm", str(manifest.get("name", "")), version)
            )
    except ParseError as error:
        report.skip(shown, str(error))
    return report


def _git_hooks(root: Path, limits: Limits, report: Report) -> None:
    git = root / ".git"
    if git.is_file():
        report.skip(".git", "arbre de travail lié : hooks git non lus")
        return
    hooks = git / "hooks"
    if not hooks.is_dir():
        return
    for path in sorted(hooks.iterdir()):
        if path.suffix == ".sample" or path.is_dir():
            continue
        shown = neutralize(path.relative_to(root).as_posix())
        try:
            text = read_bytes(root, path, limits.max_file_bytes).decode("utf-8", "replace")
        except Unreadable as error:
            report.skip(shown, str(error))
            continue
        report.extend(persistence.analyze_git_hook(shown, text))


def _lockfile_consistency(root: Path, files: list[Path], limits: Limits) -> list[Finding]:
    """A project manifest with dependencies needs a lockfile that knows them."""
    findings: list[Finding] = []
    directories = {p.parent for p in files if p.name in _NPM_LOCKS}
    for path in files:
        if path.name != "package.json" or "node_modules" in path.relative_to(root).parts:
            continue
        try:
            manifest = load_json(read_bytes(root, path, limits.max_file_bytes).decode("utf-8-sig", "replace"))
        except (Unreadable, ParseError):
            continue  # already reported as not analysed
        declared = {d.name for d in manifest_dependencies(manifest) if d.section != "peerDependencies"}
        if not declared:
            continue
        shown = neutralize(path.relative_to(root).as_posix())
        parents = [d for d in (path.parent, *path.parent.parents) if d.is_relative_to(root)]
        locked_in = next((d for d in parents if d in directories), None)
        if locked_in is None:
            findings.append(Finding(shown, "WS-INV-001", Confidence.HEURISTIC, "Dépendances sans lockfile"))
            continue
        lock = locked_in / "package-lock.json"
        if locked_in != path.parent or lock not in files:
            continue
        try:
            inventory = parse_lockfile(
                lock.name, read_bytes(root, lock, limits.max_file_bytes).decode("utf-8-sig")
            )
        except (Unreadable, ParseError, UnicodeDecodeError):
            continue
        missing = declared - set(inventory.direct)
        if missing:
            findings.append(
                Finding(
                    shown,
                    "WS-INV-001",
                    Confidence.HEURISTIC,
                    "Dépendances absentes du lockfile",
                    evidence(", ".join(sorted(missing))),
                )
            )
    return findings


def _annotate_reachability(root: Path, files: list[Path], limits: Limits, report: Report) -> None:
    """Add to findings inside installed packages whether the project seems to use them."""
    flagged = {scoring.package_of(f) for f in report.findings if "node_modules/" in f.path} - {"(projet)"}
    if not flagged:
        return
    sources: list[str] = []
    edges: dict[str, set[str]] = {}
    hooked: set[str] = set()
    for path in files:
        parts = path.relative_to(root).parts
        installed = "node_modules" in parts
        try:
            if not installed and path.suffix in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"):
                sources.append(read_bytes(root, path, limits.max_file_bytes).decode("utf-8", "replace"))
            elif installed and path.name == "package.json":
                manifest = as_dict(
                    load_json(read_bytes(root, path, limits.max_file_bytes).decode("utf-8-sig"))
                )
                name = str(manifest.get("name", ""))
                edges.setdefault(name, set()).update(as_dict(manifest.get("dependencies")))
                if set(lifecycle.hook_commands(manifest)) - {"prepare"}:
                    hooked.add(name)
        except (Unreadable, ParseError, UnicodeDecodeError):
            continue
    usage = reachability.project_imports(sources)
    annotated = []
    for finding in report.findings:
        name = scoring.package_of(finding)
        if "node_modules/" in finding.path and name in flagged:
            note = reachability.estimate(name, usage, edges, name in hooked)
            finding = dataclasses.replace(
                finding, message=f"{finding.message} — {note} ({reachability.RULE_ID})"
            )
        annotated.append(finding)
    report.findings = annotated


async def scan_repository(
    root: Path,
    feed: Feed,
    *,
    limits: Limits | None = None,
    concurrency: int = 16,
    today: dt.date | None = None,
    history: bool = True,
) -> Report:
    """Scan `root`. Every file that could not be analysed appears in `Report.skipped`."""
    limits = limits or Limits()
    today = today or dt.date.today()
    if not root.is_dir():
        raise NotADirectoryError(root)
    report = Report()
    refused: list[tuple[Path, str]] = []
    files = await asyncio.to_thread(lambda: list(walk(root, limits, refused)))
    for path, reason in refused:
        report.skip(neutralize(path.relative_to(root).as_posix()), reason)
    deadline = time.monotonic() + limits.max_seconds
    queue = iter(files)

    async def worker() -> None:
        for path in queue:
            shown = neutralize(path.relative_to(root).as_posix())
            if time.monotonic() > deadline:
                report.skip(shown, "temps maximal dépassé")
                continue
            try:
                result = await asyncio.to_thread(_analyze, root, path, feed, limits, today)
            except Exception as error:  # one hostile file must never stop the scan
                report.skip(shown, f"erreur interne ({type(error).__name__})")
                continue
            report.findings += result.findings
            report.skipped += result.skipped

    await asyncio.gather(*(worker() for _ in range(max(1, concurrency))))
    await asyncio.to_thread(_git_hooks, root, limits, report)
    report.extend(await asyncio.to_thread(_lockfile_consistency, root, files, limits))
    await asyncio.to_thread(_annotate_reachability, root, files, limits, report)
    if history and (root / ".git").exists():
        past = await asyncio.to_thread(git_forensics.analyze_history, root)
        report.findings += past.findings
        report.skipped += past.skipped
    return report.normalized()
