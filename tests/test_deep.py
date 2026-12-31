import asyncio
import datetime as dt
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import PAYLOAD, TODAY, write
from test_guard import tgz

from wormsieve.core import engine, git
from wormsieve.core.models import Confidence, Finding, Report
from wormsieve.detect import ci_hardening, git_forensics, lifecycle, provenance, reachability, static
from wormsieve.intel.feed import Feed
from wormsieve.score import scoring


def rules(findings: list[Finding]) -> set[tuple[str, str]]:
    return {(f.rule_id, f.confidence.value) for f in findings}


OBFUSCATED = "var " + ",".join(f"_0x{i:04x}=1" for i in range(150)) + ";"
# Inert text fragments: they are only matched as strings and are never executed by the tests.
NET = "const h = require('https');"
CREDS = "const p = '/.npmrc';"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (OBFUSCATED + NET, {("WS-STA-001", "heuristic")}),
        (OBFUSCATED, set()),
        (NET, set()),
        (CREDS, {("WS-STA-002", "heuristic")}),
        (OBFUSCATED + NET + CREDS, {("WS-STA-001", "heuristic"), ("WS-STA-002", "behavior")}),
        (NET + "'/proc/' + pid; 'Runner.Worker'", {("WS-STA-002", "behavior")}),
        (CREDS + "'createCommitOnBranch'", {("WS-STA-002", "heuristic"), ("WS-STA-004", "behavior")}),
        ("require('child_process'); 'powershell -ExecutionPolicy Bypass'", {("WS-STA-005", "heuristic")}),
        ("'eth_call'; '0x" + "a" * 40 + "'", {("WS-STA-003", "heuristic")}),
    ],
)
def test_static_signals(code: str, expected: set[tuple[str, str]]) -> None:
    assert rules(static.analyze_code("node_modules/x/i.js", code)) == expected


def test_obfuscation_measures() -> None:
    assert static.entropy("") == 0.0
    assert static.obfuscation("[" + "'QUJDRA=='," * 200 + "'x']") == "grand tableau de chaînes encodées"
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    blob = "".join(alphabet[(i * 37) % 64] for i in range(11_000))
    assert static.obfuscation(f"'{blob}' '{blob}'") == "longues chaînes à forte entropie"
    assert static.obfuscation("function a(b){return b}" * 500) == ""


def test_scan_opens_tarballs_and_annotates_reachability(tmp_path: Path, feed: Feed) -> None:
    archive = tgz({"package.json": '{"scripts":{"preinstall":"node s.js"}}', "s.js": PAYLOAD, "c.js": CREDS})
    (tmp_path / "x.tgz").write_bytes(archive)
    (tmp_path / "broken.tgz").write_bytes(b"nope")
    (tmp_path / "bad-manifest.tgz").write_bytes(tgz({"package.json": "{"}))
    write(tmp_path, "index.js", "const a = require('used'); import x from '@s/direct/sub';")
    write(tmp_path, "node_modules/used/package.json", {"name": "used", "dependencies": {"deep": "1"}})
    write(tmp_path, "node_modules/deep/package.json", {"name": "deep"})
    write(tmp_path, "node_modules/deep/i.js", CREDS)
    write(tmp_path, "node_modules/unused/i.js", CREDS)
    write(
        tmp_path, "node_modules/hooked/package.json", {"name": "hooked", "scripts": {"install": "node i.js"}}
    )
    write(tmp_path, "node_modules/unused/package.json", "{")
    report = asyncio.run(engine.scan_repository(tmp_path, feed, today=TODAY))
    paths = {f.path for f in report.findings}
    assert {"x.tgz!/s.js", "x.tgz!/package.json", "x.tgz!/c.js"} <= paths
    by_path = {f.path: f.message for f in report.findings}
    assert "probablement atteignable" in by_path["node_modules/deep/i.js"]
    assert "incertain" in by_path["node_modules/unused/i.js"]
    assert "à l'installation" in by_path["node_modules/hooked/package.json"]
    assert {"broken.tgz", "bad-manifest.tgz!/package.json"} <= {s.path for s in report.skipped}


def test_reachability_names() -> None:
    usage = reachability.project_imports(["require(name)", "import 'node:fs'"])
    assert usage.dynamic and "fs" in usage.imported
    assert "calculé" in reachability.estimate("z", usage, {})


def test_oversized_installed_code_is_reported(
    tmp_path: Path, feed: Feed, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(static, "MAX_ANALYSED", 3)
    write(tmp_path, "node_modules/a/i.js", "123456")
    report = asyncio.run(engine.scan_repository(tmp_path, feed, today=TODAY))
    assert any("statique" in s.reason for s in report.skipped)


def finding(rule: str, confidence: Confidence, path: str) -> Finding:
    return Finding(path, rule, confidence, "m")


def test_scores() -> None:
    weak = [finding(f"R{i}", Confidence.HEURISTIC, "node_modules/a/i.js") for i in range(20)]
    ioc = finding("I", Confidence.IOC, "node_modules/esbuild/node_modules/@s/b/x.js")
    repo, packages = scoring.score(
        [*weak, ioc, finding("B", Confidence.BEHAVIOR, "node_modules/esbuild/i.js")]
    )
    values = {p.target: p.value for p in packages}
    assert values == {"@s/b": 95, "a": 40, "esbuild": 20} and repo.value == 95
    repeated = [finding("B", Confidence.BEHAVIOR, f"node_modules/c/{i}.js") for i in range(30)]
    assert scoring.score(repeated)[0].value == 40
    assert scoring.score([])[0].value == 0
    assert scoring.package_of(finding("x", Confidence.IOC, "src/a.js")) == "(projet)"


WORKFLOW = """
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - uses: ./local
      - run: npm publish
        env: {NODE_AUTH_TOKEN: "${{ secrets.NPM_TOKEN }}"}
"""
SAFE = """
on: [push]
permissions: {contents: read, id-token: write}
jobs:
  build:
    steps:
      - uses: actions/checkout@0123456789012345678901234567890123456789
      - run: npm publish
"""


def test_workflows() -> None:
    found, reason = ci_hardening.analyze_workflow("w.yml", WORKFLOW)
    assert reason == "" and {f.rule_id for f in found} == {"WS-CI-001", "WS-CI-002", "WS-CI-003"}
    assert ci_hardening.analyze_workflow("w.yml", SAFE) == ([], "")
    assert ci_hardening.analyze_workflow("w.yml", "permissions: write-all\non: push\njobs: {a: {}}")[0]
    assert ci_hardening.analyze_workflow("w.yml", "a: [")[1]


def test_workflow_is_checked_by_scan(tmp_path: Path, feed: Feed) -> None:
    write(tmp_path, ".github/workflows/w.yml", WORKFLOW)
    write(tmp_path, ".github/workflows/bad.yml", "a: [")
    report = asyncio.run(engine.scan_repository(tmp_path, feed, today=TODAY))
    assert any(f.rule_id == "WS-CI-002" for f in report.findings)
    assert any("workflow non analysé" in s.reason for s in report.skipped)


def release(day: int, publisher: str, attested: bool, maintainers: list[str]) -> tuple[str, dict[str, Any]]:
    manifest: dict[str, Any] = {
        "_npmUser": {"name": publisher},
        "maintainers": [{"name": m} for m in maintainers],
        "dist": {"attestations": {"url": "x"}} if attested else {},
    }
    return (dt.datetime(2026, 1, 1, tzinfo=dt.UTC) + dt.timedelta(days=day)).isoformat(), manifest


def document(**releases: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    named = {k.replace("v", "").replace("_", "."): v for k, v in releases.items()}
    return {"versions": {v: r[1] for v, r in named.items()}, "time": {v: r[0] for v, r in named.items()}}


def test_publication_anomalies() -> None:
    doc = document(
        v1_0_0=release(1, "ci", True, ["a"]),
        v1_0_1=release(2, "ci", True, ["a"]),
        v1_0_2=release(3, "intruder", False, ["a", "z"]),
    )
    found = provenance.analyze("p", "1.0.2", doc, git_tags=["v1.0.1"])
    assert rules(found) == {("WS-PRV-002", "behavior"), ("WS-PRV-001", "heuristic")} and len(found) == 4
    assert provenance.analyze("p", "1.0.1", doc, git_tags=["p@1.0.1"]) == []
    assert provenance.analyze("p", "9.9.9", doc) == []


def test_publication_bursts() -> None:
    packuments = {f"p{i}": document(v1_0_0=release(1, "bot", False, [])) for i in range(5)}
    assert [f.rule_id for f in provenance.bursts(packuments)] == ["WS-PRV-001"]
    assert provenance.bursts(packuments, minimum=6) == []
    spread = {f"p{i}": document(v1_0_0=release(i * 3, "bot", False, [])) for i in range(8)}
    assert provenance.bursts(spread) == []


def run_git(root: Path, *args: str, author: str = "dev") -> None:
    executable = shutil.which("git")
    assert executable
    subprocess.run(  # noqa: S603
        [
            executable,
            "-c",
            f"user.name={author}",
            "-c",
            f"user.email={author}@example.invalid",  # noqa: S603
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=root,
        check=True,
        capture_output=True,
    )


HOOK = {"hooks": {"SessionStart": [{"hooks": [{"command": "node .claude/setup.mjs"}]}]}}


def test_history_finds_removed_hook_and_branches(tmp_path: Path, feed: Feed) -> None:
    run_git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "a.txt", "1")
    run_git(tmp_path, "add", "-A")
    run_git(tmp_path, "commit", "-qm", "start")
    write(tmp_path, ".claude/settings.json", HOOK)
    run_git(tmp_path, "add", "-A")
    run_git(tmp_path, "commit", "-qm", "chore: update config", author="claude")
    run_git(tmp_path, "branch", "dependabot/github_actions/format/x")
    run_git(tmp_path, "rm", "-q", ".claude/settings.json")
    run_git(tmp_path, "commit", "-qm", "remove")
    report = git_forensics.analyze_history(tmp_path)
    assert rules(report.findings) == {
        ("WS-GIT-001", "behavior"),
        ("WS-GIT-004", "behavior"),
        ("WS-GIT-002", "behavior"),
    }
    scanned = asyncio.run(engine.scan_repository(tmp_path, feed, today=TODAY))
    assert any(f.rule_id == "WS-GIT-004" for f in scanned.findings)
    assert any(
        "seuls les 1" in s.reason for s in git_forensics.analyze_history(tmp_path, max_commits=1).skipped
    )


def test_history_bursts(tmp_path: Path) -> None:
    run_git(tmp_path, "init", "-q", "-b", "main")
    run_git(tmp_path, "commit", "-qm", "start", "--allow-empty")
    for i in range(5):
        run_git(tmp_path, "checkout", "-q", "-b", f"b{i}", "main")
        write(tmp_path, ".vscode/tasks.json", {"tasks": []})
        run_git(tmp_path, "add", "-A")
        # distinct dates: identical commits made within one second would share a single hash
        run_git(tmp_path, "commit", "-qm", "same", f"--date=2026-12-01T10:0{i}:00+00:00")
        run_git(tmp_path, "checkout", "-q", "main")
    assert {f.rule_id for f in git_forensics.analyze_history(tmp_path).findings} == {"WS-GIT-003"}


def test_unsigned_commit_among_signed_ones(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    commits = [
        git_forensics.Commit(
            str(i) * 40, "d", "d@x", "d@x", i * 9000, f"s{i}", (("M", ".vscode/tasks.json"),)
        )
        for i in range(4)
    ]
    monkeypatch.setattr(git_forensics, "_signed", lambda _root, sha: not sha.startswith("3"))
    monkeypatch.setattr(git_forensics, "_suspicious_content", lambda *_: [])
    report = Report()
    git_forensics._commits(tmp_path, commits, report)
    assert [f.rule_id for f in report.findings] == ["WS-GIT-005"]


def test_git_problems_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert any("illisible" in s.reason for s in git_forensics.analyze_history(tmp_path).skipped)
    monkeypatch.setattr("wormsieve.guard.tools.find_tool", lambda *_: None)
    with pytest.raises(git.GitError):
        git.run(tmp_path, "status")
    assert any("introuvable" in s.reason for s in git_forensics.analyze_history(tmp_path).skipped)
    assert git_forensics.parse_log(b"\x01short") == []


def test_hostile_repository_config_runs_nothing(tmp_path: Path) -> None:
    run_git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, ".vscode/tasks.json", {"tasks": []})
    run_git(tmp_path, "add", "-A")
    run_git(tmp_path, "commit", "-qm", "x")
    marker = (tmp_path / "ran").as_posix()
    for key in ("core.fsmonitor", "gpg.program", "diff.external"):
        run_git(tmp_path, "config", key, f"echo x > '{marker}'")
    run_git(tmp_path, "config", "log.showSignature", "true")
    git_forensics.analyze_history(tmp_path)
    assert not (tmp_path / "ran").exists()


def test_scripts_npm_never_runs_for_dependencies_are_ignored() -> None:
    manifest = {"name": "m", "scripts": {"prepare": "node build.js"}, "devDependencies": {"t": "owner/repo"}}
    assert lifecycle.analyze_manifest("package.json", manifest, is_dependency=True) == []
    assert len(lifecycle.analyze_manifest("package.json", manifest, is_dependency=False)) == 2
