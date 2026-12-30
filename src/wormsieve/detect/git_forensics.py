"""History of every branch: what was added to auto-executing files, by whom, and how fast."""

import datetime as dt
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from wormsieve.core import git
from wormsieve.core.models import Confidence, Finding, Report
from wormsieve.core.redact import evidence
from wormsieve.detect import persistence

_AI_NAMES = re.compile(
    r"(?i)^(?:claude|claude code|copilot|github copilot|cursor|cursor agent|gemini|codex)$"
)
_FAKE_DEPENDABOT = re.compile(r"(?:^|/)dependabot/github_actions/format/")
_FORMAT = "%x01%H%x00%an%x00%ae%x00%ce%x00%ct%x00%s%x00"
_MAX_BLOB = 2 * 1024 * 1024


@dataclass(frozen=True)
class Commit:
    sha: str
    author: str
    email: str
    committer_email: str
    time: int
    subject: str
    files: tuple[tuple[str, str], ...]  # (status, path)


def parse_log(output: bytes) -> list[Commit]:
    """Parse `git log --name-status -z` with the format above."""
    commits = []
    for record in output.decode("utf-8", "replace").split("\x01")[1:]:
        fields = record.split("\x00")
        if len(fields) < 6 or not fields[4].isdigit():
            continue
        rest = [f.lstrip("\n") for f in fields[6:] if f.lstrip("\n")]
        files = tuple((rest[i], rest[i + 1]) for i in range(0, len(rest) - 1, 2))
        commits.append(Commit(fields[0], fields[1], fields[2], fields[3], int(fields[4]), fields[5], files))
    return commits


def _signed(root: Path, sha: str) -> bool:
    """Presence of a signature header. It is NOT verified: verifying would run configured programs."""
    code, raw = git.run(root, "cat-file", "commit", sha)
    header = raw.split(b"\n\n", 1)[0]
    return code == 0 and b"\ngpgsig" in header


def _suspicious_content(root: Path, commit: Commit, path: str) -> list[Finding]:
    code, size = git.run(root, "cat-file", "-s", f"{commit.sha}:{path}")
    if code != 0 or int(size or 0) > _MAX_BLOB:
        return []
    code, content = git.run(root, "cat-file", "blob", f"{commit.sha}:{path}")
    if code != 0:
        return []
    findings = persistence.analyze_file(path, content.decode("utf-8-sig", "replace"))[0]
    return [f for f in findings if f.confidence != Confidence.HEURISTIC]


def _describe(commit: Commit, path: str = "") -> str:
    when = dt.datetime.fromtimestamp(commit.time, dt.UTC)
    text = f"{commit.sha[:10]} {when:%Y-%m-%d %H:%M} {commit.author} <{commit.email}> « {commit.subject} »"
    return evidence(f"{text} {path}".strip(), 300)


def analyze_history(root: Path, *, max_commits: int = 5000) -> Report:
    report = Report()
    try:
        code, output = git.run(
            root,
            "log",
            "--all",
            f"--max-count={max_commits + 1}",
            "--no-show-signature",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-status",
            "-z",
            f"--format={_FORMAT}",
        )
        if code != 0:
            report.skip(".git", "historique illisible (pas un dépôt git, ou aucun commit)")
            return report
        commits = parse_log(output)
        if len(commits) > max_commits:
            commits = commits[:max_commits]
            report.skip(".git", f"seuls les {max_commits} commits les plus récents ont été analysés")
        _branches(root, report)
        _commits(root, commits, report)
    except git.GitError as error:
        report.skip(".git", str(error))
    report.skip(".git", "signatures non vérifiées ; branches supprimées et dépôts distants non consultés")
    return report.normalized()


def _branches(root: Path, report: Report) -> None:
    code, output = git.run(
        root, "for-each-ref", "--format=%(refname)%00%(authoremail)", "refs/heads", "refs/remotes"
    )
    for line in output.decode("utf-8", "replace").splitlines() if code == 0 else []:
        name, _, email = line.partition("\x00")
        if _FAKE_DEPENDABOT.search(name):
            genuine = "dependabot[bot]" in email
            report.findings.append(
                Finding(
                    ".git",
                    "WS-GIT-002",
                    Confidence.HEURISTIC if genuine else Confidence.BEHAVIOR,
                    "Branche au format utilisé par des vers pour imiter Dependabot",
                    evidence(f"{name} {email}"),
                )
            )


def _commits(root: Path, commits: list[Commit], report: Report) -> None:
    bursts: dict[tuple[str, str, tuple[tuple[str, str], ...]], list[Commit]] = defaultdict(list)
    signs: dict[str, int] = defaultdict(int)
    touching: list[tuple[Commit, list[str]]] = []
    for commit in commits:
        targets = [p for status, p in commit.files if status != "D" and persistence.is_target(p)]
        if targets:
            touching.append((commit, targets))
            bursts[(commit.email, commit.subject, commit.files)].append(commit)
    signed = {commit.sha: _signed(root, commit.sha) for commit, _ in touching[:500]}
    for commit, _ in touching[:500]:
        signs[commit.email] += signed[commit.sha]
    for commit, targets in touching:
        ai_author = bool(_AI_NAMES.match(commit.author.strip()))
        for path in targets:
            suspicious = _suspicious_content(root, commit, path)
            if ai_author:
                report.findings.append(
                    Finding(
                        path,
                        "WS-GIT-001",
                        Confidence.BEHAVIOR if suspicious else Confidence.HEURISTIC,
                        "Commit au nom d'un assistant IA sur un fichier à exécution automatique",
                        _describe(commit),
                    )
                )
            if suspicious:
                report.findings.append(
                    Finding(
                        path,
                        "WS-GIT-004",
                        Confidence.BEHAVIOR,
                        "Commit contenant une exécution automatique suspecte (même si retirée depuis)",
                        _describe(commit, suspicious[0].evidence),
                    )
                )
        if signs[commit.email] >= 3 and not signed.get(commit.sha, True):
            report.findings.append(
                Finding(
                    targets[0],
                    "WS-GIT-005",
                    Confidence.HEURISTIC,
                    "Commit non signé d'un auteur qui signe d'habitude",
                    _describe(commit),
                )
            )
    for group in bursts.values():
        times = [c.time for c in group]
        if len(group) >= 5 and max(times) - min(times) <= 3600:
            report.findings.append(
                Finding(
                    group[0].files[0][1],
                    "WS-GIT-003",
                    Confidence.HEURISTIC,
                    f"Même changement répété {len(group)} fois en moins d'une heure",
                    _describe(group[0]),
                )
            )
