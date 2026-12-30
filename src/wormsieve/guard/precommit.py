"""Git pre-commit check: block a commit that adds an auto-executing agent or editor hook."""

from pathlib import Path

from wormsieve.core import git
from wormsieve.core.models import Confidence, Finding
from wormsieve.core.redact import neutralize
from wormsieve.detect import persistence

_MARKER = "# installed by wormsieve"
_HOOK = f"#!/bin/sh\n{_MARKER}\nexec wormsieve hook run\n"


class HookError(Exception):
    pass


def _git(root: Path, *arguments: str) -> tuple[int, bytes]:
    try:
        return git.run(root, *arguments)
    except git.GitError as error:
        raise HookError(str(error)) from error


def _findings(path: str, content: bytes) -> list[Finding]:
    return persistence.analyze_file(neutralize(path), content.decode("utf-8-sig", "replace"))[0]


def check_staged(root: Path) -> list[Finding]:
    """Findings present in the staged version of a file and absent from the last commit."""
    code, output = _git(
        root,
        "diff",
        "--cached",
        "--name-only",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--diff-filter=AM",
        "-z",
    )
    if code != 0:
        raise HookError("lecture de l'index impossible")
    findings: list[Finding] = []
    for path in output.decode("utf-8", "surrogateescape").split("\0"):
        if not path or not persistence.is_target(path):
            continue
        code, staged = _git(root, "cat-file", "blob", f":{path}")
        if code != 0:
            raise HookError(f"contenu indexé illisible : {neutralize(path)}")
        previous_code, previous = _git(root, "cat-file", "blob", f"HEAD:{path}")
        old = set(_findings(path, previous)) if previous_code == 0 else set()
        findings += [f for f in _findings(path, staged) if f not in old]
    added = sorted(set(findings))
    if added:
        added.append(
            Finding(".git", "WS-PRE-001", Confidence.BEHAVIOR, "Le commit ajoute une exécution automatique")
        )
    return added


def install(root: Path, *, confirmed: bool) -> Path:
    """Write the hook. Never replaces an existing one."""
    hooks = root / ".git" / "hooks"
    if not hooks.is_dir() or hooks.is_symlink():
        raise HookError("dossier .git/hooks introuvable")
    target = hooks / "pre-commit"
    if target.exists() or target.is_symlink():
        raise HookError("un hook pre-commit existe déjà : ajouter `wormsieve hook run` à la main")
    if not confirmed:
        raise HookError("non confirmé : rien n'a été écrit")
    target.write_text(_HOOK, encoding="utf-8", newline="\n")
    target.chmod(0o755)
    return target
