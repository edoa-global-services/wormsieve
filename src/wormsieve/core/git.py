"""Run read-only git commands on a repository that may be hostile."""

import subprocess
from pathlib import Path

from wormsieve.guard import tools

# Settings that let a repository make plain git commands run a program.
_SAFE = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.quotepath=off",
    "-c",
    "log.showSignature=false",
)


class GitError(Exception):
    pass


def run(root: Path, *arguments: str) -> tuple[int, bytes]:
    executable = tools.find_tool("git", root)
    if not executable:
        raise GitError("git introuvable hors du dépôt")
    env = tools.safe_env()
    env["GIT_NO_LAZY_FETCH"] = "1"  # a partial clone must not contact its remote
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        done = subprocess.run(  # noqa: S603 - resolved outside the repository
            [executable, *_SAFE, *arguments],
            cwd=root,
            env=env,
            capture_output=True,
            check=False,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GitError(f"git a échoué ({type(error).__name__})") from error
    return done.returncode, done.stdout
