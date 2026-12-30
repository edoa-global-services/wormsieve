"""Locate and query installed tools without ever running something from the analysed project."""

import os
import subprocess
import tempfile
from pathlib import Path


def find_tool(name: str, project: Path, path_value: str | None = None) -> str | None:
    """Like `which`, but ignores relative PATH entries, the current directory and the project."""
    project = project.resolve()
    extensions = (".exe", ".cmd", ".bat") if os.name == "nt" else ("",)
    for entry in (path_value if path_value is not None else os.environ.get("PATH", "")).split(os.pathsep):
        directory = Path(entry.strip('"'))
        if not entry or not directory.is_absolute() or directory.resolve().is_relative_to(project):
            continue
        for extension in extensions:
            candidate = directory / (name + extension)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def safe_env() -> dict[str, str]:
    """Environment without npm overrides, and without the Windows current-directory lookup."""
    env = {k: v for k, v in os.environ.items() if not k.lower().startswith("npm_config_")}
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    env["COREPACK_ENABLE_DOWNLOAD_PROMPT"] = "0"
    return env


def tool_version(name: str, project: Path) -> str:
    """Run `<tool> --version` from an empty directory, so that no project setting is honoured."""
    executable = find_tool(name, project)
    if not executable:
        return ""
    with tempfile.TemporaryDirectory() as neutral:
        try:
            done = subprocess.run(  # noqa: S603 - resolved outside the project, fixed argument
                [executable, "--version"],
                cwd=neutral,
                env=safe_env(),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return ""
    return done.stdout.strip().removeprefix("v") if done.returncode == 0 else ""
