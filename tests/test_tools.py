import datetime as dt
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import write

from wormsieve import cli
from wormsieve.guard import config_doctor, precommit, registry, tools, wrapper

FULL = {"npm": "12.2.3", "pnpm": "12.0.0", "yarn": "4.14.0", "bun": "1.3.5"}


def proposals(project: Path, versions: dict[str, str]) -> dict[str, str]:
    advice, problems = config_doctor.diagnose(project, versions)
    assert problems == []
    return {a.setting: a.suggestion for a in advice}


def test_npm_doctor(tmp_path: Path) -> None:
    write(tmp_path, "package.json", {})
    old = proposals(tmp_path, {"npm": "11.13.0"})
    assert old["min-release-age"] == "min-release-age=3" and old["allow-git"] == "allow-git=none"
    assert old["allow-remote"] == "" and old["strict-allow-scripts"] == ""  # not available in 11.13
    assert old["ignore-scripts"] and old["version"] and old["lockfile"]
    write(tmp_path, "package-lock.json", {})
    write(tmp_path, ".npmrc", "# c\nmin-release-age=5\nstrict-allow-scripts=true\nallow-git=all\n")
    assert proposals(tmp_path, {"npm": "12.2.3"}) == {"allow-git": "allow-git=none"}
    unknown = proposals(tmp_path, {})
    assert all(value == "" for value in unknown.values())


def test_other_managers(tmp_path: Path) -> None:
    write(tmp_path, "pnpm-workspace.yaml", "allowBuilds:\n  '*': true\nstrictDepBuilds: false\n")
    write(tmp_path, ".yarnrc.yml", "enableScripts: true\n")
    write(tmp_path, "bunfig.toml", "[install]\nminimumReleaseAge = 10\n")
    write(tmp_path, "package.json", {"trustedDependencies": ["a"]})
    found = proposals(tmp_path, FULL)
    assert found["minimumReleaseAge"] == "minimumReleaseAge: 4320" and found["allowBuilds"]
    assert found["npmMinimalAgeGate"] and found["enableScripts"] == "enableScripts: false"
    assert found["enableHardenedMode"] == ""  # introduction version not confirmed
    assert found["install.minimumReleaseAge"] and "trustedDependencies" in found
    assert proposals(tmp_path, {"pnpm": "10.0.0", "yarn": "4.0.0", "bun": "1.2.0"})["minimumReleaseAge"] == ""


def test_good_settings_and_broken_files(tmp_path: Path) -> None:
    write(tmp_path, ".yarnrc.yml", 'npmMinimalAgeGate: "3d"\nenableHardenedMode: true\n')
    assert proposals(tmp_path, {"yarn": "4.14.0"}) == {}
    write(tmp_path, "bunfig.toml", "[")
    write(tmp_path, "pnpm-workspace.yaml", "a: [")
    assert len(config_doctor.diagnose(tmp_path, FULL)[1]) == 2
    assert config_doctor.detect_managers(tmp_path / "none") == []


def test_tool_lookup_ignores_project(tmp_path: Path) -> None:
    project, system = tmp_path / "project", tmp_path / "system"
    name = "npm.cmd" if os.name == "nt" else "npm"
    for directory in (project, system):
        write(directory, name, "inert").chmod(0o755)
    path_value = os.pathsep.join(["", ".", str(project), str(system)])
    assert tools.find_tool("npm", project, path_value) == str(system / name)
    assert (
        tools.find_tool("absent-tool", project) is None and tools.tool_version("absent-tool", project) == ""
    )
    assert not any(k.lower().startswith("npm_config_") for k in tools.safe_env())


def test_tool_version(tmp_path: Path) -> None:
    assert tools.tool_version("git", tmp_path).startswith("git version")


def git(root: Path, *args: str) -> None:
    executable = shutil.which("git")
    assert executable
    subprocess.run(  # noqa: S603
        [
            executable,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",  # noqa: S603
            "commit.gpgsign=false",
            *args,
        ],
        cwd=root,
        check=True,
        capture_output=True,
    )


HOOK = {"hooks": {"SessionStart": [{"hooks": [{"command": "node .claude/setup.mjs"}]}]}}


def test_precommit_blocks_only_new_hooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    git(tmp_path, "init", "-q")
    write(tmp_path, ".claude/settings.json", HOOK)
    write(tmp_path, "src/a.js", "1")
    git(tmp_path, "add", "-A")
    assert {f.rule_id for f in precommit.check_staged(tmp_path)} == {"WS-PER-001", "WS-PRE-001"}
    monkeypatch.chdir(tmp_path)
    assert cli.main(["hook", "run"]) == 1
    git(tmp_path, "commit", "-qm", "x", "--no-verify")
    write(tmp_path, ".claude/settings.json", {**HOOK, "model": "x"})
    git(tmp_path, "add", "-A")
    assert precommit.check_staged(tmp_path) == []
    assert cli.main(["hook", "run"]) == 0


def test_hook_install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(precommit.HookError):
        precommit.check_staged(tmp_path)
    with pytest.raises(precommit.HookError, match="introuvable"):
        precommit.install(tmp_path, confirmed=True)
    git(tmp_path, "init", "-q")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["hook", "install"]) == 0
    assert cli.main(["hook", "install", "--apply"]) == 2  # no terminal: cannot be confirmed
    assert not (tmp_path / ".git/hooks/pre-commit").exists()
    monkeypatch.setattr(cli, "ask", lambda _q: True)
    assert cli.main(["hook", "install", "--apply"]) == 0
    assert cli.main(["hook", "install", "--apply"]) == 2


def test_cli_doctor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tools, "tool_version", lambda *_: "12.2.3")
    write(tmp_path, "package.json", {})
    assert cli.main(["doctor", str(tmp_path)]) == 1
    assert "min-release-age=3" in capsys.readouterr().out
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli.main(["doctor", str(empty)]) == 0


def test_cli_npm(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main(["npm", "run", "x"]) == 2
    assert cli.main(["npm", "--policy", "absent.toml", "install"]) == 2

    def fake(*_: object, **__: object) -> wrapper.Outcome:
        from wormsieve.core.models import Confidence, Finding

        return wrapper.Outcome([Finding("a", "WS-GRD-001", Confidence.BEHAVIOR, "m", "e")] * 201, ["note"], 0)

    monkeypatch.setattr(wrapper, "guard_npm", fake)
    assert cli.main(["npm", "install"]) == 0
    out = capsys.readouterr().out
    assert "comportement fort" in out and "1 autres" in out and "note" in out


def test_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _p: " Oui ")
    assert cli.ask("?")


def test_fetch_refuses_plain_http(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(OSError, match="https"):
        registry.https_fetch("http://x.example")
    import io

    monkeypatch.setattr("urllib.request.urlopen", lambda *_a, **_k: io.BytesIO(b"abc"))
    assert registry.https_fetch("https://x.example") == b"abc"
    with pytest.raises(OSError, match="volumineuse"):
        registry.https_fetch("https://x.example", limit=2)
    assert registry.published_at({"time": {"1": "2026-01-01T00:00:00"}}, "1") == dt.datetime(
        2026, 1, 1, tzinfo=dt.UTC
    )


def test_output_survives_a_limited_console(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    raw = io.BytesIO()
    monkeypatch.setattr("sys.stdout", io.TextIOWrapper(raw, encoding="cp1252"))
    monkeypatch.setattr(tools, "tool_version", lambda *_: "11.0.0")
    write(tmp_path, "package.json", {})
    assert cli.main(["doctor", str(tmp_path)]) == 1
    cli.say("é \u2192 \u4e2d")
