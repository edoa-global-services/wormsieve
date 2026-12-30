import datetime as dt
import gzip
import io
import json
import tarfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from conftest import PAYLOAD, write

from wormsieve.core.archive import ArchiveError, ArchiveLimits, read_tgz
from wormsieve.core.models import Finding
from wormsieve.guard import capability_diff, registry, semver, typosquat, wrapper
from wormsieve.guard.policy import Allowance, Policy, PolicyError, load_policy
from wormsieve.guard.proxy import Gate, Mirror
from wormsieve.intel.feed import Feed

NOW = dt.datetime(2026, 12, 30, 12, tzinfo=dt.UTC)
BASE = registry.NPM_REGISTRY


def tgz(files: dict[str, str], extra: list[tarfile.TarInfo] | None = None) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(f"package/{name}")
            data = content.encode()
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for info in extra or []:
            archive.addfile(info)
    return gzip.compress(raw.getvalue(), mtime=0)


def version(name: str, number: str, **manifest: Any) -> dict[str, Any]:
    short = name.split("/")[-1]
    return {
        "name": name,
        "version": number,
        "dist": {"tarball": f"{BASE}/{name}/-/{short}-{number}.tgz"},
        **manifest,
    }


def packument(name: str, versions: dict[str, dict[str, Any]], ages: dict[str, int]) -> dict[str, Any]:
    return {
        "name": name,
        "dist-tags": {"latest": max(versions, key=lambda v: semver.parse(v) or (0, 0, 0, ""))},
        "versions": {v: version(name, v, **m) for v, m in versions.items()},
        "time": {v: (NOW - dt.timedelta(days=d)).isoformat() for v, d in ages.items()},
    }


class Registry:
    def __init__(self) -> None:
        self.documents = {
            "lib": packument(
                "lib", {"1.0.0": {}, "1.1.0": {}, "1.2.0": {}}, {"1.0.0": 90, "1.1.0": 30, "1.2.0": 1}
            ),
            "hooked": packument(
                "hooked", {"1.0.0": {"scripts": {"postinstall": "node x.js"}}}, {"1.0.0": 90}
            ),
            "evil-pkg": packument("evil-pkg", {"1.0.1": {}}, {"1.0.1": 90}),
            "sly": packument("sly", {"1.0.0": {}}, {"1.0.0": 90}),
        }
        self.archives = {
            "lib-1.0.0.tgz": tgz({"package.json": "{}"}),
            "lib-1.1.0.tgz": tgz({"package.json": "{}", "index.js": "1"}),
            "sly-1.0.0.tgz": tgz({"package.json": '{"scripts":{"preinstall":"node s.js"}}', "s.js": PAYLOAD}),
        }

    def __call__(self, url: str) -> bytes:
        tail = url.removeprefix(BASE + "/")
        if "/-/" in tail:
            return self.archives[tail.split("/-/")[1]]
        if tail not in self.documents:
            raise OSError("404")
        return json.dumps(self.documents[tail]).encode()


def rules(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings}


def gate(feed: Feed, *, enforce: bool = True, policy: Policy | None = None) -> Gate:
    made = Gate(feed, policy or Policy(), enforce=enforce, fetch=Registry(), now=NOW)
    made.base = "http://127.0.0.1:1/t"
    return made


def test_evaluate(feed: Feed) -> None:
    source = Registry()
    lib = source.documents["lib"]
    assert registry.evaluate("lib", "1.1.0", lib, feed, Policy(), NOW) == []
    assert rules(registry.evaluate("lib", "1.2.0", lib, feed, Policy(), NOW)) == {"WS-GRD-001"}
    assert rules(registry.evaluate("lib", "9.9.9", lib, feed, Policy(), NOW)) == {"WS-GRD-001"}
    allowed = Policy(
        exceptions=(
            Allowance("lib", "1.2.0", "urgent", NOW.date()),
            Allowance("evil-pkg", "1.0.1", "no", NOW.date()),
        )
    )
    assert registry.evaluate("lib", "1.2.0", lib, feed, allowed, NOW) == []
    evil = source.documents["evil-pkg"]
    assert rules(registry.evaluate("evil-pkg", "1.0.1", evil, feed, allowed, NOW)) == {"WS-GRD-002"}
    remote = packument("r", {"1.0.0": {"dependencies": {"g": "github:o/r"}}}, {"1.0.0": 9})
    assert rules(registry.evaluate("r", "1.0.0", remote, feed, Policy(), NOW)) == {"WS-GRD-004"}
    known = packument("esbuild", {"1.0.0": {"scripts": {"postinstall": "node install.js"}}}, {"1.0.0": 9})
    assert not registry.blocks(registry.evaluate("esbuild", "1.0.0", known, feed, Policy(), NOW))


def test_tarball_inspection(feed: Feed) -> None:
    source = Registry()
    found = registry.inspect_tarball("sly", "1.0.0", source.archives["sly-1.0.0.tgz"], feed, Policy(), NOW)
    assert rules(found) == {"WS-GRD-002", "WS-GRD-003"}
    assert registry.blocks(registry.inspect_tarball("x", "1", b"not gzip", feed, Policy(), NOW))


def test_archive_defences() -> None:
    link = tarfile.TarInfo("package/l")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    assert read_tgz(tgz({"a": "1"}, [link])) == {"a": b"1"}
    with pytest.raises(ArchiveError, match="dangereux"):
        read_tgz(tgz({"../x": "1"}))
    with pytest.raises(ArchiveError, match="volumineuse"):
        read_tgz(tgz({"a": "1"}), ArchiveLimits(max_compressed=5))
    with pytest.raises(ArchiveError, match="décompressée"):
        read_tgz(tgz({"a": "1" * 100_000}), ArchiveLimits(max_expanded=1000))
    with pytest.raises(ArchiveError, match="trop de fichiers"):
        read_tgz(tgz({"a": "1", "b": "2"}), ArchiveLimits(max_members=1))
    with pytest.raises(ArchiveError, match="double"):
        read_tgz(tgz({"a": "1", "./a": "2"}))


def test_mirror_filters_versions(feed: Feed) -> None:
    served = gate(feed).filtered("lib")
    assert set(served["versions"]) == {"1.0.0", "1.1.0"}
    assert served["dist-tags"] == {"latest": "1.1.0"}
    assert served["versions"]["1.0.0"]["dist"]["tarball"].startswith("http://127.0.0.1:1/t/lib/-/")
    assert set(gate(feed, enforce=False).filtered("lib")["versions"]) == {"1.0.0", "1.1.0", "1.2.0"}
    assert gate(feed).filtered("evil-pkg")["versions"] == {}


def test_mirror_checks_archives(feed: Feed) -> None:
    strict = gate(feed)
    assert strict.tarball("lib", "lib-1.1.0.tgz")[0] == 200
    assert strict.tarball("lib", "lib-1.2.0.tgz") == (403, b"")
    assert strict.tarball("sly", "sly-1.0.0.tgz") == (403, b"")
    assert strict.tarball("lib", "lib-7.0.0.tgz")[0] == 404
    assert "sly@1.0.0" in strict.journal
    lenient = gate(feed, enforce=False)
    assert lenient.tarball("sly", "sly-1.0.0.tgz")[0] == 200 and lenient.journal


def test_mirror_over_http(feed: Feed) -> None:
    made = gate(feed)
    with Mirror(made):
        with urllib.request.urlopen(f"{made.base}/lib") as response:  # noqa: S310
            assert "1.1.0" in json.load(response)["versions"]
        for url, status in (
            (f"{made.base}/absent", 502),
            (f"{made.base}/a/b", 404),
            (made.base.rsplit("/", 1)[0] + "/wrong/lib", 404),
        ):
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(url)  # noqa: S310
            assert caught.value.code == status
    assert made.errors == ["absent : OSError"]
    assert made.respond("@s/..")[0] == 404 and made.respond("../-/x")[0] == 404


def fake_npm(lock: dict[str, str], manifest: dict[str, str]) -> wrapper.Runner:
    calls: list[list[str]] = []

    def run(command: list[str], cwd: Path) -> int:
        calls.append(command)
        base = next(a for a in command if a.startswith("--registry=")).removeprefix("--registry=").rstrip("/")
        packages: dict[str, Any] = {"": {"dependencies": manifest}}
        for name, number in lock.items():
            packages[f"node_modules/{name}"] = {
                "version": number,
                "resolved": f"{base}/{name}/-/{name}-{number}.tgz",
            }
        write(cwd, "package.json", {"dependencies": manifest})
        write(cwd, "package-lock.json", {"lockfileVersion": 3, "packages": packages})
        return 0

    run.calls = calls  # type: ignore[attr-defined]
    return run


def guarded(project: Path, feed: Feed, args: list[str], **options: Any) -> wrapper.Outcome:
    options.setdefault("runner", fake_npm({"lib": "1.1.0"}, {"lib": "^1"}))
    return wrapper.guard_npm(
        project, args, feed, fetch=Registry(), npm="npm", home=project / "home", now=NOW, **options
    )


def test_simulation_leaves_project_untouched(tmp_path: Path, feed: Feed) -> None:
    write(tmp_path, "package.json", {"dependencies": {}})
    before = (tmp_path / "package.json").read_bytes()
    runner = fake_npm({"lib": "1.2.0", "gone": "1.0.0"}, {"lib": "^1"})
    outcome = guarded(tmp_path, feed, ["install", "lib"], runner=runner)
    assert rules(outcome.findings) == {"WS-GRD-001"}
    assert (tmp_path / "package.json").read_bytes() == before
    assert not (tmp_path / "package-lock.json").exists() and not outcome.installed
    command = runner.calls[0]  # type: ignore[attr-defined]
    assert {"--ignore-scripts", "--allow-git=none", "--package-lock-only"} <= set(command)


def test_apply_needs_confirmation_and_restores_urls(tmp_path: Path, feed: Feed) -> None:
    write(tmp_path, "package.json", {"dependencies": {}})
    refused = guarded(tmp_path, feed, ["install", "lib"], apply=True)
    assert not refused.installed and not (tmp_path / "package-lock.json").exists()
    done = guarded(tmp_path, feed, ["install", "lib"], apply=True, confirm=lambda _q: True)
    lock = (tmp_path / "package-lock.json").read_text(encoding="utf-8")
    assert done.installed and BASE in lock and "127.0.0.1" not in lock


@pytest.mark.parametrize(
    ("name", "content"),
    [
        (".npmrc", "@corp:registry=https://other.example/\n"),
        ("package.json", '{"dependencies":{"g":"github:o/r"}}'),
        (
            "package-lock.json",
            '{"packages":{"node_modules/a":{"version":"1","resolved":"https://x.example/a.tgz"}}}',
        ),
    ],
)
def test_bypasses_are_refused_before_npm(tmp_path: Path, feed: Feed, name: str, content: str) -> None:
    write(tmp_path, name, content)
    runner = fake_npm({}, {})
    outcome = guarded(tmp_path, feed, ["ci"], runner=runner)
    assert outcome.exit_code == 1 and rules(outcome.findings) == {"WS-GRD-004"}
    assert runner.calls == []  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["run", "x"],
        ["install", "--registry=https://x.example"],
        ["install", "--no-ignore-scripts"],
        ["install", "-g", "x"],
        ["install", "github:o/r"],
        ["install", "o/r"],
        ["install", "./dir"],
        ["install", "x@https://x.example/a.tgz"],
        ["install", "x@npm:y"],
        ["install", "git+ssh://h/r"],
    ],
)
def test_dangerous_arguments_are_refused(args: list[str]) -> None:
    with pytest.raises(wrapper.Refused):
        wrapper.split_arguments(args, Policy())


def test_accepted_arguments() -> None:
    assert wrapper.split_arguments(["add", "-D", "@s/a@^1", "b"], Policy()) == (
        "add",
        ["-D"],
        ["@s/a@^1", "b"],
    )
    assert wrapper.split_arguments(["install", "o/r"], Policy(allow_remote=frozenset({"o/r"})))


def test_guard_errors(tmp_path: Path, feed: Feed, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, "package.json", "{ nope")
    with pytest.raises(wrapper.Refused, match="illisible"):
        guarded(tmp_path, feed, ["install"])
    monkeypatch.setattr("wormsieve.guard.tools.find_tool", lambda *_: None)
    with pytest.raises(wrapper.Refused, match="introuvable"):
        wrapper.guard_npm(tmp_path, ["install"], feed)


def test_failed_npm_and_unknown_package(tmp_path: Path, feed: Feed) -> None:
    write(tmp_path, "package.json", {})
    failed = guarded(tmp_path, feed, ["install"], runner=lambda *_: 1)
    assert failed.exit_code == 1 and any("échoué" in n for n in failed.notes)
    unknown = guarded(tmp_path, feed, ["install"], runner=fake_npm({"nowhere": "1.0.0"}, {"nowhere": "1"}))
    assert any("indisponibles" in f.message for f in unknown.findings)


def test_policy_file(tmp_path: Path) -> None:
    good = write(
        tmp_path,
        "p.toml",
        'min_age_days = 7\nallow_remote = ["o/r"]\n[[exception]]\n'
        'name="a"\nversion="1"\nreason="correctif"\nexpires=2027-01-01\n',
    )
    policy = load_policy(good)
    assert policy.min_age_days == 7 and policy.excepted("a", "1", NOW.date())
    assert not policy.excepted("a", "1", dt.date(2027, 2, 1))
    for bad in (
        '[[exception]]\nname="a"\nversion="1"\n',
        "min_age_days = -1",
        "[",
        '[[exception]]\nreason="x"\nexpires=2027-01-01\n',
    ):
        with pytest.raises(PolicyError):
            load_policy(write(tmp_path, "bad.toml", bad))


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("loadsh", "lodash"),
        ("1odash", "lodash"),
        ("expresss", "express"),
        ("cross_env", "cross-env"),
        ("types-node", "@types/node"),
        ("@typos/node", "@types/node"),
        ("lоdash", "lodash"),
        ("node-types", "@types/node"),
    ],
)
def test_typosquats(name: str, target: str) -> None:
    found = typosquat.imitated(name, typosquat.popular_names())
    assert found is not None and found[0] == target


@pytest.mark.parametrize("name", ["lodash", "my-own-private-tool", "preact", "ws", "vue", "@corp/thing"])
def test_legitimate_names(name: str) -> None:
    assert typosquat.imitated(name, typosquat.popular_names()) is None


def test_recent_typosquat() -> None:
    found = typosquat.check("x", "loadsh", typosquat.popular_names(), NOW, NOW)
    assert "récent" in found[0].message


def test_capability_diff() -> None:
    old = {"index.js": b"const fs = require('fs'); this.eval(1)", "a.d.ts": b"eval(x)"}
    new = {
        **old,
        "s.mjs": b"import cp from 'node:child_process'; fetch(u); process.env.X; p + '/.npmrc'",
        "n.node": b"\x00",
    }
    added = {f.message.split(" : ")[1] for f in capability_diff.diff("lib", old, new)}
    assert added == {
        "processus enfants",
        "réseau",
        "variables d'environnement",
        "fichiers d'identifiants",
        "binaire compilé",
    }
    assert capability_diff.diff("lib", new, new) == []


def test_semver() -> None:
    assert semver.at_least("12.0.1", "12.0.0") and not semver.at_least("11.13.0", "11.14.0")
    assert not semver.at_least("", "1.0.0") and semver.parse("nope") is None


def test_large_responses_are_not_truncated(feed: Feed) -> None:
    made = gate(feed)
    body = json.dumps(packument("big", {"1.0.0": {"readme": "a" * 900_000}}, {"1.0.0": 90}))
    made.fetch = lambda _url: body.encode()
    with Mirror(made):
        for headers in ({}, {"Connection": "close"}):
            request = urllib.request.Request(f"{made.base}/big", headers=headers)  # noqa: S310
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
                assert len(json.load(response)["versions"]["1.0.0"]["readme"]) == 900_000


def test_refused_newest_version_is_explained(feed: Feed) -> None:
    made = gate(feed)
    made.filtered("lib")
    assert rules(made.journal["lib@1.2.0"]) == {"WS-GRD-001"}


def test_only_unexpected_server_errors_are_kept(feed: Feed) -> None:
    made = gate(feed)
    mirror = Mirror(made)
    for error in (ConnectionResetError(), ValueError()):
        try:
            raise error
        except (ConnectionResetError, ValueError):
            mirror.server.handle_error(None, None)
    mirror.server.server_close()
    assert made.errors == ["miroir : ValueError"]
