import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from wormsieve.core.parsing import ParseError, load_json, load_yaml, strip_jsonc
from wormsieve.inventory.lockfiles import (
    PARSERS,
    Package,
    chain_to,
    manifest_dependencies,
    parse_lockfile,
    split_spec,
)


def versions(filename: str, text: str) -> set[tuple[str, str]]:
    return {(p.name, p.version) for p in parse_lockfile(filename, text).packages}


def test_npm_lock_v3_and_chain() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"a": "^1"}, "devDependencies": {"d": "1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"@s/b": "^2"}, "integrity": "sha512-x"},
            "node_modules/a/node_modules/@s/b": {"version": "2.0.0", "resolved": "git+ssh://x/y"},
            "node_modules/d": {"version": "1.0.0"},
            "node_modules/linked": {"link": True},
            "packages/local": {"version": "0.0.0"},
        },
    }
    inventory = parse_lockfile("package-lock.json", json.dumps(lock))
    assert {(p.name, p.version) for p in inventory.packages} == {
        ("a", "1.0.0"),
        ("@s/b", "2.0.0"),
        ("d", "1.0.0"),
    }
    assert inventory.direct == ("a", "d")
    assert chain_to(inventory, "@s/b") == ["a", "@s/b"]
    assert chain_to(inventory, "absent") == []


def test_npm_lock_v1() -> None:
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "requires": {"b": "1"}, "dependencies": {"b": {"version": "1.1.0"}}},
            "g": {"version": "github:o/r#abc"},
        },
    }
    inventory = parse_lockfile("npm-shrinkwrap.json", json.dumps(lock))
    assert {(p.name, p.version) for p in inventory.packages} >= {("a", "1.0.0"), ("b", "1.1.0")}
    assert next(p for p in inventory.packages if p.name == "g").source == "github:o/r#abc"


def test_yarn_classic() -> None:
    text = """# yarn lockfile v1

"@s/a@^1.0.0", "@s/a@^1.1.0":
  version "1.1.0"
  resolved "https://registry.example/a.tgz#h"
  integrity sha512-x
  dependencies:
    b "^2"

b@^2:
  version "2.0.0"
"""
    assert versions("yarn.lock", text) == {("@s/a", "1.1.0"), ("b", "2.0.0")}
    assert chain_to(parse_lockfile("yarn.lock", text), "b") == ["@s/a", "b"]


def test_yarn_berry() -> None:
    text = """__metadata:
  version: 8
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    a: "npm:^1"
"a@npm:^1":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  checksum: abc
"g@https://x.example/g.tgz":
  version: 2.0.0
  resolution: "g@https://x.example/g.tgz"
"""
    inventory = parse_lockfile("yarn.lock", text)
    assert {(p.name, p.version) for p in inventory.packages} == {("a", "1.0.0"), ("g", "2.0.0")}
    assert inventory.direct == ("a",)


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("/a/1.0.0", ("a", "1.0.0")),
        ("/@s/a/1.0.0_peer@2", ("@s/a", "1.0.0")),
        ("/@s/a@1.0.0(peer@2.0.0)", ("@s/a", "1.0.0")),
        ("@s/a@1.0.0", ("@s/a", "1.0.0")),
    ],
)
def test_pnpm_keys(key: str, expected: tuple[str, str]) -> None:
    header = "lockfileVersion: x\ndependencies:\n  a: {}\npackages:\n"
    text = f"{header}  '{key}':\n    resolution: {{integrity: s}}\n"
    assert versions("pnpm-lock.yaml", text) == {expected}


def test_pnpm_v9_snapshots_and_tarball() -> None:
    text = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: s}}
  b@2.0.0: {resolution: {tarball: 'https://x.example/b.tgz'}}
snapshots:
  a@1.0.0:
    dependencies:
      b: 2.0.0
  b@2.0.0: {}
"""
    inventory = parse_lockfile("pnpm-lock.yaml", text)
    assert inventory.direct == ("a",)
    assert chain_to(inventory, "b") == ["a", "b"]
    assert next(p for p in inventory.packages if p.name == "b").source.startswith("https://")


def test_bun_lock() -> None:
    text = """{
  // comment
  "lockfileVersion": 1,
  "workspaces": { "": { "dependencies": { "a": "^1", } } },
  "packages": {
    "a": ["a@1.0.0", "", { "dependencies": { "b": "1" } }, "sha512-x"],
    "b": ["b@github:o/r#abc", {}],
    "w": ["w@workspace:packages/w"],
    "empty": [],
  },
}"""
    assert versions("bun.lock", text) == {("a", "1.0.0"), ("b", "github:o/r#abc")}


def test_python_cargo_go() -> None:
    poetry = '[[package]]\nname="a"\nversion="1"\n[package.dependencies]\nb="*"\n'
    uv = '[[package]]\nname="a"\nversion="1"\ndependencies=[{name="b"}]\nsource={git="https://x.example"}\n'
    assert versions("poetry.lock", poetry) == {("a", "1")}
    assert parse_lockfile("uv.lock", uv).packages[0].deps == ("b",)
    cargo = '[[package]]\nname="a"\nversion="1"\ndependencies=["b 2 (registry)"]\n'
    assert parse_lockfile("Cargo.lock", cargo).packages[0].deps == ("b",)
    go = "m v1.0.0 h1:x\nm v1.0.0/go.mod h1:y\nbad line\n"
    assert versions("go.sum", go) == {("m", "v1.0.0")}


def test_requirements() -> None:
    text = "# c\n-r other.txt\nDjango==5.0 --hash=sha256:x\nflask[async]>=2 # c\ngit+https://x.example/r#egg=r\n\n@bad\n"
    packages = parse_lockfile("requirements.txt", text).packages
    assert Package("django", "5.0", "pypi") in packages
    assert Package("flask", "", "pypi") in packages
    assert any(p.name == "r" and p.source.startswith("git+") for p in packages)


def test_manifest_and_spec() -> None:
    assert [d.name for d in manifest_dependencies({"dependencies": {"a": "1"}, "devDependencies": []})] == [
        "a"
    ]
    assert split_spec("@scope/only") == ("@scope/only", "")


def test_jsonc_keeps_strings() -> None:
    text = '{"url": "http://x//y", "s": "a\\"/*b*/,}", /* c */ "l": [1, 2,],}'
    assert load_json(text, jsonc=True) == {"url": "http://x//y", "s": 'a"/*b*/,}', "l": [1, 2]}
    assert strip_jsonc("1 /* open") == "1 "


@pytest.mark.parametrize("text", ["{", "[" * 100_000])
def test_bad_json(text: str) -> None:
    with pytest.raises(ParseError):
        load_json(text)


@pytest.mark.parametrize("text", ["a: &x [1]\nb: *x\n", "a: [", "[" * 3000])
def test_bad_or_hostile_yaml(text: str) -> None:
    with pytest.raises(ParseError):
        load_yaml(text)


@pytest.mark.parametrize("filename", ["package-lock.json", "Cargo.lock"])
def test_invalid_lockfile(filename: str) -> None:
    with pytest.raises(ParseError):
        parse_lockfile(filename, "{[ nope")


@settings(max_examples=150, deadline=None)
@given(st.sampled_from(sorted(PARSERS)), st.text(max_size=300))
def test_parsers_only_raise_parse_error(filename: str, text: str) -> None:
    try:
        parse_lockfile(filename, text)
    except ParseError:
        pass


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda children: (
        st.lists(children, max_size=3)
        | st.dictionaries(
            st.sampled_from(["packages", "dependencies", "a", "version", ""]), children, max_size=3
        )
    ),
    max_leaves=12,
)


@settings(max_examples=150, deadline=None)
@given(st.sampled_from(["package-lock.json", "bun.lock", "pnpm-lock.yaml"]), json_values)
def test_parsers_survive_wrong_shapes(filename: str, value: object) -> None:
    try:
        parse_lockfile(filename, json.dumps(value))
    except ParseError:
        pass
