"""Manifest and lockfile parsers, and the transitive dependency graph."""

import re
import tomllib
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from wormsieve.core.parsing import ParseError, as_dict, as_list, as_str, load_json, load_yaml

_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


@dataclass(frozen=True, order=True)
class Package:
    name: str
    version: str
    ecosystem: str
    source: str = ""
    integrity: str = ""
    deps: tuple[str, ...] = ()


@dataclass(frozen=True)
class Inventory:
    packages: tuple[Package, ...]
    direct: tuple[str, ...] = ()


@dataclass(frozen=True)
class Dependency:
    name: str
    spec: str
    section: str


def manifest_dependencies(data: Any) -> list[Dependency]:
    manifest = as_dict(data)
    return [
        Dependency(name, as_str(spec), section)
        for section in _DEP_SECTIONS
        for name, spec in as_dict(manifest.get(section)).items()
    ]


def split_spec(key: str) -> tuple[str, str]:
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3')."""
    at = key.find("@", 1)
    return (key, "") if at == -1 else (key[:at], key[at + 1 :])


def _dep_names(entry: dict[str, Any]) -> tuple[str, ...]:
    names: set[str] = set()
    for section in ("dependencies", "optionalDependencies", "peerDependencies", "requires"):
        names.update(as_dict(entry.get(section)))
    return tuple(sorted(names))


def parse_npm_lock(text: str) -> Inventory:
    data = as_dict(load_json(text))
    packages: list[Package] = []
    direct: set[str] = set()
    if "packages" in data:
        for path, raw in as_dict(data["packages"]).items():
            entry = as_dict(raw)
            if path == "":
                direct.update(_dep_names(entry), as_dict(entry.get("devDependencies")))
                continue
            if "node_modules/" not in path or entry.get("link"):
                continue
            name = as_str(entry.get("name")) or path.rsplit("node_modules/", 1)[1]
            packages.append(
                Package(
                    name,
                    as_str(entry.get("version")),
                    "npm",
                    as_str(entry.get("resolved")),
                    as_str(entry.get("integrity")),
                    _dep_names(entry),
                )
            )
    else:  # lockfileVersion 1: nested "dependencies"
        direct.update(as_dict(data.get("dependencies")))
        queue = deque([data])
        while queue:
            for name, raw in as_dict(queue.popleft().get("dependencies")).items():
                entry = as_dict(raw)
                version = as_str(entry.get("version"))
                source = as_str(entry.get("resolved")) or (version if ":" in version else "")
                requires = tuple(sorted(as_dict(entry.get("requires"))))
                packages.append(
                    Package(name, version, "npm", source, as_str(entry.get("integrity")), requires)
                )
                queue.append(entry)
    return Inventory(tuple(sorted(set(packages))), tuple(sorted(direct)))


def _parse_yarn_classic(text: str) -> Inventory:
    packages: list[Package] = []
    name, fields, deps, in_deps = "", dict[str, str](), list[str](), False

    def flush() -> None:
        if name:
            packages.append(
                Package(
                    name,
                    fields.get("version", ""),
                    "npm",
                    fields.get("resolved", ""),
                    fields.get("integrity", ""),
                    tuple(sorted(set(deps))),
                )
            )

    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line.startswith(" "):
            flush()
            first = line.rstrip(":").split(",")[0].strip().strip('"')
            name, fields, deps, in_deps = split_spec(first)[0], {}, [], False
        elif line.startswith("    ") and in_deps:
            deps.append(line.split()[0].strip('"'))
        else:
            key, _, value = line.strip().partition(" ")
            in_deps = key.rstrip(":") in ("dependencies", "optionalDependencies")
            fields[key] = value.strip().strip('"')
    flush()
    return Inventory(tuple(sorted(set(packages))))


def parse_yarn_lock(text: str) -> Inventory:
    if "__metadata:" not in text:
        return _parse_yarn_classic(text)
    packages: list[Package] = []
    direct: set[str] = set()
    for key, raw in as_dict(load_yaml(text)).items():
        entry = as_dict(raw)
        if key == "__metadata":
            continue
        name, spec = split_spec(key.split(",")[0].strip())
        if spec.startswith("workspace:"):
            direct.update(_dep_names(entry))
            continue
        resolution = split_spec(as_str(entry.get("resolution")))[1]
        source = "" if resolution.startswith("npm:") else resolution
        packages.append(
            Package(
                name,
                str(entry.get("version", "")),
                "npm",
                source,
                as_str(entry.get("checksum")),
                _dep_names(entry),
            )
        )
    return Inventory(tuple(sorted(set(packages))), tuple(sorted(direct)))


def _pnpm_key(key: str) -> tuple[str, str]:
    key = key.split("(", 1)[0]
    if key.startswith("/"):
        key = key[1:]
        match = re.fullmatch(r"((?:@[^/]+/)?[^/@]+)/([^/]+)", key)  # lockfile v5: /name/version
        if match:
            return match.group(1), match.group(2).split("_", 1)[0]
    return split_spec(key)


def parse_pnpm_lock(text: str) -> Inventory:
    data = as_dict(load_yaml(text))
    edges: dict[tuple[str, str], set[str]] = {}
    for section in ("packages", "snapshots"):
        for key, raw in as_dict(data.get(section)).items():
            edges.setdefault(_pnpm_key(key), set()).update(_dep_names(as_dict(raw)))
    packages: list[Package] = []
    for (name, version), deps in edges.items():
        source = version if ":" in version else ""
        for key, raw in as_dict(data.get("packages")).items():
            if _pnpm_key(key) == (name, version):
                resolution = as_dict(as_dict(raw).get("resolution"))
                source = as_str(resolution.get("tarball")) or as_str(resolution.get("repo")) or source
                break
        packages.append(Package(name, version, "npm", source, "", tuple(sorted(deps))))
    direct: set[str] = set()
    for raw in [data, *as_dict(data.get("importers")).values()]:
        for section in _DEP_SECTIONS:
            direct.update(as_dict(as_dict(raw).get(section)))
    return Inventory(tuple(sorted(set(packages))), tuple(sorted(direct)))


def parse_bun_lock(text: str) -> Inventory:
    data = as_dict(load_json(text, jsonc=True))
    packages: list[Package] = []
    for raw in as_dict(data.get("packages")).values():
        entry = as_list(raw)
        if not entry:
            continue
        name, version = split_spec(as_str(entry[0]))
        if version.startswith("workspace:"):
            continue
        meta = next((as_dict(item) for item in entry[1:] if isinstance(item, dict)), {})
        integrity = next((i for i in entry[1:] if isinstance(i, str) and i.startswith("sha")), "")
        source = version if ":" in version else ""
        packages.append(Package(name, version, "npm", source, integrity, _dep_names(meta)))
    direct: set[str] = set()
    for workspace in as_dict(data.get("workspaces")).values():
        for section in _DEP_SECTIONS:
            direct.update(as_dict(as_dict(workspace).get(section)))
    return Inventory(tuple(sorted(set(packages))), tuple(sorted(direct)))


def _toml(text: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError) as error:
        raise ParseError(f"TOML invalide ({type(error).__name__})") from error


def parse_python_lock(text: str) -> Inventory:
    """poetry.lock and uv.lock."""
    packages: list[Package] = []
    for raw in as_list(_toml(text).get("package")):
        entry = as_dict(raw)
        dependencies = entry.get("dependencies")
        if isinstance(dependencies, list):
            deps = tuple(sorted(as_str(as_dict(item).get("name")) for item in dependencies))
        else:
            deps = tuple(sorted(as_dict(dependencies)))
        source = as_dict(entry.get("source"))
        remote = as_str(source.get("git")) or as_str(source.get("url"))
        packages.append(
            Package(as_str(entry.get("name")), as_str(entry.get("version")), "pypi", remote, "", deps)
        )
    return Inventory(tuple(sorted(set(packages))))


def parse_cargo_lock(text: str) -> Inventory:
    packages: list[Package] = []
    for raw in as_list(_toml(text).get("package")):
        entry = as_dict(raw)
        deps = tuple(sorted(as_str(d).split(" ")[0] for d in as_list(entry.get("dependencies"))))
        packages.append(
            Package(
                as_str(entry.get("name")),
                as_str(entry.get("version")),
                "cargo",
                as_str(entry.get("source")),
                as_str(entry.get("checksum")),
                deps,
            )
        )
    return Inventory(tuple(sorted(set(packages))))


def parse_requirements(text: str) -> Inventory:
    packages: list[Package] = []
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-r", "-c", "--")):
            continue
        if re.match(r"(?:-e\s+)?(?:git\+|https?://)", line):
            url = line.removeprefix("-e").strip()
            packages.append(Package(url.rsplit("#egg=", 1)[-1], "", "pypi", url))
            continue
        match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==\s*([^\s;\\]+))?", line)
        if match:
            packages.append(Package(match.group(1).lower(), match.group(2) or "", "pypi"))
    return Inventory(tuple(sorted(set(packages))))


def parse_go_sum(text: str) -> Inventory:
    packages = {
        Package(parts[0], parts[1].removesuffix("/go.mod"), "go")
        for parts in (line.split() for line in text.splitlines())
        if len(parts) == 3
    }
    return Inventory(tuple(sorted(packages)))


PARSERS: dict[str, Callable[[str], Inventory]] = {
    "package-lock.json": parse_npm_lock,
    "npm-shrinkwrap.json": parse_npm_lock,
    ".package-lock.json": parse_npm_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "bun.lock": parse_bun_lock,
    "requirements.txt": parse_requirements,
    "poetry.lock": parse_python_lock,
    "uv.lock": parse_python_lock,
    "Cargo.lock": parse_cargo_lock,
    "go.sum": parse_go_sum,
}


def parse_lockfile(filename: str, text: str) -> Inventory:
    try:
        return PARSERS[filename](text)
    except ParseError:
        raise
    except (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError) as error:
        raise ParseError(f"{filename} illisible ({type(error).__name__})") from error


def chain_to(inventory: Inventory, name: str) -> list[str]:
    """Shortest chain from a direct dependency (or a root) to `name`: why it is installed."""
    edges: dict[str, set[str]] = {}
    for package in inventory.packages:
        edges.setdefault(package.name, set()).update(package.deps)
    if name not in edges:
        return []
    depended = {dep for deps in edges.values() for dep in deps}
    roots = sorted(set(inventory.direct) & set(edges)) or sorted(set(edges) - depended)
    queue: deque[list[str]] = deque([root] for root in roots)
    seen = set(roots)
    while queue:
        chain = queue.popleft()
        if chain[-1] == name:
            return chain
        for dep in sorted(edges.get(chain[-1], ())):
            if dep not in seen:
                seen.add(dep)
                queue.append([*chain, dep])
    return [name]
