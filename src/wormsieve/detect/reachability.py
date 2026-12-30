"""Estimate whether a suspicious dependency is actually used. An estimate never hides a finding."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

RULE_ID = "WS-RCH-001"
_IMPORT = re.compile(
    r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|^\s*import\s+)["']([^"'.\s][^"'\s]*)["']""", re.M
)
_DYNAMIC = re.compile(r"""\b(?:require|import)\s*\(\s*(?!["'])[^)\s]""")


@dataclass(frozen=True)
class Usage:
    imported: frozenset[str]
    dynamic: bool


def package_name(specifier: str) -> str:
    parts = specifier.removeprefix("node:").split("/")
    return "/".join(parts[:2]) if specifier.startswith("@") else parts[0]


def project_imports(sources: Iterable[str]) -> Usage:
    imported: set[str] = set()
    dynamic = False
    for text in sources:
        imported.update(package_name(s) for s in _IMPORT.findall(text))
        dynamic = dynamic or bool(_DYNAMIC.search(text))
    return Usage(frozenset(imported), dynamic)


def estimate(
    package: str, usage: Usage, edges: Mapping[str, Iterable[str]], has_install_hook: bool = False
) -> str:
    """A sentence to show next to a finding. It says when the estimate is uncertain."""
    if has_install_hook:
        return "atteignable : son script s'exécute à l'installation"
    queue = sorted(usage.imported)
    seen = set(queue)
    while queue:
        current = queue.pop()
        if current == package:
            return "probablement atteignable : importé par le projet, directement ou indirectement"
        for dependency in edges.get(current, ()):
            if dependency not in seen:
                seen.add(dependency)
                queue.append(dependency)
    if usage.dynamic:
        return "incertain : le projet charge des modules par un nom calculé"
    return "incertain : aucun import trouvé (les outils en ligne de commande ne sont pas importés)"
