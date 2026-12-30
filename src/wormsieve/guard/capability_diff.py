"""What a new version can do that the previous one could not. Text analysis only."""

import re
from collections.abc import Mapping

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.redact import evidence


def _module(names: str) -> str:
    return rf"(?:require\(\s*|from\s+|import\(\s*|import\s+)[\"'](?:node:)?(?:{names})(?:/[\w-]+)?[\"']"


CAPABILITIES: dict[str, re.Pattern[str]] = {
    "réseau": re.compile(
        _module("http|https|http2|net|dgram|tls|dns|axios|node-fetch|undici|got|ws")
        + r"|\bfetch\s*\(|\bnew\s+WebSocket\b|\bXMLHttpRequest\b"
    ),
    "système de fichiers": re.compile(_module("fs|fs-extra")),
    "processus enfants": re.compile(_module("child_process|execa|cross-spawn") + r"|\bBun\.spawn"),
    "exécution dynamique": re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|" + _module("vm")),
    "variables d'environnement": re.compile(r"\bprocess\.env\b|\bBun\.env\b"),
    "fichiers d'identifiants": re.compile(
        r"\.npmrc\b|\.aws[/\\'\"]|\.ssh[/\\'\"]|\bid_rsa\b|\.config[/\\]gh\b|\.git-credentials\b|\.kube\b"
    ),
}
_CODE = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")
_BINARY = (".node", ".exe", ".dll", ".so", ".dylib", ".wasm")


def capabilities(files: Mapping[str, bytes]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for name in sorted(files):
        if name.endswith(_BINARY):
            found.setdefault("binaire compilé", []).append(name)
        if not name.endswith(_CODE) or name.endswith(".d.ts"):
            continue
        text = files[name].decode("utf-8", "replace")
        for capability, pattern in CAPABILITIES.items():
            if pattern.search(text):
                found.setdefault(capability, []).append(name)
    return found


def diff(package: str, old: Mapping[str, bytes], new: Mapping[str, bytes]) -> list[Finding]:
    before = capabilities(old)
    return [
        Finding(
            evidence(package),
            "WS-CAP-001",
            Confidence.BEHAVIOR,
            f"Nouvelle capacité : {capability}",
            evidence(", ".join(where[:5])),
        )
        for capability, where in capabilities(new).items()
        if capability not in before
    ]
