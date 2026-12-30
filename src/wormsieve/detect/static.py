"""Static analysis of installed packages. The code is read as text and never run."""

import math
import re
from collections import Counter

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.redact import evidence
from wormsieve.guard.capability_diff import CAPABILITIES

CODE_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".sh", ".ps1", ".py")
MAX_ANALYSED = 8 * 1024 * 1024

_HEX_NAMES = re.compile(r"\b_0x[0-9a-fA-F]{4,}\b")
_LONG_LITERAL = re.compile(r"[\"']([A-Za-z0-9+/=_-]{200,20000})[\"']")
_STRING_ARRAY = re.compile(r"\[(?:\s*[\"'][A-Za-z0-9+/=]{4,100}[\"']\s*,){150}")
_CREDENTIAL_PATH = re.compile(
    r"\.npmrc\b|\.aws[/\\]+credentials|[\"']\.aws[\"']|\.ssh[/\\]+id_|\bid_(?:rsa|ed25519)\b"
    r"|\.config[/\\]+gh\b|gh[/\\]+hosts\.yml|\.git-credentials\b|\.vault-token\b|\.kube[/\\]+config"
    r"|ACTIONS_ID_TOKEN_REQUEST_(?:TOKEN|URL)"
)
_RUNNER_MEMORY = re.compile(r"Runner\.Worker|/proc/[^\"'\s]{0,40}/mem\b|/proc/\$\{[^}]{0,40}\}/mem\b")
_SPREADING = re.compile(r"createCommitOnBranch|/-/npm/v1/tokens|\bnpm\s+publish\b[^\n]{0,60}--")
_BYPASS = re.compile(r"(?i)-executionpolicy\s+bypass")
_CONTRACT = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_ETH_CALL = re.compile(r"\beth_call\b")


# A match of each pattern always contains one of these texts. Testing them first is much faster.
_NEEDLES = {
    _CREDENTIAL_PATH: (
        "npmrc",
        ".aws",
        ".ssh",
        "id_",
        ".config",
        "hosts.yml",
        "git-credentials",
        "vault-token",
        ".kube",
        "ACTIONS_ID_TOKEN",
    ),
    _RUNNER_MEMORY: ("Runner.Worker", "/proc/"),
    _SPREADING: ("createCommitOnBranch", "/-/npm/v1/tokens", "publish"),
    _CONTRACT: ("0x",),
    _ETH_CALL: ("eth_call",),
}


def _find(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    return pattern.search(text) if any(needle in text for needle in _NEEDLES[pattern]) else None


def entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def obfuscation(text: str) -> str:
    """Why the text looks deliberately obscured, or an empty string. Minification alone does not count."""
    hex_names = len(_HEX_NAMES.findall(text)) if "_0x" in text else 0
    if hex_names >= 100:
        return f"{hex_names} identifiants de la forme _0x…"
    if _STRING_ARRAY.search(text):
        return "grand tableau de chaînes encodées"
    blobs = [m for m in _LONG_LITERAL.findall(text) if entropy(m) > 5.2]
    if sum(map(len, blobs)) > 20_000:
        return "longues chaînes à forte entropie"
    return ""


def analyze_code(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []

    def can(capability: str) -> bool:  # evaluated only when a signal needs it
        return bool(CAPABILITIES[capability].search(text))

    def add(rule: str, confidence: Confidence, message: str, detail: str = "") -> None:
        findings.append(Finding(path, rule, confidence, message, evidence(detail)))

    reason = obfuscation(text)
    if reason and (can("réseau") or can("processus enfants") or can("exécution dynamique")):
        add("WS-STA-001", Confidence.HEURISTIC, "Code obscurci avec réseau, processus ou eval", reason)
    credential = _find(_CREDENTIAL_PATH, text)
    if credential:
        strong = bool(reason) and can("réseau")
        add(
            "WS-STA-002",
            Confidence.BEHAVIOR if strong else Confidence.HEURISTIC,
            "Référence à des fichiers d'identifiants",
            credential.group(0),
        )
    memory = _find(_RUNNER_MEMORY, text)
    if memory and (can("processus enfants") or can("réseau")):
        add("WS-STA-002", Confidence.BEHAVIOR, "Accès à la mémoire d'un runner CI", memory.group(0))
    spreading = _find(_SPREADING, text)
    if spreading and credential:
        add(
            "WS-STA-004",
            Confidence.BEHAVIOR,
            "Publication ou commit automatisé avec accès aux identifiants",
            spreading.group(0),
        )
    bypass = _BYPASS.search(text) if "ypass" in text.lower() else None
    if bypass and (path.endswith(".ps1") or can("processus enfants")):
        add(
            "WS-STA-005",
            Confidence.HEURISTIC,
            "PowerShell avec contournement de la politique",
            bypass.group(0),
        )
    contract = _find(_CONTRACT, text)
    if contract and _find(_ETH_CALL, text):
        add(
            "WS-STA-003",
            Confidence.BEHAVIOR if reason else Confidence.HEURISTIC,
            "Contrat blockchain interrogé (canal de commande possible)",
            contract.group(0),
        )
    return findings
