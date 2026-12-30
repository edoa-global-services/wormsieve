"""Static checks of GitHub Actions workflows."""

import re
from typing import Any

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.parsing import ParseError, as_dict, as_list, as_str, load_yaml
from wormsieve.core.redact import evidence

_PINNED = re.compile(r"@[0-9a-f]{40}$")
_PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref|repo)|github\.head_ref|refs/pull/")
_PUBLISH = re.compile(r"\b(?:npm|pnpm|yarn(?:\s+npm)?)\s+publish\b")
_STATIC_TOKEN = re.compile(r"secrets\.(?:NPM_TOKEN|NPM_AUTH_TOKEN|NODE_AUTH_TOKEN|PYPI_(?:API_)?TOKEN)")


def analyze_workflow(path: str, text: str) -> tuple[list[Finding], str]:
    try:
        workflow = as_dict(load_yaml(text))
    except ParseError as error:
        return [], f"workflow non analysé : {error}"
    findings: list[Finding] = []

    def add(rule: str, confidence: Confidence, message: str, detail: str = "") -> None:
        findings.append(Finding(path, rule, confidence, message, evidence(detail)))

    # YAML 1.1 reads the key `on` as the boolean true.
    triggers: Any = workflow.get("on", workflow.get("True"))
    names = [triggers] if isinstance(triggers, str) else list(triggers or [])
    jobs = as_dict(workflow.get("jobs"))
    top = workflow.get("permissions")
    if top == "write-all" or any(as_dict(j).get("permissions") == "write-all" for j in jobs.values()):
        add("WS-CI-001", Confidence.HEURISTIC, "Permissions write-all")
    elif top is None and any("permissions" not in as_dict(j) for j in jobs.values()):
        add("WS-CI-001", Confidence.HEURISTIC, "Permissions du GITHUB_TOKEN non limitées")
    oidc = any(
        as_dict(p).get("id-token") == "write"
        for p in [top, *(as_dict(j).get("permissions") for j in jobs.values())]
    )
    for job in jobs.values():
        steps = [as_dict(s) for s in as_list(as_dict(job).get("steps"))]
        uses = [as_str(s.get("uses")) for s in steps] + [as_str(as_dict(job).get("uses"))]
        for action in filter(None, uses):
            local = action.startswith("./") or (action.startswith("docker://") and "@sha256:" in action)
            if not local and not _PINNED.search(action):
                add("WS-CI-001", Confidence.HEURISTIC, "Action non épinglée à un SHA complet", action)
        for step in steps:
            ref = as_str(as_dict(step.get("with")).get("ref"))
            checkout = as_str(step.get("uses")).startswith("actions/checkout@")
            if "pull_request_target" in names and checkout and _PR_HEAD.search(ref):
                add(
                    "WS-CI-002",
                    Confidence.BEHAVIOR,
                    "pull_request_target qui extrait le code d'une PR non fiable",
                    ref,
                )
            if _PUBLISH.search(as_str(step.get("run"))) and not oidc:
                add(
                    "WS-CI-003",
                    Confidence.HEURISTIC,
                    "Publication sans OIDC (id-token: write)",
                    as_str(step.get("run")).strip().splitlines()[0],
                )
    token = _STATIC_TOKEN.search(text)
    if token:
        add("WS-CI-003", Confidence.HEURISTIC, "Jeton de publication permanent", token.group(0))
    return findings, ""
