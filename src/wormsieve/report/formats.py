"""Console, JSON, Markdown, SARIF 2.1.0, CycloneDX 1.6 and PDF output. All of it is deterministic."""

import hashlib
import json
import re
import textwrap
import tomllib
import uuid
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import quote

from wormsieve import __version__
from wormsieve.core.models import Confidence, Finding, Report, Skipped
from wormsieve.core.parsing import ParseError, as_dict, as_list, as_str, load_json
from wormsieve.core.redact import evidence, neutralize
from wormsieve.core.safefs import Limits, Unreadable, read_bytes, walk
from wormsieve.inventory.lockfiles import PARSERS, Package, parse_lockfile
from wormsieve.score import scoring

LABELS = {"ioc": "IOC confirmé", "behavior": "comportement fort", "heuristic": "heuristique"}
FORMATS = ("console", "json", "markdown", "sarif", "cyclonedx", "pdf")
LIMITS_NOTE = "Aucun outil ne détecte tout : une absence de constat ne prouve pas que le projet est sain."


def load_catalog() -> dict[str, dict[str, Any]]:
    """Rules by identifier, from the installed package or else from the source tree."""
    packaged = resources.files("wormsieve").joinpath("data/catalog.toml")
    if packaged.is_file():
        text = packaged.read_text(encoding="utf-8")
    else:
        text = (Path(__file__).parents[3] / "rules" / "catalog.toml").read_text(encoding="utf-8")
    return {rule["id"]: rule for rule in tomllib.loads(text)["rules"]}


def fingerprint(finding: Finding) -> str:
    key = "\x00".join((finding.rule_id, finding.path, finding.evidence))
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()


def line(finding: Finding) -> str:
    text = f"[{LABELS[finding.confidence.value]}] {finding.rule_id} {finding.path} : {finding.message}"
    return text + (f" — {finding.evidence}" if finding.evidence else "")


def console(report: Report) -> str:
    repo, _ = scoring.score(report.findings)
    lines = [line(f) for f in report.findings]
    lines.append(f"{len(report.findings)} constat(s). Score de risque : {repo.value} sur 100.")
    if report.skipped:
        lines.append(f"{len(report.skipped)} élément(s) NON analysé(s) :")
        lines += [f"  {s.path} : {s.reason}" for s in report.skipped[:50]]
    lines.append(LIMITS_NOTE)
    return "\n".join(neutralize(text) for text in lines) + "\n"


def to_json(report: Report) -> str:
    repo, packages = scoring.score(report.findings)
    data = {
        "tool": "wormsieve",
        "schema": 1,
        "score": repo.value,
        "packages": [{"name": p.target, "score": p.value} for p in packages],
        "findings": [
            {
                "path": f.path,
                "rule": f.rule_id,
                "confidence": f.confidence.value,
                "message": f.message,
                "evidence": f.evidence,
                "fingerprint": fingerprint(f),
            }
            for f in report.findings
        ],
        "skipped": [{"path": s.path, "reason": s.reason} for s in report.skipped],
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def from_json(text: str) -> Report:
    """Read back a saved JSON report. Its content is treated as untrusted."""
    data = as_dict(load_json(text))
    if data.get("tool") != "wormsieve":
        raise ParseError("ce fichier n'est pas un rapport wormsieve")
    report = Report()
    try:
        for raw in as_list(data.get("findings")):
            item = as_dict(raw)
            report.findings.append(
                Finding(
                    neutralize(as_str(item.get("path"))),
                    neutralize(as_str(item.get("rule"))),
                    Confidence(as_str(item.get("confidence"))),
                    evidence(as_str(item.get("message")), 500),
                    evidence(as_str(item.get("evidence")), 300),
                )
            )
    except ValueError as error:
        raise ParseError("niveau de confiance inconnu") from error
    for raw in as_list(data.get("skipped")):
        item = as_dict(raw)
        report.skipped.append(
            Skipped(neutralize(as_str(item.get("path"))), neutralize(as_str(item.get("reason"))))
        )
    return report


def escape_markdown(text: str) -> str:
    """Untrusted text must not become a link, an image, HTML or a mention."""
    escaped = re.sub(r"([\\`*_\[\]<>|#!~])", r"\\\1", neutralize(text))
    return escaped.replace("@", "@\u200b").replace("://", ":\u200b//")


def markdown(report: Report) -> str:
    repo, packages = scoring.score(report.findings)
    lines = ["# Rapport WormSieve", "", f"Score de risque : **{repo.value} sur 100**. {LIMITS_NOTE}", ""]
    for level in Confidence:
        found = [f for f in report.findings if f.confidence == level]
        if not found:
            continue
        lines += [f"## {LABELS[level.value].capitalize()} ({len(found)})", ""]
        for f in found:
            lines.append(
                f"- **{escape_markdown(f.rule_id)}** {escape_markdown(f.path)} : "
                f"{escape_markdown(f.message)}" + (f" — {escape_markdown(f.evidence)}" if f.evidence else "")
            )
        lines.append("")
    if not report.findings:
        lines += ["Aucun constat.", ""]
    if packages:
        lines += ["## Paquets à examiner en premier", ""]
        lines += [f"- {escape_markdown(p.target)} : {p.value}" for p in packages[:10]]
        lines.append("")
    lines += ["## Non analysé", ""]
    lines += [f"- {escape_markdown(s.path)} : {escape_markdown(s.reason)}" for s in report.skipped] or [
        "- Rien."
    ]
    return "\n".join(lines) + "\n"


_SEVERITY = {Confidence.IOC: "9.5", Confidence.BEHAVIOR: "7.5", Confidence.HEURISTIC: "3.0"}
_LEVEL = {Confidence.IOC: "error", Confidence.BEHAVIOR: "error", Confidence.HEURISTIC: "note"}


def _uri(path: str) -> str:
    return quote(path.split("!/")[0], safe="/@.-_")  # a member of an archive points to the archive


def sarif(report: Report) -> str:
    catalog = load_catalog()
    strongest: dict[str, Confidence] = {}
    order = list(Confidence)
    for f in report.findings:
        if f.rule_id not in strongest or order.index(f.confidence) < order.index(strongest[f.rule_id]):
            strongest[f.rule_id] = f.confidence
    rules = []
    for rule_id, level in sorted(strongest.items()):
        rule = catalog.get(rule_id, {})
        title = rule.get("title", rule_id)
        rules.append(
            {
                "id": rule_id,
                "shortDescription": {"text": title},
                "fullDescription": {"text": title},
                "help": {"text": f"Faux positifs connus : {rule.get('false_positives', 'non documentés')}"},
                "properties": {"tags": ["security"], "security-severity": _SEVERITY[level]},
            }
        )
    results = [
        {
            "ruleId": f.rule_id,
            "level": _LEVEL[f.confidence],
            "message": {"text": line(f)},
            # WormSieve reports files, not lines: the region is always the first line.
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _uri(f.path)},
                        "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fingerprint(f)},
        }
        for f in report.findings
    ]
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "WormSieve", "version": __version__, "rules": rules}},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": f"Non analysé : {s.path} : {s.reason}"}}
                            for s in report.skipped
                        ],
                    }
                ],
            }
        ],
    }
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def components(root: Path, limits: Limits | None = None) -> list[Package]:
    """Locked and installed packages found in the lockfiles below `root`."""
    limits = limits or Limits()
    found: set[Package] = set()
    for path in walk(root, limits, []):
        installed = "node_modules" in path.relative_to(root).parts
        if path.name not in PARSERS or (installed and path.name != ".package-lock.json"):
            continue
        try:
            text = read_bytes(root, path, limits.max_file_bytes).decode("utf-8-sig", "replace")
            found.update(parse_lockfile(path.name, text).packages)
        except (Unreadable, ParseError):
            continue  # the scan reports unreadable lockfiles
    return sorted(found)


def purl(package: Package) -> str:
    kind = "golang" if package.ecosystem == "go" else package.ecosystem
    name = quote(package.name, safe="/")  # the npm scope "@" becomes %40
    return f"pkg:{kind}/{name}" + (f"@{quote(package.version, safe='')}" if package.version else "")


def cyclonedx(packages: Sequence[Package]) -> str:
    listed: dict[str, dict[str, Any]] = {}
    for package in packages:
        entry = {"type": "library", "name": package.name, "purl": purl(package), "bom-ref": purl(package)}
        if package.version:
            entry["version"] = package.version
        listed[entry["purl"]] = entry
    # derived from the content so the output stays deterministic; some consumers require it
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "\n".join(sorted(listed)))
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "wormsieve", "version": __version__}]}
        },
        "components": [listed[key] for key in sorted(listed)],
    }
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def pdf(text: str) -> bytes:
    """A plain text PDF written by hand, so that no dependency is needed."""
    lines: list[str] = []
    for raw in text.splitlines():
        lines += textwrap.wrap(raw.replace("\u200b", ""), 92) or [""]
    pages = [lines[i : i + 56] for i in range(0, len(lines), 56)] or [[""]]
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
    ]
    kids = []
    for page in pages:
        body = [b"BT /F1 9 Tf 12 TL 40 800 Td"]
        for row in page:
            data = row.encode("cp1252", "replace")
            data = data.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
            body.append(b"(" + data + b") '")
        stream = b"\n".join([*body, b"ET"])
        number = len(objects) + 1
        kids.append(f"{number} 0 R")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> "
            f"/Contents {number + 1} 0 R >>".encode()
        )
        objects.append(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream))
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>".encode()
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, body_bytes in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (index, body_bytes)
    start = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
    return bytes(out)


def render(report: Report, style: str, packages: Sequence[Package] = ()) -> bytes:
    if style == "pdf":
        return pdf(console(report))
    if style == "cyclonedx":
        return cyclonedx(packages).encode()
    text = {"console": console, "json": to_json, "markdown": markdown, "sarif": sarif}[style](report)
    return text.encode("utf-8", "replace")
