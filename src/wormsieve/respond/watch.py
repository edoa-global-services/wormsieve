"""Compare a scan with a baseline and send an alert when asked. It writes nothing on disk."""

import json
import urllib.request
from collections.abc import Callable

from wormsieve.core.models import Confidence, Report
from wormsieve.core.parsing import ParseError, as_dict, as_list, load_json
from wormsieve.report.formats import LABELS, fingerprint

Post = Callable[[str, bytes], None]


def baseline(report: Report) -> str:
    prints = sorted(fingerprint(f) for f in report.findings)
    return json.dumps({"tool": "wormsieve", "schema": 1, "fingerprints": prints}, indent=2) + "\n"


def new_only(report: Report, baseline_text: str) -> Report:
    """Drop findings already in the baseline. A confirmed indicator is never dropped."""
    data = as_dict(load_json(baseline_text))
    if data.get("tool") != "wormsieve" or not isinstance(data.get("fingerprints"), list):
        raise ParseError("ce fichier n'est pas une référence wormsieve")
    known = {str(item) for item in as_list(data.get("fingerprints"))}
    kept = [f for f in report.findings if f.confidence == Confidence.IOC or fingerprint(f) not in known]
    return Report(kept, list(report.skipped))


def message(report: Report, project: str) -> str:
    """Rule, level and path only: no file content leaves the machine."""
    rows = [f"- {LABELS[f.confidence.value]} {f.rule_id} {f.path}" for f in report.findings[:20]]
    more = len(report.findings) - len(rows)
    if more > 0:
        rows.append(f"- et {more} autres")
    return "\n".join([f"WormSieve : {len(report.findings)} nouveau(x) constat(s) dans {project}", *rows])


def https_post(url: str, body: bytes) -> None:
    if not url.startswith("https://"):
        raise OSError("seul https est autorisé")
    request = urllib.request.Request(  # noqa: S310 - https enforced above
        url, data=body, method="POST", headers={"Content-Type": "application/json", "User-Agent": "wormsieve"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        response.read(1024)


def send(url: str, text: str, post: Post = https_post) -> None:
    """Slack-compatible payload, also accepted by many generic webhooks."""
    post(url, json.dumps({"text": text}).encode())
