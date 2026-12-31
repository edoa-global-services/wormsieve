"""Propose new indicators for HUMAN review, from OSV malicious-package advisories (MAL-…).

It asks OSV about packages already in the feed and lists malicious versions the feed lacks.
It never edits the feed. Only public package names from the feed are sent.
API: https://google.github.io/osv.dev/post-v1-query/
"""

import argparse
import json
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from wormsieve.intel.feed import Feed, load_builtin

URL = "https://api.osv.dev/v1/query"
Query = Callable[[str], Any]
# npm's own replacement package for a removed one: not a malicious version.
PLACEHOLDERS = frozenset({"0.0.1-security", "0.0.1-security.0"})


def query_osv(name: str) -> Any:
    body = json.dumps({"package": {"name": name, "ecosystem": "npm"}}).encode()
    request = urllib.request.Request(URL, data=body, headers={"User-Agent": "wormsieve-intel"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed https address
        return json.loads(response.read(10 * 1024 * 1024))


def candidates(feed: Feed, query: Query) -> list[dict[str, Any]]:
    known: dict[str, set[str]] = {}
    for indicator in feed.indicators:
        if indicator.type == "package":
            known.setdefault(indicator.value, set()).update(indicator.versions)
    found = []
    for name, versions in sorted(known.items()):
        for advisory in query(name).get("vulns", []):
            if not str(advisory.get("id", "")).startswith("MAL-"):
                continue
            listed = {v for a in advisory.get("affected", []) for v in a.get("versions", [])}
            missing = sorted(listed - versions - PLACEHOLDERS)
            if missing:
                found.append(
                    {
                        "package": name,
                        "versions": missing,
                        "advisory": advisory["id"],
                        "source": f"https://osv.dev/vulnerability/{advisory['id']}",
                    }
                )
    return found


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    found = candidates(load_builtin(), query_osv)
    if found:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(found, indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(f"{len(found)} proposition(s) à vérifier\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
