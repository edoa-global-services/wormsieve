"""Just enough version ordering to compare registry versions."""

import re

_VERSION = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?\s*$")


def parse(version: str) -> tuple[int, int, int, str] | None:
    match = _VERSION.match(version.strip())
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    return int(major), int(minor or 0), int(patch or 0), pre or ""


def at_least(version: str, minimum: str) -> bool:
    """False when the version is unknown: nothing is assumed about it."""
    current, wanted = parse(version), parse(minimum)
    return current is not None and wanted is not None and current[:3] >= wanted[:3]
