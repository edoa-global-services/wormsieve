"""Synthetic, inert fixtures. Nothing here is real malware and nothing is ever executed."""

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from wormsieve.intel.feed import Feed, Indicator

TODAY = dt.date(2026, 12, 30)
PAYLOAD = "// inert synthetic fixture, stands in for a known payload\n"


def indicator(
    identifier: str, kind: str, value: str, versions: tuple[str, ...] = (), confidence: str = "confirmed"
) -> Indicator:
    return Indicator(
        identifier,
        kind,
        value,
        "synthetic",
        ("https://example.org/a",),
        TODAY,
        confidence,
        dt.date(2027, 1, 31),
        versions,
    )


@pytest.fixture
def feed() -> Feed:
    return Feed(
        1,
        TODAY,
        (
            indicator("T-1", "package", "evil-pkg", ("1.0.1",)),
            indicator("T-2", "sha256", hashlib.sha256(PAYLOAD.encode()).hexdigest()),
            indicator("T-3", "domain", "c2.invalid.example"),
        ),
    )


def write(root: Path, relative: str, content: Any) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path
