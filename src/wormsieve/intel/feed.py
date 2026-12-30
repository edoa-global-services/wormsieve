"""Versioned IOC feed: strict loading, expiry and matching."""

import datetime as dt
import re
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from wormsieve.core.parsing import ParseError, as_dict, as_list, load_yaml

TYPES = frozenset({"package", "sha256", "domain", "contract", "string"})
CONFIDENCES = frozenset({"confirmed", "reported"})
_TEXT_TYPES = ("domain", "contract", "string")


class FeedError(ValueError):
    pass


@dataclass(frozen=True)
class Indicator:
    id: str
    type: str
    value: str
    campaign: str
    sources: tuple[str, ...]
    date: dt.date
    confidence: str
    review_after: dt.date
    versions: tuple[str, ...] = ()
    ecosystem: str = "npm"

    def stale(self, today: dt.date) -> bool:
        return today > self.review_after


@dataclass(frozen=True)
class Feed:
    sequence: int
    generated: dt.date
    indicators: tuple[Indicator, ...]
    _packages: dict[tuple[str, str], list[Indicator]] = field(default_factory=dict, compare=False)
    _hashes: dict[str, Indicator] = field(default_factory=dict, compare=False)

    def __post_init__(self) -> None:
        for indicator in self.indicators:
            if indicator.type == "package":
                self._packages.setdefault((indicator.ecosystem, indicator.value), []).append(indicator)
            elif indicator.type == "sha256":
                self._hashes[indicator.value] = indicator

    def match_package(self, ecosystem: str, name: str, version: str) -> list[Indicator]:
        return [i for i in self._packages.get((ecosystem, name), []) if version in i.versions]

    def match_hash(self, digest: str) -> Indicator | None:
        return self._hashes.get(digest.lower())

    def match_text(self, text: str) -> list[Indicator]:
        lowered = text.lower()
        return [
            i
            for i in self.indicators
            if i.type in _TEXT_TYPES
            and (i.value in text if i.type == "string" else i.value.lower() in lowered)
        ]


def _date(value: Any, where: str) -> dt.date:
    if isinstance(value, dt.date):
        return value
    raise FeedError(f"{where} : date AAAA-MM-JJ attendue")


def _indicator(raw: Any) -> Indicator:
    entry = as_dict(raw)
    identifier = str(entry.get("id", "?"))
    missing = {"id", "type", "value", "campaign", "sources", "date", "confidence", "review_after"} - set(
        entry
    )
    if missing:
        raise FeedError(f"{identifier} : champs manquants {sorted(missing)}")
    kind, value = str(entry["type"]), str(entry["value"])
    sources = tuple(str(s) for s in as_list(entry["sources"]))
    versions = tuple(str(v) for v in as_list(entry.get("versions")))
    if kind not in TYPES:
        raise FeedError(f"{identifier} : type inconnu")
    if str(entry["confidence"]) not in CONFIDENCES:
        raise FeedError(f"{identifier} : confiance inconnue")
    if not sources or not all(s.startswith("https://") for s in sources):
        raise FeedError(f"{identifier} : source publique https obligatoire")
    if kind == "sha256" and not re.fullmatch(r"[0-9a-f]{64}", value):
        raise FeedError(f"{identifier} : SHA-256 invalide")
    if kind == "package" and not versions:
        raise FeedError(f"{identifier} : versions obligatoires")
    if kind in _TEXT_TYPES and len(value) < 8:
        raise FeedError(f"{identifier} : valeur trop courte, trop de faux positifs")
    return Indicator(
        identifier,
        kind,
        value,
        str(entry["campaign"]),
        sources,
        _date(entry["date"], identifier),
        str(entry["confidence"]),
        _date(entry["review_after"], identifier),
        versions,
        str(entry.get("ecosystem", "npm")),
    )


def load_feed(data: bytes) -> Feed:
    try:
        root = as_dict(load_yaml(data.decode("utf-8")))
    except (UnicodeDecodeError, ParseError) as error:
        raise FeedError(f"flux illisible : {error}") from error
    sequence = root.get("sequence")
    if root.get("schema") != 1 or not isinstance(sequence, int):
        raise FeedError("en-tête du flux invalide (schema: 1 et sequence entière)")
    indicators = tuple(_indicator(raw) for raw in as_list(root.get("indicators")))
    if len({i.id for i in indicators}) != len(indicators):
        raise FeedError("identifiants en double")
    return Feed(sequence, _date(root.get("generated"), "generated"), indicators)


def load_builtin() -> Feed:
    """The feed shipped with the package. It is as trustworthy as the installation itself."""
    return load_feed(resources.files("wormsieve.intel").joinpath("data/iocs.yaml").read_bytes())
