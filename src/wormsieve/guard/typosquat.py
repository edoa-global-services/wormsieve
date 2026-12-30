"""Look-alike package names: edit distance, confusable characters, scope tricks."""

import datetime as dt
import unicodedata
from importlib import resources

from wormsieve.core.models import Confidence, Finding
from wormsieve.core.redact import evidence

_CONFUSABLES = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "5": "s",
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ѕ": "s",
        "ј": "j",
        "ԁ": "d",
    }
)


def popular_names() -> frozenset[str]:
    text = resources.files("wormsieve.guard").joinpath("data/popular.txt").read_text(encoding="utf-8")
    return frozenset(w for line in text.splitlines() if not line.startswith("#") for w in line.split())


def skeleton(name: str) -> str:
    """What the name looks like once confusable characters and separators are ignored."""
    folded = unicodedata.normalize("NFKC", name).lower().translate(_CONFUSABLES)
    return folded.replace("rn", "m").replace("vv", "w").translate(str.maketrans("", "", "-_."))


def distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (adjacent transpositions count as one)."""
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i, char in enumerate(a, 1):
        current = [i]
        for j, other in enumerate(b, 1):
            cost = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char != other))
            if i > 1 and j > 1 and char == b[j - 2] and a[i - 2] == other:
                cost = min(cost, previous2[j - 2] + 1)
            current.append(cost)
        previous2, previous = previous, current
    return previous[-1]


def _flat(name: str) -> str:
    return skeleton(name.replace("@", "").replace("/", "-"))


def imitated(name: str, popular: frozenset[str]) -> tuple[str, str] | None:
    """The popular name that `name` looks like, and why."""
    if name in popular:
        return None
    mine, flat = skeleton(name), _flat(name)
    for target in sorted(popular):
        if mine == skeleton(target):
            return target, "caractères ou séparateurs trompeurs"
    for target in sorted(popular):
        if "/" in target or "/" in name:
            scope, _, short = target.lstrip("@").partition("/")
            if flat in (_flat(target), skeleton(short + scope)):
                return target, "portée déplacée ou retirée"
            mine_scope, _, mine_short = name.lstrip("@").partition("/")
            if name.startswith("@") and target.startswith("@") and mine_short == short:
                if distance(mine_scope, scope) == 1:
                    return target, "portée presque identique"
    for target in sorted(popular):
        # Very short names are too close to each other for a distance to mean something.
        if len(target) >= 5 and abs(len(target) - len(name)) <= 1 and distance(name, target) == 1:
            return target, "une seule lettre de différence"
    return None


def check(
    path: str,
    name: str,
    popular: frozenset[str],
    published: dt.datetime | None = None,
    now: dt.datetime | None = None,
) -> list[Finding]:
    match = imitated(name, popular)
    if match is None:
        return []
    target, reason = match
    recent = ""
    if published and ((now or dt.datetime.now(dt.UTC)) - published).days < 90:
        recent = ", paquet récent"
    return [
        Finding(
            path,
            "WS-TYP-001",
            Confidence.HEURISTIC,
            f"Nom proche de « {target} » ({reason}{recent})",
            evidence(name),
        )
    ]
