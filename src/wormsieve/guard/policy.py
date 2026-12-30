"""Guard policy. Loaded only from a file the user names: a project must not loosen its own checks."""

import datetime as dt
import tomllib
from dataclasses import dataclass
from pathlib import Path

from wormsieve.core.parsing import as_dict, as_list


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Allowance:
    """Documented exception, for instance an urgent fix. It never overrides a known indicator."""

    name: str
    version: str
    reason: str
    expires: dt.date


@dataclass(frozen=True)
class Policy:
    min_age_days: int = 3
    allow_remote: frozenset[str] = frozenset()
    exceptions: tuple[Allowance, ...] = ()

    def excepted(self, name: str, version: str, today: dt.date) -> Allowance | None:
        for item in self.exceptions:
            if (item.name, item.version) == (name, version) and today <= item.expires:
                return item
        return None


def load_policy(path: Path) -> Policy:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        exceptions = []
        for raw in as_list(data.get("exception")):
            entry = as_dict(raw)
            reason, expires = str(entry.get("reason", "")).strip(), entry.get("expires")
            if not reason or not isinstance(expires, dt.date):
                raise PolicyError("chaque exception demande un motif (reason) et une date (expires)")
            exceptions.append(Allowance(str(entry["name"]), str(entry["version"]), reason, expires))
        age = data.get("min_age_days", 3)
        if not isinstance(age, int) or age < 0:
            raise PolicyError("min_age_days doit être un entier positif")
        return Policy(age, frozenset(map(str, as_list(data.get("allow_remote")))), tuple(exceptions))
    except (OSError, tomllib.TOMLDecodeError, KeyError, UnicodeDecodeError) as error:
        raise PolicyError(f"politique illisible ({type(error).__name__})") from error
