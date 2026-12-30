"""Secret masking and neutralisation of untrusted text before display."""

import hashlib
import re
import unicodedata

_SECRETS = re.compile(
    r"npm_[A-Za-z0-9]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]*"
)
# Values that follow a secret-like name, and credentials inside a URL.
_ASSIGNED = re.compile(
    r"(?i)((?:token|secret|passwd|password|api[_-]?key|authorization)['\"]?\s*[:=]\s*(?:bearer\s+)?['\"]?)"
    r"([^\s'\"&;|]{8,})"
)
_URL_CREDENTIALS = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]*:?)([^/\s@'\"]{6,})(@)")


def mask(secret: str) -> str:
    """First 4 characters plus a fingerprint, never the value itself."""
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:8]
    return f"{secret[:4]}…[sha256:{digest}]"


def mask_secrets(text: str) -> str:
    text = _SECRETS.sub(lambda m: mask(m.group(0)), text)
    text = _ASSIGNED.sub(lambda m: m.group(1) + mask(m.group(2)), text)
    return _URL_CREDENTIALS.sub(lambda m: m.group(1) + mask(m.group(2)) + m.group(3), text)


def neutralize(text: str) -> str:
    """Escape control and format characters (terminal sequences, bidirectional overrides)."""
    return "".join(
        c if unicodedata.category(c)[0] != "C" else c.encode("unicode_escape").decode("ascii") for c in text
    )


def evidence(text: str, limit: int = 200) -> str:
    """Safe excerpt of untrusted text: masked first, then escaped, then shortened."""
    safe = neutralize(mask_secrets(text))
    return safe if len(safe) <= limit else safe[: limit - 1] + "…"
