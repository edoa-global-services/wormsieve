"""Install a signed feed update in the user's folder. Nothing is trusted without the signature."""

import base64
import binascii
from pathlib import Path

from wormsieve.intel.feed import Feed, FeedError, load_builtin
from wormsieve.intel.signature import verify_update

FILES = ("feed.yaml", "feed.sig", "feed.pub")


def user_folder() -> Path:
    return Path.home() / ".wormsieve"


def _key(text: str) -> bytes:
    try:
        return base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as error:
        raise FeedError("clé publique illisible") from error


def active_feed(folder: Path | None = None) -> tuple[Feed, str]:
    """The newest feed that can be trusted, and a warning if an installed update was rejected."""
    builtin = load_builtin()
    folder = folder or user_folder()
    paths = [folder / name for name in FILES]
    if not paths[0].exists():
        return builtin, ""
    try:
        data, signature, key = paths[0].read_bytes(), paths[1].read_text(), paths[2].read_text()
        return verify_update(data, signature, _key(key), builtin.sequence), ""
    except (OSError, FeedError) as error:
        return builtin, f"mise à jour du flux ignorée ({error}) : flux intégré utilisé"


def check(data: bytes, signature: str, public_key: str, folder: Path | None = None) -> Feed:
    """Verify an update against the feed in use. An installed key cannot be silently replaced."""
    folder = folder or user_folder()
    pinned = folder / FILES[2]
    if pinned.exists() and pinned.read_text().strip() != public_key.strip():
        raise FeedError(f"la clé diffère de celle déjà installée ({pinned})")
    current, _ = active_feed(folder)
    return verify_update(data, signature, _key(public_key), current.sequence)


def install(data: bytes, signature: str, public_key: str, folder: Path | None = None) -> Path:
    folder = folder or user_folder()
    check(data, signature, public_key, folder)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    (folder / FILES[0]).write_bytes(data)
    (folder / FILES[1]).write_text(signature.strip() + "\n")
    (folder / FILES[2]).write_text(public_key.strip() + "\n")
    return folder
