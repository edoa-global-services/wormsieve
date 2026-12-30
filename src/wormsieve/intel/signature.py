"""Offline Ed25519 verification of feed updates, with rollback protection."""

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from wormsieve.intel.feed import Feed, FeedError, load_feed


def verify_update(data: bytes, signature_b64: str, public_key: bytes, current_sequence: int) -> Feed:
    """Return the new feed only if it is signed by `public_key` and newer than the current one."""
    try:
        signature = base64.b64decode(signature_b64.strip(), validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, binascii.Error, ValueError) as error:
        raise FeedError("signature du flux invalide") from error
    feed = load_feed(data)  # parsed only after the signature is verified
    if feed.sequence <= current_sequence:
        raise FeedError(f"flux refusé : séquence {feed.sequence} <= {current_sequence} (retour arrière)")
    return feed
