"""Verify a paid licence file offline. Security features never depend on it.

A licence is a JSON document signed with Ed25519. No server is contacted.
"""

import base64
import binascii
import datetime as dt
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from wormsieve.core.parsing import ParseError, as_dict, as_list, as_str, load_json


class LicenceError(ValueError):
    pass


@dataclass(frozen=True)
class Licence:
    customer: str
    expires: dt.date
    features: tuple[str, ...]


def verify(data: bytes, signature_b64: str, public_key: bytes, today: dt.date) -> Licence:
    try:
        signature = base64.b64decode(signature_b64.strip(), validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, binascii.Error, ValueError) as error:
        raise LicenceError("signature de licence invalide") from error
    try:  # parsed only after the signature is verified
        document = as_dict(load_json(data.decode("utf-8")))
        customer = as_str(document.get("customer"))
        expires = dt.date.fromisoformat(as_str(document.get("expires")))
    except (UnicodeDecodeError, ParseError, ValueError) as error:
        raise LicenceError("licence illisible") from error
    if document.get("product") != "wormsieve" or not customer:
        raise LicenceError("licence pour un autre produit ou sans client")
    if today > expires:
        raise LicenceError(f"licence expirée le {expires.isoformat()}")
    return Licence(customer, expires, tuple(as_str(f) for f in as_list(document.get("features"))))
