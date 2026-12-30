"""Maintainer tool: create a key, sign the feed or a licence. The private key stays outside the repository."""

import argparse
import base64
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent


def outside_repository(path: Path) -> Path:
    if path.resolve().is_relative_to(ROOT):
        raise SystemExit("refus : la clé privée ne doit pas être dans le dépôt")
    return path


def keygen(key_path: Path) -> str:
    passphrase = input("Phrase secrète (vide interdit) : ").encode()
    if not passphrase:
        raise SystemExit("phrase secrète obligatoire")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    with outside_repository(key_path).open("xb") as handle:  # never overwrites
        handle.write(pem)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def sign(key_path: Path, feed_path: Path) -> str:
    passphrase = input("Phrase secrète : ").encode()
    key = serialization.load_pem_private_key(outside_repository(key_path).read_bytes(), passphrase)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("ce n'est pas une clé Ed25519")
    return base64.b64encode(key.sign(feed_path.read_bytes())).decode()


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["keygen", "sign"])
    parser.add_argument("key", type=Path)
    parser.add_argument("feed", type=Path, nargs="?")
    args = parser.parse_args(argv)
    if args.action == "keygen":
        sys.stdout.write(f"clé publique : {keygen(args.key)}\n")
    elif args.feed is None:
        parser.error("sign demande le fichier du flux")
    else:
        sys.stdout.write(sign(args.key, args.feed) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
