import base64
import datetime as dt
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wormsieve.intel.feed import Feed, FeedError, load_builtin, load_feed
from wormsieve.intel.signature import verify_update

VALID = """schema: 1
sequence: 5
generated: 2026-12-30
indicators:
  - id: A
    type: package
    value: some-package
    versions: ['1.0.0']
    campaign: c
    date: 2026-01-01
    sources: ['https://example.org/x']
    confidence: confirmed
    review_after: 2026-06-01
  - {id: B, type: string, value: MarkerString, campaign: c, date: 2026-01-01,
     sources: ['https://example.org/x'], confidence: reported, review_after: 2027-06-01}
"""


def test_builtin_feed_is_well_formed() -> None:
    feed = load_builtin()
    assert len(feed.indicators) == 52
    assert feed.match_package("npm", "keyv", "6.0.0")
    assert not feed.match_package("npm", "keyv", "5.0.0")
    for version in ("1.4.8", "1.4.9", "1.4.10"):
        assert feed.match_package("npm", "@or-sdk/invitations", version)
    assert feed.match_package("npm", "plain-crypto-js", "4.2.0")
    assert not feed.match_package("npm", "plain-crypto-js", "0.0.1-security")
    assert not feed.match_package("pypi", "keyv", "6.0.0")
    assert feed.match_text("POST https://NPM-CACHE.com/router")
    assert feed.match_hash("9FC2570B7CEF51C1B8DF116D144D11FF4096357BE7D2C4C6367CFC2509CF1BCC")


def test_matching_and_expiry() -> None:
    feed = load_feed(VALID.encode())
    assert [i.id for i in feed.match_text("has MarkerString inside")] == ["B"]
    assert not feed.match_text("markerstring")  # strings are case sensitive
    assert feed.indicators[0].stale(dt.date(2026, 7, 1))
    assert not feed.indicators[0].stale(dt.date(2026, 5, 1))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("schema: 1", "schema: 2"),
        ("sequence: 5", "sequence: five"),
        ("generated: 2026-12-30", "generated: soon"),
        ("type: package", "type: nope"),
        ("confidence: confirmed", "confidence: sure"),
        ("['https://example.org/x']\n    confidence", "[]\n    confidence"),
        ("    versions: ['1.0.0']\n", ""),
        ("    campaign: c\n", ""),
        ("type: package", "type: sha256"),
        ("value: MarkerString", "value: ab"),
        ("id: B", "id: A"),
        ("schema: 1", "schema: ["),
    ],
)
def test_invalid_feed_is_refused(old: str, new: str) -> None:
    assert old in VALID
    with pytest.raises(FeedError):
        load_feed(VALID.replace(old, new, 1).encode())


def _keys() -> tuple[Ed25519PrivateKey, bytes]:
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, public


def test_signed_update_and_rollback() -> None:
    key, public = _keys()
    data = VALID.encode()
    signature = base64.b64encode(key.sign(data)).decode()
    result = verify_update(data, signature, public, current_sequence=4)
    assert isinstance(result, Feed) and result.sequence == 5
    with pytest.raises(FeedError, match="retour arrière"):
        verify_update(data, signature, public, current_sequence=5)


@pytest.mark.parametrize("tamper", ["data", "signature", "key", "garbage"])
def test_bad_signature_is_refused(tamper: str) -> None:
    key, public = _keys()
    data = VALID.encode()
    signature = base64.b64encode(key.sign(data)).decode()
    if tamper == "data":
        data += b"\n"
    elif tamper == "signature":
        signature = base64.b64encode(b"0" * 64).decode()
    elif tamper == "key":
        public = _keys()[1]
    else:
        signature = "not base64 !"
    with pytest.raises(FeedError):
        verify_update(data, signature, public, current_sequence=0)


def test_signing_tool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.util

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location("sign_feed", root / "scripts" / "sign_feed.py")
    assert spec is not None and spec.loader is not None
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    feed_file = tmp_path / "feed.yaml"
    feed_file.write_bytes(VALID.encode())
    monkeypatch.setattr("builtins.input", lambda _prompt: "test passphrase")
    public = base64.b64decode(tool.keygen(tmp_path / "key.pem"))
    signature = tool.sign(tmp_path / "key.pem", feed_file)
    assert verify_update(feed_file.read_bytes(), signature, public, 0).sequence == 5
    with pytest.raises(SystemExit):
        tool.keygen(root / "key.pem")
    assert not (root / "key.pem").exists()
