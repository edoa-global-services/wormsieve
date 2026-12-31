import base64
import datetime as dt
import io
import json
import re
import sys
import urllib.request
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

import pytest
from conftest import TODAY
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wormsieve import licence
from wormsieve.intel.feed import Feed, load_builtin

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import collect_intel  # noqa: E402
import gen_notices  # noqa: E402


def signed(document: Any, key: Ed25519PrivateKey) -> tuple[bytes, str, bytes]:
    data = document if isinstance(document, bytes) else json.dumps(document).encode()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return data, base64.b64encode(key.sign(data)).decode(), public


def test_licence_verification() -> None:
    key = Ed25519PrivateKey.generate()
    good = {"product": "wormsieve", "customer": "Client", "expires": "2027-01-01", "features": ["reports"]}
    assert licence.verify(*signed(good, key), TODAY).features == ("reports",)
    data, signature, public = signed(good, key)
    for bad in ((data + b" ", signature, public), (data, "!!", public), (data, signature, b"short")):
        with pytest.raises(licence.LicenceError, match="signature"):
            licence.verify(*bad, TODAY)
    for document, message in (
        (good | {"expires": "2020-01-01"}, "expirée"),
        (good | {"product": "other"}, "autre produit"),
        (good | {"expires": "never"}, "illisible"),
        (b"not json", "illisible"),
    ):
        with pytest.raises(licence.LicenceError, match=message):
            licence.verify(*signed(document, key), TODAY)


def test_collector_proposes_only_missing_malicious_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feed = load_builtin()

    def query(name: str) -> Any:
        if name != "axios":
            return {}
        versions = [{"versions": ["1.14.1", "9.9.9", "0.0.1-security"]}]
        return {
            "vulns": [
                {"id": "MAL-1", "affected": versions},
                {"id": "GHSA-x", "affected": versions},
                {"id": "MAL-2", "affected": [{"versions": ["1.14.1"]}]},
            ]
        }

    found = collect_intel.candidates(feed, query)
    assert [(c["package"], c["versions"], c["advisory"]) for c in found] == [("axios", ["9.9.9"], "MAL-1")]
    assert collect_intel.candidates(Feed(1, dt.date(2026, 1, 1), ()), query) == []
    output = tmp_path / "d" / "c.json"
    monkeypatch.setattr(collect_intel, "query_osv", query)
    assert collect_intel.main([str(output)]) == 0 and json.loads(output.read_text())[0]["package"] == "axios"
    monkeypatch.setattr(collect_intel, "query_osv", lambda _n: {})
    assert collect_intel.main([str(tmp_path / "none.json")]) == 0 and not (tmp_path / "none.json").exists()


def test_query_sends_only_the_package_name(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[urllib.request.Request] = []

    def opener(request: urllib.request.Request, timeout: int) -> io.BytesIO:
        sent.append(request)
        return io.BytesIO(b"{}")

    monkeypatch.setattr(urllib.request, "urlopen", opener)
    assert collect_intel.query_osv("left-pad") == {}
    body = sent[0].data
    assert isinstance(body, bytes) and json.loads(body) == {
        "package": {"name": "left-pad", "ecosystem": "npm"}
    }


def test_workflows_are_pinned() -> None:
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        for row in path.read_text(encoding="utf-8").splitlines():
            if "uses:" in row:
                assert len(row.split("@")[1].split()[0]) == 40, f"{path.name}: {row}"


def test_incident_sheets_match_the_feed() -> None:
    import gen_incidents

    for name, text in gen_incidents.render(load_builtin()).items():
        assert (ROOT / "docs" / "incidents" / f"{name}.md").read_text(encoding="utf-8") == text, name


def test_notices_cover_every_runtime_dependency() -> None:
    pending, needed = ["pyyaml", "cryptography"], set()
    while pending:
        name = pending.pop()
        needed.add(name)
        for requirement in distribution(name).requires or []:
            if "extra ==" not in requirement and "python_full_version < " not in requirement:
                pending.append(re.split(r"[^A-Za-z0-9_.-]", requirement)[0])
    assert needed == set(gen_notices.RUNTIME)
    text = gen_notices.notices(gen_notices.RUNTIME)
    assert all(f"{name} {distribution(name).version}" in text for name in needed)
    assert "PYTHON SOFTWARE FOUNDATION" in text and "openssl " in text
