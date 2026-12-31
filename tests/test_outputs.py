import datetime as dt
import io
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import TODAY, write
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wormsieve import cli
from wormsieve.core.models import Confidence, Finding, Report
from wormsieve.core.parsing import ParseError
from wormsieve.guard import registry
from wormsieve.intel import update
from wormsieve.intel.feed import Feed, FeedError, load_builtin
from wormsieve.mcp import server
from wormsieve.report import formats
from wormsieve.respond import playbook, watch

HOOK = {"hooks": {"SessionStart": [{"hooks": [{"command": "node .claude/setup.mjs"}]}]}}
LOCK = {
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "t"},
        "node_modules/axios": {"version": "1.14.1"},
        "node_modules/@s/b": {"version": "1.0.0"},
    },
}


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(update, "user_folder", lambda: tmp_path / "home")
    root = tmp_path / "p"
    write(root, ".claude/settings.json", HOOK)
    write(root, "package-lock.json", LOCK)
    return root


HOSTILE = Report(
    [
        Finding("a(b)\\.js", "WS-STA-002", Confidence.HEURISTIC, "m", "![x](https://e.example) <img> @team"),
        Finding("x.tgz!/i.js", "WS-IOC-001", Confidence.IOC, "é" * 200),
    ]
)


def test_markdown_neutralizes_hostile_text() -> None:
    text = formats.markdown(HOSTILE)
    assert "https://" not in text and "<img>" not in text.replace("\\<img\\>", "") and "@team" not in text
    assert "Aucun constat" in formats.markdown(Report())


def test_sarif_has_the_properties_github_requires() -> None:
    document = json.loads(formats.sarif(HOSTILE))
    run = document["runs"][0]
    for rule in run["tool"]["driver"]["rules"]:
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"] and rule["help"]["text"]
    for result in run["results"]:
        assert result["message"]["text"] and result["partialFingerprints"]["primaryLocationLineHash"]
        location = result["locations"][0]["physicalLocation"]
        assert set(location["region"]) == {"startLine", "startColumn", "endLine", "endColumn"}
    assert run["results"][1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "x.tgz"


def test_json_round_trip_and_pdf() -> None:
    report = Report(list(HOSTILE.findings))
    report.skip("big", "trop grand")
    again = formats.from_json(formats.to_json(report))
    assert [f.rule_id for f in again.findings] == ["WS-STA-002", "WS-IOC-001"] and again.skipped
    for bad in ('{"tool":"x"}', '{"tool":"wormsieve","findings":[{"confidence":"sure"}]}'):
        with pytest.raises(ParseError):
            formats.from_json(bad)
    data = formats.pdf("a (b) \\ é\n" * 120)
    assert data.startswith(b"%PDF-1.4") and data.count(b"/Type /Page ") == 3 and data.endswith(b"%%EOF\n")
    offset = int(data.rsplit(b"startxref\n", 1)[1].split()[0])
    assert data[offset : offset + 4] == b"xref"


def test_every_format_from_the_command_line(
    project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for style in formats.FORMATS:
        out = tmp_path / f"r.{style}"
        assert cli.main(["scan", str(project), "--format", style, "--output", str(out)]) == 1
        assert out.stat().st_size > 50
    bom = json.loads((tmp_path / "r.cyclonedx").read_text(encoding="utf-8"))
    assert {c["purl"] for c in bom["components"]} == {"pkg:npm/%40s/b@1.0.0", "pkg:npm/axios@1.14.1"}
    assert cli.main(["scan", str(project), "--output", str(tmp_path / "r.json")]) == 2  # never overwrites
    assert cli.main(["report", str(tmp_path / "r.json"), "--output", str(tmp_path / "again.md")]) == 0
    assert cli.main(["report", str(project / "package-lock.json")]) == 2
    assert cli.main(["scan", str(project), "--fail-on", "never"]) == 0
    assert cli.main(["scan", str(tmp_path / "missing")]) == 2
    assert "Score de risque" in capsys.readouterr().out


def test_baseline_watch_and_response(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "base.json"
    assert cli.main(["baseline", str(project), "--output", str(base)]) == 0
    sent: list[tuple[str, bytes]] = []
    monkeypatch.setattr(watch.send, "__defaults__", (lambda u, b: sent.append((u, b)),))
    monkeypatch.setenv("HOOK_URL", "https://hooks.example.invalid/secret-part")
    arguments = ["watch", str(project), "--baseline", str(base), "--webhook-env", "HOOK_URL"]
    assert cli.main(arguments) == 1  # the confirmed indicator stays despite the baseline
    text = json.loads(sent[0][1])["text"]
    assert "WS-IOC-003" in text and "WS-PER" not in text and "setup.mjs" not in text
    assert "secret-part" not in capsys.readouterr().out

    def broken(_url: str, _body: bytes) -> None:
        raise OSError("https://hooks.example.invalid/secret-part")

    monkeypatch.setattr(watch.send, "__defaults__", (broken,))
    assert cli.main(arguments) == 2
    assert "secret-part" not in capsys.readouterr().out
    assert cli.main(["watch", str(project), "--webhook-env", "ABSENT"]) == 2
    assert cli.main(["watch", str(project), "--baseline", str(project / "package-lock.json")]) == 2
    assert cli.main(["response", str(project)]) == 0
    assert "Ne commencez PAS" in capsys.readouterr().out
    many = Report([Finding(str(i), "R", Confidence.IOC, "m") for i in range(30)])
    assert "et 10 autres" in watch.message(many, "p")
    with pytest.raises(OSError):
        watch.https_post("http://example.invalid", b"")


def test_playbook_keeps_the_safe_order(feed: Feed) -> None:
    text = playbook.build(Report(), feed, TODAY)
    order = [
        "Isoler du réseau",
        "Supprimer la persistance",
        "machine SAINE",
        "Nettoyer",
        "Reconstruire",
        "Auditer GitHub",
    ]
    positions = [text.index(title) for title in order]
    assert positions == sorted(positions)
    assert text.index("Ne commencez PAS") < positions[0] and "Jetons GitHub" in text
    assert "DeviceNetworkEvents" in text and "ne prouve pas" in text
    assert "fort(s)" in playbook.build(Report([Finding("a", "R", Confidence.BEHAVIOR, "m")]), feed, TODAY)
    empty = Feed(1, TODAY, ())
    assert "Aucun domaine" in playbook.hunting_queries(empty)


def test_explain_and_check(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["explain", "ws-per-001"]) == 0 and cli.main(["explain", "WS-ZZ-000"]) == 2
    old = (dt.datetime.now(dt.UTC) - dt.timedelta(days=30)).isoformat()
    packument: dict[str, Any] = {"versions": {"1.14.1": {}}, "time": {"1.14.1": old}}
    monkeypatch.setattr(registry, "https_fetch", lambda *_: json.dumps(packument).encode())
    assert cli.main(["check", "axios@1.14.1"]) == 1
    assert "WS-GRD-002" in capsys.readouterr().out
    assert cli.main(["check", "axios@9.9.9"]) == 2 and cli.main(["check", "no-version"]) == 2
    assert cli.main(["check", "../x@1"]) == 2

    def offline(*_: object) -> bytes:
        raise OSError

    monkeypatch.setattr(registry, "https_fetch", offline)
    assert cli.main(["check", "axios@1.0.0"]) == 2


def test_feed_update(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    builtin = load_builtin()
    body = "schema: 1\nsequence: {}\ngenerated: 2026-12-30\nindicators: []\n"
    key = Ed25519PrivateKey.generate()
    import base64

    def signed(sequence: int, using: Ed25519PrivateKey = key) -> tuple[list[str], bytes]:
        data = body.format(sequence).encode()
        (tmp_path / "f.yaml").write_bytes(data)
        (tmp_path / "f.sig").write_text(base64.b64encode(using.sign(data)).decode())
        public = using.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return [
            "intel",
            "update",
            "--from",
            str(tmp_path / "f.yaml"),
            "--signature",
            str(tmp_path / "f.sig"),
            "--public-key",
            base64.b64encode(public).decode(),
        ], data

    arguments, _ = signed(builtin.sequence + 1)
    assert cli.main(arguments) == 0 and not (tmp_path / "home").exists()  # simulation
    assert cli.main([*arguments, "--apply"]) == 2  # no terminal, no confirmation
    monkeypatch.setattr(cli, "ask", lambda _q: True)
    assert cli.main([*arguments, "--apply"]) == 0
    assert update.active_feed()[0].sequence == builtin.sequence + 1
    assert cli.main(arguments) == 2  # not newer
    other, _ = signed(builtin.sequence + 9, Ed25519PrivateKey.generate())
    assert cli.main(other) == 2  # another key
    assert cli.main(["intel", "status"]) == 0
    assert cli.main(["intel", "update"]) == 2
    (tmp_path / "home" / "feed.yaml").write_text("tampered")
    assert cli.main(["intel", "status"]) == 0
    assert "ignorée" in capsys.readouterr().err
    with pytest.raises(FeedError):
        update.check(b"x", "sig", "not base64 !")
    monkeypatch.setattr(registry, "https_fetch", lambda *_: b"remote")
    assert cli._read_source("https://example.invalid/f") == b"remote"


def ask(made: server.Server, method: str, params: Any = None, identifier: Any = 1) -> Any:
    answer = made.respond(
        json.dumps({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
    )
    assert answer is not None and "\n" not in answer
    return json.loads(answer)


def test_mcp_server(project: Path, feed: Feed) -> None:
    made = server.Server(project, feed)
    assert (
        ask(made, "initialize", {"protocolVersion": server.LEGACY})["result"]["serverInfo"]["name"]
        == "wormsieve"
    )
    assert ask(made, "server/discover")["result"]["supportedVersions"] == [server.MODERN]
    assert ask(made, "ping")["result"] == {}
    tools = ask(made, "tools/list")["result"]["tools"]
    assert all(t["annotations"]["readOnlyHint"] for t in tools) and len(tools) == 3

    def call(name: str, **arguments: str) -> Any:
        return ask(made, "tools/call", {"name": name, "arguments": arguments})

    assert "WS-PER-001" in call("scan")["result"]["content"][0]["text"]
    assert "Isoler du réseau" in call("incident_playbook", path=".")["result"]["content"][0]["text"]
    assert call("explain_rule", rule="ws-per-001")["result"]["isError"] is False
    assert call("explain_rule", rule="x")["result"]["isError"] is True
    assert call("scan", path="..")["result"]["isError"] is True
    assert call("delete")["error"]["code"] == -32602
    assert ask(made, "resources/list")["error"]["code"] == -32601
    assert made.respond('{"jsonrpc":"2.0","method":"notifications/initialized"}') is None
    for line, code in (("{", -32700), ("[1]", -32600), ("x" * (server.MAX_LINE + 1), -32600)):
        assert json.loads(made.respond(line) or "")["error"]["code"] == code
    out = io.StringIO()
    server.serve(project, feed, io.StringIO('\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n'), out)
    assert json.loads(out.getvalue())["id"] == 7


def test_action_file_is_pinned_and_safe() -> None:
    root = Path(__file__).resolve().parent.parent
    for path in (root / "action.yml", root / "docs" / "examples" / "wormsieve.yml"):
        text = path.read_text(encoding="utf-8")
        for row in text.splitlines():
            if "uses:" in row and "OWNER/" not in row:
                assert len(row.split("@")[1].split()[0]) == 40, row
        for block in text.split("run: |")[1:]:
            assert "${{" not in block.split("\n    - ")[0]


def test_cyclonedx_has_a_stable_serial_number() -> None:
    first, second = formats.cyclonedx([]), formats.cyclonedx([])
    assert first == second
    assert json.loads(first)["serialNumber"].startswith("urn:uuid:")
