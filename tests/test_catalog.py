"""Consistency of the rule catalogue and of the generated document."""

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gen_detections", ROOT / "scripts" / "gen_detections.py")
assert spec is not None and spec.loader is not None
gen = importlib.util.module_from_spec(spec)
sys.modules["gen_detections"] = gen
spec.loader.exec_module(gen)
CATALOG = gen.load()


def test_ids_are_unique_and_well_formed() -> None:
    ids = [rule["id"] for rule in CATALOG["rules"]]
    assert len(ids) == len(set(ids))
    assert all(re.fullmatch(r"WS-[A-Z]{2,3}-\d{3}", rule_id) for rule_id in ids)


def test_fields_are_valid() -> None:
    for rule in CATALOG["rules"]:
        assert rule["confidence"] in gen.LABELS, rule["id"]
        assert rule["status"] in {"sourced", "to_verify"}, rule["id"]
        assert rule["step"] in {2, 3, 4, 5}, rule["id"]
        assert rule["title"] and rule["false_positives"], rule["id"]


def test_sourced_rules_have_known_https_sources() -> None:
    for rule in CATALOG["rules"]:
        assert set(rule["sources"]) <= set(CATALOG["sources"]), rule["id"]
        if rule["status"] == "sourced":
            assert rule["sources"], rule["id"]
    assert all(url.startswith("https://") for url in CATALOG["sources"].values())


def test_every_spec_feature_has_a_rule() -> None:
    expected = {
        "guard",
        "config-doctor",
        "typosquat",
        "capability-diff",
        "pre-commit",
        "inventory",
        "intel",
        "lifecycle",
        "static",
        "persistence",
        "git-forensics",
        "provenance",
        "reachability",
        "ci-hardening",
        "ci-runtime",
    }
    assert {rule["feature"] for rule in CATALOG["rules"]} == expected


def test_detections_document_is_up_to_date() -> None:
    assert (ROOT / "docs" / "detections.md").read_text(encoding="utf-8") == gen.render(CATALOG)


def test_modules_are_importable_and_inert() -> None:
    sys.path.insert(0, str(ROOT / "src"))
    for path in (ROOT / "src" / "wormsieve").rglob("*.py"):
        parts = path.relative_to(ROOT / "src").with_suffix("").parts
        name = ".".join(part for part in parts if part != "__init__")
        assert importlib.import_module(name)


def test_implemented_rules_and_code_agree() -> None:
    source = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").rglob("*.py"))
    emitted = set(re.findall(r'"(WS-[A-Z]{2,3}-\d{3})"', source))
    assert emitted == {rule["id"] for rule in CATALOG["rules"] if rule.get("implemented")}
