"""Render docs/detections.md from rules/catalog.toml."""

import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LABELS = {"ioc": "IOC confirmé", "behavior": "comportement fort", "heuristic": "heuristique"}


def load() -> dict[str, Any]:
    with (ROOT / "rules" / "catalog.toml").open("rb") as handle:
        return tomllib.load(handle)


def render(catalog: dict[str, Any]) -> str:
    lines = [
        "# Règles de détection et sources",
        "",
        "Fichier généré par `scripts/gen_detections.py` : modifier `rules/catalog.toml`.",
        f"Sources lues le {catalog['checked']}.",
        "Le niveau indiqué est celui que la règle pourra annoncer au mieux dans son cas nominal.",
        "",
    ]
    for rule in catalog["rules"]:
        state = "sourcé" if rule["status"] == "sourced" else "**à vérifier**"
        links = ", ".join(f"[{key}]({catalog['sources'][key]})" for key in rule["sources"])
        lines += [
            f"## {rule['id']} — {rule['title']}",
            "",
            f"- Fonction : {rule['feature']} (étape {rule['step']})",
            f"- Confiance : {LABELS[rule['confidence']]}",
            f"- Implémentée : {'oui' if rule.get('implemented') else 'non'}",
            f"- État de la source : {state}",
            f"- Sources : {links or 'aucune pour le moment'}",
            f"- Faux positifs / réserves : {rule['false_positives']}",
            "",
        ]
    return "\n".join(lines)


if __name__ == "__main__":
    (ROOT / "docs" / "detections.md").write_text(render(load()), encoding="utf-8", newline="\n")
    sys.stdout.write("docs/detections.md written\n")
