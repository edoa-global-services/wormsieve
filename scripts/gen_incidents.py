"""Write one incident sheet per campaign, from the indicators of the feed and nothing else."""

import sys
from pathlib import Path

from wormsieve.intel.feed import Feed, load_builtin

ROOT = Path(__file__).resolve().parent.parent


def render(feed: Feed) -> dict[str, str]:
    sheets = {}
    for campaign in sorted({i.campaign for i in feed.indicators}):
        found = [i for i in feed.indicators if i.campaign == campaign]
        lines = [
            f"# Fiche : {campaign}",
            "",
            "Générée par `scripts/gen_incidents.py` à partir du flux. La liste est **partielle** : lire les",
            "sources pour la liste complète. Conduite à tenir : `wormsieve response <dossier>`.",
            "Ne pas révoquer le jeton GitHub en premier.",
            "",
            f"Premier indicateur daté du {min(i.date for i in found).isoformat()}.",
            "",
            "## Indicateurs",
            "",
            "| Id | Type | Valeur | Confiance |",
            "|---|---|---|---|",
        ]
        for i in sorted(found, key=lambda i: i.id):
            value = i.value + (f" {', '.join(i.versions)}" if i.versions else "")
            if i.type == "domain":
                value = value.replace(".", "[.]")  # not clickable by accident
            lines.append(f"| {i.id} | {i.type} | `{value.replace('|', '/')}` | {i.confidence} |")
        lines += ["", "## Sources", ""]
        lines += [f"- {url}" for url in sorted({url for i in found for url in i.sources})]
        sheets[campaign] = "\n".join(lines) + "\n"
    return sheets


def main() -> None:
    for name, text in render(load_builtin()).items():
        (ROOT / "docs" / "incidents" / f"{name}.md").write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write("fiches écrites\n")


if __name__ == "__main__":
    main()
