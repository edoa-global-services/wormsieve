"""Collect the licence texts of everything the single-file executable embeds."""

import json
import sys
import sysconfig
from importlib.metadata import distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ("pyyaml", "cryptography", "cffi", "pycparser")
BUNDLER = ("pyinstaller", "pyinstaller-hooks-contrib")  # bootloader and runtime hooks
MARKERS = ("LICENSE", "LICENCE", "COPYING", "NOTICE")


def _section(title: str, text: str) -> str:
    return f"{'=' * 78}\n{title}\n{'=' * 78}\n\n{text.strip()}\n\n"


def _python_licence() -> str:
    for folder in (Path(sysconfig.get_path("stdlib")), Path(sys.base_prefix)):
        path = folder / "LICENSE.txt"
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    raise SystemExit("licence de Python introuvable : mentions incomplètes")


def _package_licences(name: str) -> str:
    dist = distribution(name)
    texts = [
        _section(
            f"{name} {dist.version} : {file.name}", Path(str(file.locate())).read_text("utf-8", "replace")
        )
        for file in dist.files or []
        if any(marker in file.name.upper() for marker in MARKERS)
    ]
    if not texts:
        raise SystemExit(f"licence introuvable pour {name}")
    return "".join(texts)


def _compiled_components() -> str:
    """Components compiled into cryptography, from the SBOM files its wheel ships."""
    lines = set()
    for file in distribution("cryptography").files or []:
        if "sboms" not in file.parts:
            continue
        for part in json.loads(Path(str(file.locate())).read_text("utf-8")).get("components", []):
            found = [x.get("expression") or x.get("license", {}).get("id") for x in part.get("licenses", [])]
            licence = ", ".join(x for x in found if x) or "licence non indiquée"
            lines.add(f"{part['name']} {part.get('version', '')} : {licence}")
    if not lines:
        raise SystemExit("liste des composants de cryptography introuvable")
    return _section("Composants compilés dans cryptography (noms et licences)", "\n".join(sorted(lines)))


def notices(packages: tuple[str, ...]) -> str:
    parts = [
        "Composants tiers inclus dans l'exécutable. WormSieve lui-même est sous Apache-2.0.\n"
        "Les composants compilés dans cryptography sont listés à la fin,\n"
        "sans le texte de leurs licences.\n\n",
        _section("WormSieve", (ROOT / "LICENSE").read_text(encoding="utf-8")),
        _section(f"Python {sys.version.split()[0]}", _python_licence()),
    ]
    parts += [_package_licences(name) for name in packages]
    parts.append(_compiled_components())
    return "".join(parts)


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(notices(RUNTIME + BUNDLER), encoding="utf-8", newline="\n")
