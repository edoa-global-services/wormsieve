"""Build one executable file with PyInstaller, then check that it runs."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(name: str) -> None:
    import PyInstaller.__main__  # only in the `release` dependency group

    out = ROOT / "release-bin"
    with tempfile.TemporaryDirectory() as work:
        entry = Path(work) / "entry.py"
        entry.write_text("import sys\nfrom wormsieve.cli import main\nsys.exit(main())\n", encoding="utf-8")
        PyInstaller.__main__.run(
            [
                str(entry),
                "--onefile",
                "--name",
                name,
                "--noconfirm",
                "--clean",
                "--distpath",
                str(out),
                "--workpath",
                str(Path(work) / "w"),
                "--specpath",
                work,
                "--collect-data",
                "wormsieve",
                "--add-data",
                f"{ROOT / 'rules' / 'catalog.toml'}:wormsieve/data",
            ]
        )
    notices = out / f"{name}.THIRD_PARTY_NOTICES.txt"
    script = str(ROOT / "scripts" / "gen_notices.py")
    subprocess.run([sys.executable, script, str(notices)], check=True)  # noqa: S603 - our own script
    binary = shutil.which(str(out / name))
    if not binary:
        raise SystemExit("binaire absent")
    for command in (["intel", "status"], ["explain", "WS-PER-001"]):
        subprocess.run([binary, *command], check=True)  # noqa: S603 - the file built above


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "wormsieve")
