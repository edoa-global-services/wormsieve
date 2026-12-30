"""Read-only file access that never follows links and bounds what it reads."""

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

_REPARSE_POINT = 0x400


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 20 * 1024 * 1024
    max_files: int = 300_000
    max_depth: int = 60
    max_seconds: float = 600.0


class Unreadable(Exception):
    """The file was not read; the message says why."""


def is_link(info: os.stat_result) -> bool:
    """Symbolic link, or a Windows directory junction."""
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISDIR(info.st_mode) and bool(attributes & _REPARSE_POINT)


def check_inside(root: Path, path: Path) -> None:
    """Refuse a path that goes through a link below `root`."""
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if is_link(os.lstat(current)):
            raise Unreadable("lien symbolique ou jonction non suivi")


def read_bytes(root: Path, path: Path, limit: int) -> bytes:
    try:
        check_inside(root, path)
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise Unreadable("pas un fichier ordinaire")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            # Ask for the file's size, not `limit`: read(n) reserves n bytes up front.
            data = handle.read(min(os.fstat(handle.fileno()).st_size, limit) + 1)
    except OSError as error:
        raise Unreadable(f"lecture impossible ({type(error).__name__})") from error
    if len(data) > limit:
        raise Unreadable(f"fichier de plus de {limit} octets")
    return data


def walk(root: Path, limits: Limits, skipped: list[tuple[Path, str]]) -> Iterator[Path]:
    """Regular files below `root`, in a stable order. `.git` is handled separately."""
    count = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        directory, depth = stack.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as error:
            skipped.append((directory, f"dossier illisible ({type(error).__name__})"))
            continue
        for entry in entries:
            path = Path(entry.path)
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as error:
                skipped.append((path, f"entrée illisible ({type(error).__name__})"))
                continue
            if is_link(info):
                skipped.append((path, "lien symbolique ou jonction non suivi"))
            elif stat.S_ISDIR(info.st_mode):
                if entry.name == ".git":
                    continue
                if depth >= limits.max_depth:
                    skipped.append((path, "profondeur maximale atteinte"))
                else:
                    stack.append((path, depth + 1))
            elif stat.S_ISREG(info.st_mode):
                count += 1
                if count > limits.max_files:
                    skipped.append((root, "nombre maximal de fichiers atteint : analyse incomplète"))
                    return
                yield path
