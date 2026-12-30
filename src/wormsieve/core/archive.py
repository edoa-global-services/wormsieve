"""Read a .tgz in memory, with bounds. Nothing is ever extracted to disk."""

import gzip
import io
import tarfile
import zlib
from dataclasses import dataclass


class ArchiveError(ValueError):
    pass


@dataclass(frozen=True)
class ArchiveLimits:
    max_compressed: int = 100 * 1024 * 1024
    max_expanded: int = 300 * 1024 * 1024
    max_members: int = 30_000


def read_tgz(data: bytes, limits: ArchiveLimits | None = None) -> dict[str, bytes]:
    """Regular files of an npm tarball, keyed by path without the leading directory."""
    limits = limits or ArchiveLimits()
    if len(data) > limits.max_compressed:
        raise ArchiveError("archive trop volumineuse")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            expanded = stream.read(limits.max_expanded + 1)
        if len(expanded) > limits.max_expanded:
            raise ArchiveError("archive piégée : taille décompressée excessive")
        files: dict[str, bytes] = {}
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
            for count, member in enumerate(archive, 1):
                if count > limits.max_members:
                    raise ArchiveError("archive piégée : trop de fichiers")
                parts = member.name.replace("\\", "/").split("/")
                if ".." in parts or member.name.startswith("/"):
                    raise ArchiveError("chemin dangereux dans l'archive")
                if not member.isfile():
                    continue  # links and devices are ignored
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                name = "/".join(p for p in parts[1:] if p not in ("", "."))
                if name in files:
                    raise ArchiveError("fichier en double dans l'archive")
                files[name] = handle.read()
    except (OSError, EOFError, tarfile.TarError, zlib.error) as error:
        raise ArchiveError(f"archive illisible ({type(error).__name__})") from error
    return files
