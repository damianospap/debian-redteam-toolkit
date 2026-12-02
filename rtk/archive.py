"""Take exactly one file out of a downloaded artifact.

Paths, owners, permissions and links stored in an archive are never applied to the
filesystem: the caller chooses the destination and its mode.
"""

from __future__ import annotations

import contextlib
import gzip
import os
import stat
import tarfile
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import IO

from .system import Failed

LIMIT = 1 << 30  # no tool here expands beyond 1 GiB
BROKEN = (OSError, EOFError, RuntimeError, NotImplementedError,
          zipfile.BadZipFile, tarfile.TarError, zlib.error)


def _only(matches: list, source: Path, member: str):
    if len(matches) != 1:
        raise Failed(f"{source.name}: expected one entry '{member}', found {len(matches)}")
    return matches[0]


@contextlib.contextmanager
def _open(source: Path, kind: str, member: str) -> Iterator[IO[bytes]]:
    if kind == "zip":
        with zipfile.ZipFile(source) as archive:
            entry = _only([e for e in archive.infolist() if e.filename == member], source, member)
            # The upper bits hold a Unix mode; 0 means the archiver recorded none.
            if entry.is_dir() or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG):
                raise Failed(f"{source.name}: '{member}' is not a regular file")
            with archive.open(entry) as stream:
                yield stream
    elif kind == "tar.gz":
        with tarfile.open(source, "r:gz") as archive:
            entries = [e for e in archive.getmembers() if e.name.removeprefix("./") == member]
            entry = _only(entries, source, member)
            if not entry.isreg():
                raise Failed(f"{source.name}: '{member}' is not a regular file")
            with archive.extractfile(entry) as stream:
                yield stream
    else:
        with (gzip.open if kind == "gz" else open)(source, "rb") as stream:
            yield stream


def extract(source: Path, kind: str, member: str, destination: Path, limit: int = LIMIT) -> None:
    """Write the selected file to `destination`, which must not exist yet."""
    try:
        with _open(source, kind, member) as stream:
            handle = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "wb") as output:
                size = 0
                while chunk := stream.read(1 << 20):
                    size += len(chunk)
                    if size > limit:
                        raise Failed(f"{source.name}: expands beyond {limit} bytes")
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
    except BROKEN as error:
        raise Failed(f"{source.name}: cannot unpack: {error}") from None
