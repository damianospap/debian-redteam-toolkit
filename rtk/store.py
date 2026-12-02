"""Versioned releases under one root directory.

A new set is built beside the old one and becomes 'current' in a single rename, so an
interrupted or failed run leaves the previous set in service.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

from .system import Failed, Refused, atomic_write, fsync_directory, sha256_file

STAGING = ".staging-"
RECORD = "state.json"


class Store:
    def __init__(self, root: Path):
        self.root = root
        self.releases = root / "releases"
        self.current = root / "current"

    def active(self) -> Path:
        if not (self.current.is_symlink() and self.current.is_dir()):
            raise Failed("no release is active; run 'apply'")
        return self.current.resolve()

    def history(self) -> list[Path]:
        """Completed releases, oldest first (their names are timestamps)."""
        if not self.releases.is_dir():
            return []
        return sorted(path for path in self.releases.iterdir() if not path.name.startswith("."))

    def previous(self) -> Path:
        active = self.active().name
        older = [path for path in self.history() if path.name < active]
        if not older:
            raise Refused("there is no earlier release to return to")
        return older[-1]

    @contextlib.contextmanager
    def staging(self, name: str) -> Iterator[Path]:
        """A fresh directory that becomes releases/<name> only if the block succeeds."""
        self.releases.mkdir(parents=True, exist_ok=True)
        for leftover in self.releases.glob(STAGING + "*"):
            shutil.rmtree(leftover)
        work = self.releases / (STAGING + name)
        for directory in (work, work / "bin", work / "share"):
            directory.mkdir()
            directory.chmod(0o755)
        try:
            yield work
            os.rename(work, self.releases / name)
            fsync_directory(self.releases)
        finally:
            shutil.rmtree(work, ignore_errors=True)  # already gone after a successful rename

    def activate(self, release: Path) -> None:
        link = self.root / ".current.new"
        link.unlink(missing_ok=True)
        link.symlink_to(release.relative_to(self.root))
        os.replace(link, self.current)
        fsync_directory(self.root)

    def prune(self, keep: int = 3) -> None:
        active = self.active().name
        for old in self.history()[:-keep]:
            if old.name != active:
                shutil.rmtree(old)


def write_record(release: Path, record: dict) -> None:
    atomic_write(release / RECORD, json.dumps(record, indent=2) + "\n")


def recorded_files(release: Path) -> dict[str, str]:
    """{relative path: sha256} as written when the release was built."""
    try:
        record = json.loads((release / RECORD).read_text())
        return {name: entry["sha256"] for name, entry in record["files"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise Failed(f"{release / RECORD} cannot be read: {error!r}") from None


def differences(release: Path, expected: dict[str, str]) -> list[str]:
    """How the files in a release differ from {relative path: sha256}."""
    present = {
        path.relative_to(release).as_posix()
        for directory in ("bin", "share")
        for path in (release / directory).iterdir()
    }
    found = [f"{name}: not expected in this release" for name in sorted(present - expected.keys())]
    for name, digest in expected.items():
        path = release / name
        if path.is_symlink() or not path.is_file():
            found.append(f"{name}: missing or not a regular file")
        elif sha256_file(path) != digest:
            found.append(f"{name}: content differs")
    return found
