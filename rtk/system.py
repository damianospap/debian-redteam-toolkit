"""Process, file and ownership primitives shared by the other modules."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import logging
import os
import shlex
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

log = logging.getLogger("rtk")

# Nothing from the caller's environment reaches a child process.
SYSTEM_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C.UTF-8",
    "HOME": "/root",
    "DEBIAN_FRONTEND": "noninteractive",
}


class Refused(Exception):
    """A precondition is not met. Nothing has been installed."""


class Failed(Exception):
    """A step or a check did not produce a verified result."""


def run(
    argv: list[str],
    *,
    check: bool = True,
    timeout: int = 600,
    env: dict[str, str] | None = None,
    text: bool = True,
) -> subprocess.CompletedProcess:
    """Run a command without a shell. argv[0] is always an absolute path."""
    log.debug("run: %s", shlex.join(argv))
    try:
        done = subprocess.run(
            argv,
            env=SYSTEM_ENV if env is None else env,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=text,
            errors="replace" if text else None,
        )
    except FileNotFoundError:
        raise Failed(f"{argv[0]} is not installed") from None
    except subprocess.TimeoutExpired:
        raise Failed(f"{argv[0]} did not finish within {timeout} seconds") from None
    if check and done.returncode != 0:
        stderr = done.stderr if text else done.stderr.decode(errors="replace")
        tail = "\n".join(stderr.strip().splitlines()[-8:])
        raise Failed(f"{shlex.join(argv)} exited {done.returncode}\n{tail}")
    return done


def sha256_file(path: Path) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def writable_by_non_root(path: Path) -> str | None:
    """Say why an unprivileged account could change `path`, or None if it cannot."""
    real = Path(os.path.realpath(path))
    for part in (real, *real.parents):
        info = os.lstat(part)
        if info.st_uid != 0:
            return f"{part} belongs to uid {info.st_uid}, not root"
        if info.st_mode & 0o022:
            return f"{part} is writable by its group or by everyone"
    return None


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    """Replace `path` in one step: readers see the old content or the new, never a mix."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(content)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    fsync_directory(path.parent)


@contextlib.contextmanager
def exclusive_lock(path: Path) -> Iterator[None]:
    with open(path, "a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused(f"another run holds {path}") from None
        yield
