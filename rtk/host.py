"""What this system claims to be, and whether it may be changed.

These checks read local state, so they catch mistakes and drift. The cryptographic
evidence is in apt.py. Neither can vouch for a system whose root account is hostile.
"""

from __future__ import annotations

import os
import platform
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .config import Manifest
from .system import Failed, run

DPKG = "/usr/bin/dpkg"
DPKG_QUERY = "/usr/bin/dpkg-query"
QUBESDB_READ = Path("/usr/bin/qubesdb-read")
DEBIAN_VERSION = Path("/etc/debian_version")
# Minimal images routinely omit these trees; their absence says nothing about integrity.
OPTIONAL_TREES = tuple(f"/usr/share/{name}/" for name in ("doc", "man", "info", "locale", "lintian"))
VERIFY_LINE = re.compile(r"^\S+\s+(?P<conffile>c\s+)?(?P<path>/.*)$")


def os_identity(manifest: Manifest) -> str:
    fields = platform.freedesktop_os_release()
    expected = {"ID": "debian", "VERSION_ID": manifest.release, "VERSION_CODENAME": manifest.codename}
    wrong = [f"{key}={fields.get(key)!r}" for key, value in expected.items() if fields.get(key) != value]
    if wrong:
        raise Failed(f"os-release reports {', '.join(wrong)}; this manifest is for Debian {manifest.release}")
    version = DEBIAN_VERSION.read_text().strip()
    base_files = installed_version("base-files")
    for source, value in (("/etc/debian_version", version), ("package base-files", base_files)):
        if not re.match(rf"{manifest.release}(?!\d)", value):
            raise Failed(f"{source} reports {value}, expected release {manifest.release}")
    return f"Debian {version} ({manifest.codename}), base-files {base_files}"


def architecture() -> str:
    packaged = run([DPKG, "--print-architecture"]).stdout.strip()
    machine = os.uname().machine
    if (packaged, machine) != ("amd64", "x86_64"):
        raise Failed(f"dpkg says {packaged}, the kernel says {machine}; only amd64 on x86_64 is supported")
    return "amd64 on x86_64"


def package_database() -> str:
    if audit := run([DPKG, "--audit"]).stdout.strip():
        raise Failed(f"unfinished or broken packages (see 'dpkg --configure -a'):\n{audit}")
    return "no half-installed packages"


def installed_version(package: str) -> str:
    query = "--showformat=${db:Status-Abbrev}\t${Version}\n"
    done = run([DPKG_QUERY, "--show", query, package], check=False)
    status, _, version = done.stdout.partition("\n")[0].partition("\t")
    if done.returncode != 0 or status[1:2] != "i":
        raise Failed(f"{package} is not installed")
    return version


def require_unmodified(packages: Iterable[str]) -> str:
    """Installed files must match dpkg's checksums. Configuration files may differ."""
    problems = []
    for package in packages:
        installed_version(package)
        done = run([DPKG, "--verify", package], check=False)
        if done.returncode != 0 and not done.stdout:
            raise Failed(f"cannot verify {package}: {done.stderr.strip()}")
        for line in done.stdout.splitlines():
            found = VERIFY_LINE.match(line)
            # A line that cannot be read counts as a problem.
            if not found or not (found["conffile"] or found["path"].startswith(OPTIONAL_TREES)):
                problems.append(f"{package}: {line}")
    if problems:
        raise Failed("files differ from the package records:\n  " + "\n  ".join(problems[:20]))
    return "files match the package records"


@dataclass(frozen=True)
class Qube:
    kind: str  # TemplateVM, StandaloneVM, AppVM, DispVM
    persistence: str  # full, rw-only, none


def qube() -> Qube | None:
    """None outside Qubes OS. dom0 publishes both facts to each qube through QubesDB."""
    if not QUBESDB_READ.exists():
        return None

    def read(key: str) -> str:
        value = run([str(QUBESDB_READ), key], check=False).stdout.strip()
        if not value:
            raise Failed(f"qubesdb-read gave no value for {key}")
        return value

    return Qube(read("/qubes-vm-type"), read("/qubes-vm-persistence"))


def require_persistent_root() -> str:
    found = qube()
    if found is None:
        return "not a Qubes qube"
    if found.persistence != "full":
        raise Failed(
            f"this is a {found.kind} with '{found.persistence}' persistence: software installed here "
            "is lost at shutdown. Run 'apply' in the template or in a standalone"
        )
    return f"{found.kind}: the root filesystem persists"
