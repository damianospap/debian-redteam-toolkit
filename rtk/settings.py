"""The only system configuration this tool owns: command links and a few kernel settings."""

from __future__ import annotations

import os
from pathlib import Path

from .system import Failed, atomic_write

KERNEL = {
    "fs.suid_dumpable": "0",  # privileged programs never dump their memory
    "kernel.core_pattern": "|/usr/bin/false",  # core files would store credentials from memory
    "kernel.dmesg_restrict": "1",  # the kernel log is for root only
    "kernel.kptr_restrict": "2",  # kernel addresses are hidden
    "kernel.yama.ptrace_scope": "1",  # no reading the memory of unrelated processes
}
SYSCTL_FILE = Path("/etc/sysctl.d/90-redteam-toolkit.conf")
PROC_SYS = Path("/proc/sys")
# Not /usr/local: each Qubes app qube mounts its own there, hiding the template's files.
# Not a profile script: only login shells read those.
COMMAND_DIR = Path("/usr/bin")


def _sysctl_content() -> str:
    # A leading "-" tells systemd-sysctl to skip a key this kernel does not have.
    return "".join(f"-{key} = {value}\n" for key, value in KERNEL.items())


def _points_into(link: Path, directory: Path) -> bool:
    return link.is_symlink() and Path(os.readlink(link)).parent == directory


def require_free_names(bin_directory: Path, names: list[str]) -> str:
    """Never replace a file that something else put on the PATH."""
    taken = [
        str(link)
        for link in (COMMAND_DIR / name for name in names)
        if os.path.lexists(link) and not _points_into(link, bin_directory)
    ]
    if taken:
        raise Failed(f"already present and not created by this tool: {', '.join(taken)}")
    return f"{len(names)} command names are free or already ours"


def apply(bin_directory: Path, names: list[str]) -> None:
    require_free_names(bin_directory, names)
    for link in COMMAND_DIR.iterdir():  # links of tools that left the manifest go too
        if _points_into(link, bin_directory):
            link.unlink()
    for name in names:
        (COMMAND_DIR / name).symlink_to(bin_directory / name)
    atomic_write(SYSCTL_FILE, _sysctl_content())
    for key, value in KERNEL.items():
        node = PROC_SYS / key.replace(".", "/")
        if node.exists():
            node.write_text(value + "\n")


def check(bin_directory: Path, names: list[str]) -> str:
    wrong = [
        f"{COMMAND_DIR / name} does not point to the active release"
        for name in names
        if not _points_into(COMMAND_DIR / name, bin_directory)
        or Path(os.readlink(COMMAND_DIR / name)).name != name
    ]
    if not SYSCTL_FILE.is_file() or SYSCTL_FILE.read_text() != _sysctl_content():
        wrong.append(f"{SYSCTL_FILE} is missing or altered")
    absent = []
    for key, value in KERNEL.items():
        node = PROC_SYS / key.replace(".", "/")
        if not node.exists():
            absent.append(key)
        elif (actual := node.read_text().strip()) != value:
            wrong.append(f"{key} is {actual!r}, expected {value!r}")
    if wrong:
        raise Failed("; ".join(wrong))
    return "in effect" + (f"; this kernel lacks {', '.join(absent)}" if absent else "")
