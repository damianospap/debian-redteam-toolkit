"""Prove a program starts: as 'nobody', without network or new privileges, in a throwaway home."""

from __future__ import annotations

import os
import pwd
import re
import tempfile

from .system import Failed, run

NOT_EXECUTED = (125, 126, 127)  # unshare or setpriv could not run the program


def version_pattern(version: str) -> str:
    """Match a whole version: 1.2.0 is not satisfied by 11.2.0, 1.2.01 or 1.2.0.1."""
    return rf"(?<![0-9.]){re.escape(version)}(?!\.?[0-9])"


def start_check(command: list[str], pattern: str) -> str:
    """Run `command` confined and return the line of its output that matches `pattern`."""
    nobody = pwd.getpwnam("nobody")
    with tempfile.TemporaryDirectory(prefix="rtk-start-") as home:
        os.chown(home, nobody.pw_uid, nobody.pw_gid)
        done = run(
            ["/usr/bin/unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
             "/usr/bin/setpriv", f"--reuid={nobody.pw_uid}", f"--regid={nobody.pw_gid}",
             "--clear-groups", "--no-new-privs", "--", *command],
            check=False,
            timeout=60,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": home},
        )
    output = done.stdout + done.stderr
    line = next((line for line in output.splitlines() if re.search(pattern, line)), None)
    if line is None or done.returncode < 0 or done.returncode in NOT_EXECUTED:
        raise Failed(
            f"{command[0]} did not start as expected (exit {done.returncode}, wanted {pattern!r}): "
            f"{output.strip()[-300:]}"
        )
    return line.strip()
