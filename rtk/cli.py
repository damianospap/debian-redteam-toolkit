"""Command line, logging and the three outcomes: ready (0), failed (1), refused (2)."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from . import fetch, install, pin, verify
from .apt import SQV
from .config import FINGERPRINT, Manifest, load_manifest, load_pins
from .store import Store
from .system import (
    Failed,
    Refused,
    atomic_write,
    exclusive_lock,
    log,
    run,
    sha256_file,
    writable_by_non_root,
)

SOURCE = Path(__file__).resolve().parent.parent
ROOT = Path("/opt/redteam-toolkit")
CACHE = Path("/var/cache/redteam-toolkit")
LOGS = Path("/var/log/redteam-toolkit")
LOCK_FILE = Path("/run/redteam-toolkit.lock")
EXIT_STATUS = {"ready": 0, "failed": 1, "refused": 2}
SUCCESS = {
    "apply": "READY",
    "verify": "READY",
    "rollback": "RESTORED (run 'verify' with the matching lock.json)",
    "pin": "PINNED (review lock.json before using it)",
}


TOOLKIT_SIGNATURE = "toolkit.sig"


def fingerprint() -> str:
    """One hash over every file of this copy, equal to what the command in the README prints.

    Excludes only its own detached signature (see require_toolkit_signature): that file
    certifies this value, so it cannot also be an input to it. Compare this with the
    reviewed copy before the first run: a changed toolkit could report any value it likes.
    """
    names = sorted(
        path.relative_to(SOURCE).as_posix()
        for path in SOURCE.rglob("*")
        if path.is_file()
        and path.relative_to(SOURCE).as_posix() != TOOLKIT_SIGNATURE
        and not {"__pycache__", ".git"} & set(path.relative_to(SOURCE).parts)
    )
    listing = "".join(f"{sha256_file(SOURCE / name)}  ./{name}\n" for name in names)
    return hashlib.sha256(listing.encode()).hexdigest()


def require_protected_source() -> None:
    """Code that runs as root must be plain files that nobody else can change."""
    for path in (SOURCE, *SOURCE.rglob("*")):
        why = f"{path} is a symbolic link" if path.is_symlink() else writable_by_non_root(path)
        if why:
            raise Refused(f"the toolkit is not protected: {why}. Copy it to a root-owned directory (README)")


def require_toolkit_signature(manifest: Manifest) -> None:
    """If manifest.toml trusts a source signer, 'toolkit.sig' must certify this exact copy.

    A no-op until trust.source names a signer: integrity then rests, as before, on the
    manual fingerprint compare the README describes ahead of the first run.
    """
    if not manifest.source.fingerprints:
        return
    signature = SOURCE / TOOLKIT_SIGNATURE
    if not signature.is_file():
        raise Refused(f"manifest.toml trusts a source signer but {signature} is missing")
    with tempfile.TemporaryDirectory(prefix="rtk-toolkit-sqv-") as directory:
        content = Path(directory) / "content"
        done = run(
            [SQV, "--keyring", str(manifest.source.keyring), "--cleartext",
             "--output", str(content), str(signature)],
            check=False,
        )
        # sqv prints the fingerprint of each certificate with a good signature.
        signers = {word for word in done.stdout.split() if re.fullmatch(FINGERPRINT, word)}
        if done.returncode != 0 or not signers:
            reason = done.stderr.strip()[-300:] or "sqv reported no signer fingerprint"
            raise Refused(f"{signature}: {reason}")
        if not signers & manifest.source.fingerprints:
            raise Refused(f"{signature}: signed, but not by a fingerprint listed in trust.source")
        text = content.read_text(encoding="utf-8")
    expected = f"redteam-toolkit fingerprint 1\nsha256 {fingerprint()}\n"
    if text != expected:
        raise Refused(f"{signature}: signed fingerprint does not match this copy")


def chained_to_previous_report(logs: Path) -> str | None:
    """sha256 of the most recent existing report in `logs`, or None for the first ever.

    Editing or deleting an old report changes or removes the value a later one recorded
    here, so the two stop matching; nothing stops either outright (an account that can
    write `logs` can rewrite the whole chain to hide that). Ship reports to storage this
    system cannot reach for anything stronger.
    """
    earlier = sorted(logs.glob("*.json"))
    return sha256_file(earlier[-1]) if earlier else None


def outcome_of(action: Callable[[], bool]) -> str:
    """Translate however a command ends into exactly one outcome."""
    try:
        return "ready" if action() else "failed"
    except Refused as error:
        log.error("%s", error)
        return "refused"
    except Failed as error:
        log.error("%s", error)
    except KeyboardInterrupt:
        log.error("interrupted")
    except Exception:
        log.exception("unexpected error")
    return "failed"


def on_system(args: argparse.Namespace) -> str:
    """apply, verify and rollback: run as root, one at a time, and leave a report."""
    if os.geteuid() != 0:
        log.error("'%s' must run as root", args.command)
        return "refused"
    stamp = f"{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}-{args.command}"
    LOGS.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(LOGS / f"{stamp}.log")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    authorization = getattr(args, "authorization", None)
    report = verify.Report()

    def action() -> bool:
        with exclusive_lock(LOCK_FILE):
            require_protected_source()
            manifest = load_manifest(SOURCE / "manifest.toml")
            require_toolkit_signature(manifest)
            log.info("%s; authorization: %s; toolkit sha256 %s",
                     args.command, authorization or "-", fingerprint())
            releases = Store(ROOT)
            if args.command == "rollback":
                install.rollback(report, releases, authorization)
                return report.passed
            pins = load_pins(SOURCE / "lock.json", manifest)
            if args.command == "apply":
                install.apply(report, manifest, pins, releases, CACHE, authorization, args.proxy)
            else:
                verify.everything(report, manifest, pins, releases)
            return report.passed

    outcome = outcome_of(action)
    summary = {
        "command": args.command, "authorization": authorization,
        "outcome": outcome, "checks": report.results,
        "previous_sha256": chained_to_previous_report(LOGS),
    }
    atomic_write(LOGS / f"{stamp}.json", json.dumps(summary, indent=2) + "\n")
    return outcome


def update_lock(args: argparse.Namespace) -> str:
    def action() -> bool:
        pin.write_lock(
            load_manifest(SOURCE / "manifest.toml"), SOURCE / "lock.json",
            fetch.client(args.proxy), os.environ.get("GITHUB_TOKEN"),
            allow_fresh=args.allow_fresh, replace=args.replace,
        )
        return True

    return outcome_of(action)


def required_text(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return value.strip()


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="redteam-toolkit", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    apply_ = commands.add_parser("apply", help="install the manifest and verify the result (root)")
    back = commands.add_parser("rollback", help="activate the previous release (root)")
    commands.add_parser("verify", help="check this system against manifest and lock; offline (root)")
    update = commands.add_parser("pin", help="write lock.json from upstream releases (no root)")
    for command in (apply_, back):
        command.add_argument("--authorization", required=True, type=required_text,
                             help="change ticket or engagement reference, recorded with the run")
    for command in (apply_, update):
        command.add_argument("--proxy", help="HTTPS proxy (default in a Qubes template: the updates proxy)")
    update.add_argument("--allow-fresh", action="store_true", help="accept recently uploaded files")
    update.add_argument("--replace", action="store_true", help="accept changed bytes for a pinned version")
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    os.umask(0o022)
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.INFO)
    log.handlers[:] = [console]
    log.setLevel(logging.DEBUG)
    outcome = update_lock(args) if args.command == "pin" else on_system(args)
    log.info("RESULT: %s", SUCCESS[args.command] if outcome == "ready" else outcome.upper())
    return EXIT_STATUS[outcome]
