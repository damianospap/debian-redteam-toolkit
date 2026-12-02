"""Package sources, verified independently of apt's own configuration.

Chain of evidence: a key fingerprint listed in the manifest signs InRelease; InRelease
carries the hash of each package index; the indexes name every genuine package version.
apt checks the packages it downloads against those same indexes.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

from .config import FINGERPRINT, Manifest
from .host import DPKG_QUERY
from .system import Failed, run

APT_GET = "/usr/bin/apt-get"
APT_HELPER = "/usr/lib/apt/apt-helper"
SQV = "/usr/bin/sqv"  # the verifier apt itself uses on Debian 13
# Command-line options take precedence over apt's configuration files.
STRICT = (
    "-o", "APT::Get::AllowUnauthenticated=false",
    "-o", "Acquire::AllowInsecureRepositories=false",
    "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
)
INSTALL = (
    APT_GET, *STRICT,
    "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
    "-o", "DPkg::Lock::Timeout=300",  # wait for the system's own update jobs
    "--no-remove", "--no-install-recommends",
)
STANZA_FIELD = re.compile(rb"^(Package|Version|Architecture): (\S+)", re.MULTILINE)


@dataclass(frozen=True)
class Release:
    vendor: str  # "Debian" or "Qubes", decided by which key signed it
    suite: str
    signer: str
    hashes: dict[str, tuple[str, int]]  # index name -> (sha256, size)


@dataclass(frozen=True)
class Evidence:
    releases: tuple[Release, ...]
    offered: frozenset[tuple[str, str, str]]  # (package, version, architecture)

    def summary(self) -> str:
        return "; ".join(sorted(f"{r.vendor} {r.suite} signed by {r.signer[-16:]}" for r in self.releases))


def read_release(text: str, vendor: str, signer: str, codename: str, source: str) -> Release:
    """Apply the acceptance policy to the signed text of an InRelease file."""
    fields, hashes, section = {}, {}, ""
    for line in text.splitlines():
        if not line.startswith(" "):
            section, _, value = line.partition(":")
            fields[section] = value.strip()
        elif section == "SHA256":
            digest, size, name = line.split()
            hashes[name] = (digest, int(size))
    suite, origin = fields.get("Codename", ""), fields.get("Origin", "")
    if vendor == "Debian":
        accepted = {codename, f"{codename}-updates", f"{codename}-security", f"{codename}-backports"}
        genuine = origin in ("Debian", "Debian Backports")
    else:
        accepted, genuine = {codename}, True
    if not genuine or suite not in accepted:
        raise Failed(
            f"{source}: signed as origin '{origin}', suite '{suite}'; "
            f"accepted {vendor} suites: {', '.join(sorted(accepted))}"
        )
    expiry = fields.get("Valid-Until")
    if expiry and parsedate_to_datetime(expiry) < datetime.now(UTC):
        raise Failed(f"{source}: signed metadata expired on {expiry}; refresh the package lists")
    return Release(vendor, suite, signer, hashes)


def verify_signature(inrelease: Path, manifest: Manifest, source: str) -> Release:
    strangers, notes = set(), []
    with tempfile.TemporaryDirectory(prefix="rtk-sqv-") as directory:
        for vendor, trusted in (("Debian", manifest.debian), ("Qubes", manifest.qubes)):
            if not trusted.keyring.is_file():
                notes.append(f"{vendor} keyring {trusted.keyring} does not exist")
                continue
            content = Path(directory) / vendor
            done = run(
                [SQV, "--keyring", str(trusted.keyring), "--cleartext",
                 "--output", str(content), str(inrelease)],
                check=False,
            )
            # sqv prints the fingerprint of each certificate with a good signature.
            signers = {word for word in done.stdout.split() if re.fullmatch(FINGERPRINT, word)}
            if done.returncode != 0 or not signers:
                reason = done.stderr.strip()[-300:] or "sqv reported no signer fingerprint"
                notes.append(f"{vendor} keyring: {reason}")
                continue
            if accepted := signers & trusted.fingerprints:
                text = content.read_text(encoding="utf-8")
                return read_release(text, vendor, min(accepted), manifest.codename, source)
            strangers |= signers
    if strangers:
        raise Failed(
            f"{source}: valid signature, but no signer is listed in manifest.toml. "
            f"Signed by: {', '.join(sorted(strangers))}"
        )
    raise Failed(f"{source}: no valid signature from the Debian or Qubes keyring. {'; '.join(notes)}")


def release_file(index: Path, metakey: str) -> Path:
    """apt stores <repository>_dists_<suite>_<metakey> next to <repository>_dists_<suite>_InRelease."""
    stem = re.sub(r"\.(?:lz4|zst|gz|xz|bz2|lzma)$", "", str(index))
    suffix = metakey.replace("/", "_")
    if not stem.endswith(suffix):
        raise Failed(f"cannot locate the signed release for {index}")
    return Path(stem.removesuffix(suffix) + "InRelease")


def packages_in(index: bytes) -> Iterator[tuple[str, str, str]]:
    for stanza in index.split(b"\n\n"):
        fields = dict(STANZA_FIELD.findall(stanza))
        if len(fields) == 3:
            yield tuple(fields[key].decode() for key in (b"Package", b"Version", b"Architecture"))


def verify_sources(manifest: Manifest) -> Evidence:
    """Verify every package index apt could install from."""
    listing = run([APT_GET, "indextargets", "--format",
                   "$(FILENAME)\t$(METAKEY)\t$(REPO_URI)", "Identifier: Packages"]).stdout
    releases: dict[Path, Release] = {}
    offered: set[tuple[str, str, str]] = set()
    for line in listing.splitlines():
        filename, metakey, source = line.split("\t")
        path = release_file(Path(filename), metakey)
        if path not in releases:
            releases[path] = verify_signature(path, manifest, source)
        index = run([APT_HELPER, "cat-file", filename], text=False).stdout
        if releases[path].hashes.get(metakey) != (hashlib.sha256(index).hexdigest(), len(index)):
            raise Failed(f"{source} {metakey}: the stored index does not match the signed hash")
        offered.update(packages_in(index))
    debian = {release.suite for release in releases.values() if release.vendor == "Debian"}
    if missing := {manifest.codename, f"{manifest.codename}-security"} - debian:
        raise Failed(f"no verified index for Debian {', '.join(sorted(missing))}; check the apt sources")
    return Evidence(tuple(releases.values()), frozenset(offered))


def require_known_origin(evidence: Evidence, allowed: frozenset[str]) -> str:
    """Every installed package version must be one that a verified index offers."""
    query = "--showformat=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n"
    rows = (line.split("\t") for line in run([DPKG_QUERY, "--show", query]).stdout.splitlines())
    installed = [(name, version, arch) for status, name, version, arch in rows if status[1:2] == "i"]
    unknown = [item for item in installed if item not in evidence.offered]
    refused = [f"{name} {version}" for name, version, _ in unknown if name not in allowed]
    if refused:
        raise Failed(
            f"{len(refused)} installed packages are in no verified index (pending updates, local .deb "
            "files or other repositories). Update the system; deliberate exceptions go in "
            "policy.unverified_allowed:\n  " + "\n  ".join(refused[:30])
        )
    return f"{len(installed)} installed packages, {len(unknown)} accepted as listed exceptions"


def update() -> None:
    run([APT_GET, *STRICT, "--error-on=any", "update"], timeout=1800)


def plan(packages: list[str]) -> str:
    """Resolve the installation without performing it."""
    done = run([*INSTALL, "--simulate", "install", *packages], check=False)
    if done.returncode != 0:
        detail = "\n".join((done.stdout + done.stderr).strip().splitlines()[-12:])
        raise Failed(f"apt cannot install this set without removing or breaking something:\n{detail}")
    changes = sum(line.startswith("Inst ") for line in done.stdout.splitlines())
    return f"{changes} packages to install or upgrade, none to remove"


def install(packages: list[str]) -> None:
    run([*INSTALL, "--yes", "install", *packages], timeout=3600)
