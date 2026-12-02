"""manifest.toml says what is wanted; lock.json says exactly which bytes that means.

Both are validated strictly: an unknown or mistyped key is an error, never ignored.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import quote

from .system import Refused

PACKAGE = r"[a-z0-9][a-z0-9+.-]+"
FILE_NAME = r"[A-Za-z0-9][A-Za-z0-9._+-]*"
TEMPLATE = r"[A-Za-z0-9{}][A-Za-z0-9{}._+-]*"
MEMBER = r"[A-Za-z0-9{}][A-Za-z0-9{}._+/-]*"
REPOSITORY = r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
VERSION = r"[0-9A-Za-z][0-9A-Za-z.+~-]*"
FINGERPRINT = r"[0-9A-F]{40}(?:[0-9A-F]{24})?"
SHA256 = r"[0-9a-f]{64}"
ARCHIVES = ("zip", "tar.gz")
FORMATS = (*ARCHIVES, "gz", "raw")
_REQUIRED = object()


@dataclass(frozen=True)
class Signers:
    keyring: Path
    fingerprints: frozenset[str]


@dataclass(frozen=True)
class AptTool:
    package: str
    start: tuple[str, ...]
    expect: str


@dataclass(frozen=True)
class ReleaseTool:
    name: str
    repo: str
    version: str
    tag: str
    asset: str
    checksums: str | None
    format: str
    member: str
    install_as: str
    start: tuple[str, ...]  # arguments that print the version; empty for a data file

    @property
    def target(self) -> str:
        return f"{'bin' if self.start else 'share'}/{self.install_as}"

    def url(self, asset: str | None = None) -> str:
        return (
            f"https://github.com/{self.repo}/releases/download/"
            f"{quote(self.tag)}/{quote(asset or self.asset)}"
        )


@dataclass(frozen=True)
class Manifest:
    release: str
    codename: str
    integrity_packages: tuple[str, ...]
    debian: Signers
    qubes: Signers
    source: Signers  # signs toolkit.sig; empty until you adopt it (see README)
    min_age_days: int
    unverified_allowed: frozenset[str]
    apt: tuple[AptTool, ...]
    releases: tuple[ReleaseTool, ...]

    @property
    def commands(self) -> list[str]:
        """Names the release tools put on the PATH."""
        return [tool.install_as for tool in self.releases if tool.start]


@dataclass(frozen=True)
class Pin:
    version: str
    asset: str
    size: int
    sha256: str  # of the downloaded asset
    file_sha256: str  # of the one file installed from it
    uploaded: str


class _Table:
    """A table from which every key must be consumed."""

    def __init__(self, data: object, where: str):
        if not isinstance(data, dict):
            raise Refused(f"{where}: expected a table")
        self.data, self.where = dict(data), where

    def take(self, key: str, kind: type, pattern: str | None = None, default=_REQUIRED):
        if key not in self.data:
            if default is _REQUIRED:
                raise Refused(f"{self.where}: missing '{key}'")
            return default
        value = self.data.pop(key)
        if type(value) is not kind:
            raise Refused(f"{self.where}.{key}: expected {kind.__name__}")
        if pattern and not re.fullmatch(pattern, value):
            raise Refused(f"{self.where}.{key}: invalid value {value!r}")
        return value

    def table(self, key: str) -> _Table:
        return _Table(self.take(key, dict), f"{self.where}.{key}")

    def strings(self, key: str, pattern: str = r".+", default=_REQUIRED) -> tuple[str, ...]:
        values = self.take(key, list, default=default)
        for value in values:
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise Refused(f"{self.where}.{key}: invalid entry {value!r}")
        return tuple(values)

    def close(self) -> None:
        if self.data:
            raise Refused(f"{self.where}: unknown key(s) {', '.join(sorted(self.data))}")


def _signers(table: _Table) -> Signers:
    signers = Signers(
        keyring=Path(table.take("keyring", str, r"/.+")),
        fingerprints=frozenset(table.strings("signers", FINGERPRINT)),
    )
    table.close()
    return signers


def _apt_tool(table: _Table) -> AptTool:
    tool = AptTool(
        package=table.take("package", str, PACKAGE),
        start=table.strings("start"),
        expect=table.take("expect", str, r".+"),
    )
    if not tool.start or not tool.start[0].startswith("/"):
        raise Refused(f"{table.where}.start: must begin with an absolute program path")
    return tool


def _release_tool(table: _Table) -> ReleaseTool:
    version = table.take("version", str, VERSION)

    def expand(key: str, pattern: str = TEMPLATE, default=_REQUIRED) -> str:
        return table.take(key, str, pattern, default).replace("{version}", version)

    tool = ReleaseTool(
        name=table.take("name", str, FILE_NAME),
        repo=table.take("repo", str, REPOSITORY),
        version=version,
        tag=expand("tag"),
        asset=expand("asset"),
        checksums=expand("checksums", default="") or None,
        format=table.take("format", str, "|".join(map(re.escape, FORMATS))),
        member=expand("member", MEMBER, default=""),
        install_as=table.take("install_as", str, FILE_NAME),
        start=table.strings("start", default=[]),
    )
    if (tool.format in ARCHIVES) != bool(tool.member):
        raise Refused(f"{table.where}.member: required for archives, not allowed otherwise")
    # The pattern alone allows '.' and '..' segments; archive.extract never uses this value
    # to choose where to write (that comes from install_as), so this is belt and braces.
    if tool.member and any(part in ("", ".", "..") for part in tool.member.split("/")):
        raise Refused(f"{table.where}.member: must not contain '.', '..' or an empty segment")
    return tool


def _tools(root: _Table, key: str, parse) -> list:
    """Parse every entry, including disabled ones, and return the enabled ones."""
    enabled = []
    for index, data in enumerate(root.take(key, list, default=[])):
        table = _Table(data, f"{key}[{index}]")
        wanted = table.take("enabled", bool, default=True)
        tool = parse(table)
        table.close()
        if wanted:
            enabled.append(tool)
    return enabled


def _unique(what: str, values: list[str]) -> None:
    repeated = sorted({value for value in values if values.count(value) > 1})
    if repeated:
        raise Refused(f"manifest.toml: duplicate {what}: {', '.join(repeated)}")


def load_manifest(path: Path) -> Manifest:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"{path}: {error}") from None
    root = _Table(data, "manifest")
    if root.take("schema", int) != 1:
        raise Refused(f"{path}: unsupported schema")
    platform, trust, policy = root.table("platform"), root.table("trust"), root.table("policy")
    manifest = Manifest(
        release=platform.take("release", str, r"\d+"),
        codename=platform.take("codename", str, r"[a-z]+"),
        integrity_packages=platform.strings("integrity_packages", PACKAGE),
        debian=_signers(trust.table("debian")),
        qubes=_signers(trust.table("qubes")),
        source=_signers(trust.table("source")),
        min_age_days=policy.take("min_age_days", int),
        unverified_allowed=frozenset(policy.strings("unverified_allowed", PACKAGE)),
        apt=tuple(_tools(root, "apt", _apt_tool)),
        releases=tuple(_tools(root, "release", _release_tool)),
    )
    for table in (root, platform, trust, policy):
        table.close()
    _unique("package", [tool.package for tool in manifest.apt])
    _unique("tool name", [tool.name for tool in manifest.releases])
    _unique("installed file", [tool.target for tool in manifest.releases])
    return manifest


def read_lock(path: Path) -> dict[str, Pin]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"{path}: {error}") from None
    root = _Table(data, "lock")
    if root.take("schema", int) != 1:
        raise Refused(f"{path}: unsupported schema")
    pins = {}
    for name, entry in root.take("pins", dict).items():
        table = _Table(entry, f"lock.{name}")
        pins[name] = Pin(
            version=table.take("version", str, VERSION),
            asset=table.take("asset", str, FILE_NAME),
            size=table.take("size", int),
            sha256=table.take("sha256", str, SHA256),
            file_sha256=table.take("file_sha256", str, SHA256),
            uploaded=table.take("uploaded", str),
        )
        table.close()
    root.close()
    return pins


def load_pins(path: Path, manifest: Manifest) -> dict[str, Pin]:
    """The pin of every enabled release tool. Missing or outdated pins are refused."""
    entries, problems = read_lock(path), []
    for tool in manifest.releases:
        pin = entries.get(tool.name)
        if pin is None:
            problems.append(f"{tool.name}: not pinned")
        elif (pin.version, pin.asset) != (tool.version, tool.asset):
            problems.append(f"{tool.name}: pinned {pin.asset}, manifest wants {tool.asset}")
    if problems:
        raise Refused("lock.json does not cover the manifest (run 'pin'):\n  " + "\n  ".join(problems))
    return {tool.name: entries[tool.name] for tool in manifest.releases}


def lock_text(pins: dict[str, Pin]) -> str:
    entries = {name: asdict(pin) for name, pin in sorted(pins.items())}
    return json.dumps({"schema": 1, "pins": entries}, indent=2) + "\n"
