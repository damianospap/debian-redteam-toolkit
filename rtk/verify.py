"""Named checks and one verdict. 'verify' and the last stage of 'apply' are the same code."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import apt, host, settings, smoke, store
from .config import AptTool, Manifest, Pin
from .system import Failed, Refused, log, sha256_file, writable_by_non_root


@dataclass
class Report:
    results: list[dict] = field(default_factory=list)

    def check(self, name: str, function: Callable[[], str]) -> bool:
        """Run one check. A check that raises, for any reason, has not passed."""
        try:
            passed, detail = True, function()
        except Exception as error:
            log.debug("check '%s' raised", name, exc_info=True)
            passed, detail = False, str(error) or type(error).__name__
        self.results.append({"check": name, "passed": passed, "detail": detail})
        level = logging.INFO if passed else logging.ERROR
        log.log(level, "%s  %s: %s", "pass" if passed else "FAIL", name, detail)
        return passed

    @property
    def passed(self) -> bool:
        return bool(self.results) and all(result["passed"] for result in self.results)

    def require(self) -> None:
        if not self.passed:
            raise Refused("preconditions are not met (see the FAIL lines above)")


def system(report: Report, manifest: Manifest) -> None:
    report.check("operating system", lambda: host.os_identity(manifest))
    report.check("architecture", host.architecture)
    report.check("package database", host.package_database)
    report.check("core system files", lambda: host.require_unmodified(manifest.integrity_packages))


def sources(report: Report, manifest: Manifest) -> None:
    evidence: list[apt.Evidence] = []

    def signed() -> str:
        evidence.append(apt.verify_sources(manifest))
        return evidence[0].summary()

    if report.check("signed package sources", signed):
        report.check(
            "installed package origin",
            lambda: apt.require_known_origin(evidence[0], manifest.unverified_allowed),
        )


def release_files(release: Path, expected: dict[str, str]) -> str:
    """Contents match `expected`, and nothing in the release can be changed without root."""
    problems = store.differences(release, expected)
    problems += [why for path in (release, *release.rglob("*")) if (why := writable_by_non_root(path))]
    if problems:
        raise Failed("\n  ".join(problems))
    return f"{len(expected)} files as expected, writable by root only"


def apt_tool(tool: AptTool) -> str:
    host.require_unmodified([tool.package])
    line = smoke.start_check(list(tool.start), re.escape(tool.expect))
    return f"{host.installed_version(tool.package)}: {line}"


def toolkit(report: Report, manifest: Manifest, pins: dict[str, Pin], releases: store.Store) -> None:
    """The active release against the lock, the apt tools, and the system settings."""
    active: list[Path] = []

    def locate() -> str:
        active.append(releases.active())
        # Recording this digest outside the machine lets a later run be compared with it.
        return f"{active[0].name}, record sha256 {sha256_file(active[0] / store.RECORD)}"

    if report.check("active release", locate):
        release = active[0]
        locked = {tool.target: pins[tool.name].file_sha256 for tool in manifest.releases}
        report.check("release matches lock.json", lambda: release_files(release, locked))
        for tool in manifest.releases:
            if tool.start:
                command = [str(release / tool.target), *tool.start]
                pattern = smoke.version_pattern(tool.version)
                report.check(f"starts: {tool.name}", lambda: smoke.start_check(command, pattern))
    for tool in manifest.apt:
        report.check(f"apt: {tool.package}", lambda: apt_tool(tool))
    report.check(
        "commands and kernel settings",
        lambda: settings.check(releases.current / "bin", manifest.commands),
    )


def everything(report: Report, manifest: Manifest, pins: dict[str, Pin], releases: store.Store) -> None:
    system(report, manifest)
    sources(report, manifest)
    toolkit(report, manifest, pins, releases)
