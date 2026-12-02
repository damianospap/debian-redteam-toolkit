"""'apply' proves the preconditions, collects every file, changes the system, then proves
the result. 'rollback' returns to the previous release.
"""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path

from . import apt, archive, fetch, host, settings, smoke, store, verify
from .config import Manifest, Pin
from .system import Failed, Refused, log, sha256_file

UPDATES_PROXY = "http://127.0.0.1:8082"  # how a Qubes template reaches the outside


def default_proxy() -> str | None:
    found = host.qube()
    return UPDATES_PROXY if found and found.kind == "TemplateVM" else None


def free_space(path: Path, pins: dict[str, Pin]) -> str:
    # Room for the downloads, their unpacked files and the apt packages.
    needed = 5 * sum(pin.size for pin in pins.values()) + (1 << 30)
    free = shutil.disk_usage(path).free
    if free < needed:
        raise Failed(f"{free >> 20} MiB free under {path}; about {needed >> 20} MiB are needed")
    return f"{free >> 20} MiB free under {path}"


def apply(
    report: verify.Report,
    manifest: Manifest,
    pins: dict[str, Pin],
    releases: store.Store,
    cache: Path,
    authorization: str,
    proxy: str | None,
) -> None:
    packages = [tool.package for tool in manifest.apt]

    # 1. Preconditions. Nothing is changed.
    verify.system(report, manifest)
    report.check("persistent root filesystem", host.require_persistent_root)
    report.check("free disk space", lambda: free_space(releases.root.parent, pins))
    report.check(
        "command names",
        lambda: settings.require_free_names(releases.current / "bin", manifest.commands),
    )
    report.require()

    # 2. Package sources. Only apt's package lists change.
    try:
        apt.update()
    except Failed as error:
        raise Refused(f"cannot refresh the package lists: {error}") from None
    verify.sources(report, manifest)
    report.check("installation plan", lambda: apt.plan(packages))
    report.require()

    # 3. Every download, verified against the lock, before anything is installed.
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    opener = fetch.client(proxy or default_proxy())
    for tool in manifest.releases:
        pin = pins[tool.name]
        log.info("fetching %s %s", tool.name, tool.version)
        try:
            fetch.download(opener, tool.url(), cache / pin.sha256, size=pin.size, sha256=pin.sha256)
        except Failed as error:
            raise Refused(f"{tool.name}: {error}") from None

    # 4. Changes.
    log.info("installing apt packages: %s", " ".join(packages))
    apt.install(packages)
    release = build(releases, manifest, pins, cache, authorization)
    releases.activate(release)
    settings.apply(releases.current / "bin", manifest.commands)
    releases.prune()

    # 5. Proof of the result.
    log.info("release %s is active; verifying the result", release.name)
    verify.everything(report, manifest, pins, releases)


def build(
    releases: store.Store, manifest: Manifest, pins: dict[str, Pin], cache: Path, authorization: str
) -> Path:
    """Unpack, check and start every release tool in staging. All of them, or no release."""
    name = f"{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}"
    with releases.staging(name) as work:
        files, broken = {}, []
        for tool in manifest.releases:
            pin, target = pins[tool.name], work / tool.target
            try:
                archive.extract(cache / pin.sha256, tool.format, tool.member, target)
                if (digest := sha256_file(target)) != pin.file_sha256:
                    raise Failed(f"unpacked file has sha256 {digest}, lock.json says {pin.file_sha256}")
                target.chmod(0o755 if tool.start else 0o644)
                if tool.start:
                    smoke.start_check([str(target), *tool.start], smoke.version_pattern(tool.version))
                files[tool.target] = {"tool": tool.name, "version": tool.version, "sha256": digest}
            except Failed as error:
                broken.append(f"{tool.name}: {error}")
        if broken:
            raise Failed(
                "the new release was discarded and the previous one stays active:\n  "
                + "\n  ".join(broken)
            )
        store.write_record(work, {
            "release": name,
            "authorization": authorization,
            "files": files,
            "apt": {tool.package: host.installed_version(tool.package) for tool in manifest.apt},
        })
    return releases.releases / name


def rollback(report: verify.Report, releases: store.Store, authorization: str) -> None:
    target = releases.previous()
    report.check(
        f"earlier release {target.name} is intact",
        lambda: verify.release_files(target, store.recorded_files(target)),
    )
    report.require()
    releases.activate(target)
    log.info(
        "release %s is active again (authorization: %s). apt packages are not rolled back.",
        target.name, authorization,
    )
