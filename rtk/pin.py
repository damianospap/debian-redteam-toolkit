"""Write lock.json from upstream releases.

Run it on a trusted, networked machine and review the diff: this is the moment at which
the team decides which bytes it trusts.
"""

from __future__ import annotations

import contextlib
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from . import archive, fetch
from .config import Manifest, Pin, ReleaseTool, lock_text, read_lock
from .system import Failed, atomic_write, log, sha256_file

API = "https://api.github.com/repos/{repo}/releases"


def write_lock(
    manifest: Manifest, lock: Path, opener, token: str | None, *, allow_fresh: bool, replace: bool
) -> None:
    previous = read_lock(lock) if lock.exists() else {}
    minimum_age = timedelta(days=0 if allow_fresh else manifest.min_age_days)
    pins, problems = {}, []
    # Disk-backed: on Debian 13 /tmp lives in memory and release files are large.
    with tempfile.TemporaryDirectory(prefix="rtk-pin-", dir="/var/tmp") as work:
        for tool in manifest.releases:
            try:
                new = pin_tool(tool, Path(work), opener, token, minimum_age)
                old = previous.get(tool.name)
                if old and old.version == new.version and old.sha256 != new.sha256 and not replace:
                    raise Failed(
                        "upstream now serves different bytes for an already pinned version. "
                        "Investigate before using --replace"
                    )
                pins[tool.name] = new
                log.info("%s %s  sha256 %s  uploaded %s", tool.name, new.version, new.sha256, new.uploaded)
            except Failed as error:
                problems.append(f"{tool.name}: {error}")
            except (KeyError, TypeError, ValueError) as error:
                problems.append(f"{tool.name}: unexpected answer from GitHub: {error!r}")
    if problems:
        raise Failed("lock.json was not changed:\n  " + "\n  ".join(problems))
    atomic_write(lock, lock_text(pins))


def pin_tool(tool: ReleaseTool, work: Path, opener, token: str | None, minimum_age: timedelta) -> Pin:
    api = API.format(repo=tool.repo)
    release = fetch.get_json(opener, f"{api}/tags/{quote(tool.tag)}", token)
    assets = {asset["name"]: asset for asset in release["assets"]}
    if tool.asset not in assets:
        raise Failed(f"release {tool.tag} has no asset '{tool.asset}'. It has: {', '.join(sorted(assets))}")
    asset = assets[tool.asset]
    published = asset.get("digest") or ""
    if not published.startswith("sha256:"):
        raise Failed("GitHub publishes no sha256 digest for this asset")
    # The upload time of the asset, not of the release: a replaced file is a new file.
    if datetime.now(UTC) - datetime.fromisoformat(asset["updated_at"]) < minimum_age:
        raise Failed(
            f"uploaded {asset['updated_at']}, less than {minimum_age.days} days ago "
            "(--allow-fresh overrides)"
        )
    download = work / f"{tool.name}.download"
    size, digest = fetch.save(opener, tool.url(), download, limit=asset["size"])
    if (size, f"sha256:{digest}") != (asset["size"], published):
        raise Failed("the downloaded bytes do not match the size and digest GitHub publishes")
    if tool.checksums:
        require_listed(tool, digest, assets, work, opener)
    unpacked = work / f"{tool.name}.file"
    archive.extract(download, tool.format, tool.member, unpacked)
    with contextlib.suppress(Failed):  # information for the reviewer only
        newest = fetch.get_json(opener, f"{api}/latest", token).get("tag_name")
        if newest != tool.tag:
            log.warning("%s: the manifest asks for %s; upstream's latest is %s", tool.name, tool.tag, newest)
    return Pin(tool.version, tool.asset, size, digest, sha256_file(unpacked), asset["updated_at"])


def require_listed(tool: ReleaseTool, digest: str, assets: dict, work: Path, opener) -> None:
    """The publisher's checksum file must agree with the bytes received."""
    if tool.checksums not in assets:
        raise Failed(f"the release has no checksum file '{tool.checksums}'")
    path = work / f"{tool.name}.checksums"
    fetch.save(opener, tool.url(tool.checksums), path, limit=1 << 20)
    rows = (line.split() for line in path.read_text().splitlines())
    listed = {row[1].lstrip("*"): row[0].lower() for row in rows if len(row) == 2}
    if listed.get(tool.asset) != digest:
        raise Failed(f"{tool.checksums} does not list this file with this digest")
