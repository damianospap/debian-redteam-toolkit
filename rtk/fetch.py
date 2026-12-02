"""HTTPS only. A download yields exactly the expected bytes, or nothing."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from .system import Failed, sha256_file

ATTEMPTS = 3
TIMEOUT = 60  # seconds without data before a connection is abandoned


class _HttpsRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, stream, code, message, headers, url):
        if not url.startswith("https://"):
            raise Failed(f"refusing a redirect to {url}")
        return super().redirect_request(request, stream, code, message, headers, url)


def client(proxy: str | None) -> urllib.request.OpenerDirector:
    """Verifies TLS and uses only the proxy given here, never one from the environment."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": proxy} if proxy else {}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _HttpsRedirects(),
    )


def save(opener, url: str, path: Path, limit: int) -> tuple[int, str]:
    """Stream `url` into `path`, retrying transient errors. Returns (size, sha256)."""
    if not url.startswith("https://"):
        raise Failed(f"refusing a non-HTTPS address: {url}")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            digest, size = hashlib.sha256(), 0
            with opener.open(url, timeout=TIMEOUT) as response, open(path, "wb") as output:
                while chunk := response.read(1 << 20):
                    size += len(chunk)
                    if size > limit:
                        raise Failed(f"{url}: larger than the expected {limit} bytes")
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            return size, digest.hexdigest()
        except urllib.error.HTTPError as error:
            if error.code < 500 or attempt == ATTEMPTS:
                raise Failed(f"{url}: HTTP {error.code}") from None
        except (OSError, http.client.HTTPException) as error:
            if attempt == ATTEMPTS:
                raise Failed(f"{url}: {error}") from None
        time.sleep(2 * attempt)


def download(opener, url: str, destination: Path, *, size: int, sha256: str) -> None:
    """Put the pinned file at `destination`. A cached file is reused only if it still matches."""
    if destination.is_file() and sha256_file(destination) == sha256:
        return
    handle, name = tempfile.mkstemp(dir=destination.parent, prefix=".partial-")
    os.close(handle)
    partial = Path(name)
    try:
        received = save(opener, url, partial, limit=size)
        if received != (size, sha256):
            raise Failed(
                f"{url}: got {received[0]} bytes, sha256 {received[1]}; "
                f"pinned {size} bytes, sha256 {sha256}"
            )
        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)


def get_json(opener, url: str, token: str | None) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    if token:
        # "Unredirected": the token is never forwarded to wherever a redirect points.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return json.load(response)
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise Failed(f"{url}: {error}") from None
