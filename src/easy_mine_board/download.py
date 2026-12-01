"""HTTPS downloads limited to official hosts, with checksum verification."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .errors import PanelError, SecurityError
from .security import ALLOWED_HOSTS, check_url

USER_AGENT = "EASY-Mine-Board/1.0 (local minecraft panel; contact: packager)"
_MAX_REDIRECTS = 3


class _StopRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _Redirect(newurl)


class _Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


def _opener():
    return urllib.request.build_opener(_StopRedirect)


def fetch(
    url: str,
    *,
    dest: Path | None = None,
    expected: str | None = None,
    algo: str = "sha256",
    max_bytes: int = 2_000_000,
    hosts: frozenset[str] | set[str] = ALLOWED_HOSTS,
    timeout: int = 60,
) -> bytes:
    current = url
    opener = _opener()
    for _ in range(_MAX_REDIRECTS + 1):
        check_url(current, hosts)
        request = urllib.request.Request(
            current,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                return _read_checked(response, dest, expected, algo, max_bytes)
        except _Redirect as redirect:
            current = urllib.parse.urljoin(current, redirect.url)
            continue
        except urllib.error.HTTPError as exc:
            raise PanelError("upstream_http", status=502, http_status=exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise PanelError("upstream_unavailable", status=502) from exc
    raise SecurityError("too_many_redirects")


def _read_checked(response, dest, expected, algo, max_bytes) -> bytes:
    hasher = hashlib.new(algo)
    total = 0
    chunks: list[bytes] = []
    handle = None
    part = None
    try:
        if dest is not None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            part = dest.with_suffix(dest.suffix + ".part")
            handle = part.open("wb")
        while True:
            block = response.read(64 * 1024)
            if not block:
                break
            total += len(block)
            if total > max_bytes:
                raise PanelError("download_too_large")
            hasher.update(block)
            if handle is not None:
                handle.write(block)
            else:
                chunks.append(block)
    finally:
        if handle is not None:
            handle.close()
    digest = hasher.hexdigest()
    if expected is not None and not _hash_equal(digest, expected):
        if part is not None and part.exists():
            part.unlink()
        raise PanelError("hash_mismatch")
    if dest is not None and part is not None:
        part.replace(dest)
        return digest.encode("ascii")
    return b"".join(chunks)


def _hash_equal(actual: str, expected: str) -> bool:
    import hmac

    exp = expected.strip().lower().split()[0]
    if len(exp) != len(actual):
        return False
    return hmac.compare_digest(actual.lower(), exp)


def get_json(url: str, hosts: frozenset[str] | set[str] = ALLOWED_HOSTS):
    raw = fetch(url, max_bytes=4_000_000, hosts=hosts, timeout=30)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PanelError("upstream_bad_json", status=502) from exc


def parse_hash_file(text: str) -> str:
    token = text.strip().split()[0].lower()
    if not token or any(ch not in "0123456789abcdef" for ch in token):
        raise PanelError("hash_mismatch")
    return token
