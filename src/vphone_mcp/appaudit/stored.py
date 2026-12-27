"""What an app keeps on the phone in forms of its own: cookie files, settings packed in settings, keychain items."""

from __future__ import annotations

import base64
import binascii
import re
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from ..documents import read_document
from ..errors import PhoneError
from ..keychain import lock_of
from .checks import SESSION_COOKIE, Hit, quote

COOKIE_FILE = ".binarycookies"
_MAX_PAGES = 2000
_MAX_COOKIES = 5000
_MAX_COOKIE_BYTES = 64 << 10
_MAX_PACKED = 300
_MAX_PACKED_BYTES = 8 << 20
_MAX_LAYERS = 4
_MAX_STEPS = 50_000
_MAX_DEPTH = 60
# Apple counts seconds from 2001-01-01.
_APPLE_EPOCH = 978_307_200
_LONG_LIFE = 90 * 86400
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")


# MARK: Cookie files


@dataclass(frozen=True)
class Cookie:
    site: str
    name: str
    path: str
    value: str
    expires: float
    secure: bool
    http_only: bool


def _damaged() -> PhoneError:
    return PhoneError("damaged", "is not a readable cookie file")


def read_cookies(data: bytes) -> list[Cookie]:
    """The file format of iOS for the cookies of an app or a web view."""
    try:
        if data[:4] != b"cook":
            raise _damaged()
        count = struct.unpack_from(">I", data, 4)[0]
        if count > _MAX_PAGES:
            raise _damaged()
        sizes = struct.unpack_from(f">{count}I", data, 8)
        start, out = 8 + 4 * count, []
        for size in sizes:
            page = data[start : start + size]
            if len(page) != size:
                raise _damaged()
            start += size
            for offset in struct.unpack_from(f"<{struct.unpack_from('<I', page, 4)[0]}I", page, 8):
                if len(out) >= _MAX_COOKIES:
                    return out
                out.append(_cookie(page, offset))
        return out
    except struct.error:
        raise _damaged() from None


def _cookie(page: bytes, start: int) -> Cookie:
    size, _, flags, _, site, name, path, value = struct.unpack_from("<8I", page, start)
    # Many entries can point at the same bytes, so a large one would be copied again and again.
    if size > _MAX_COOKIE_BYTES:
        raise _damaged()
    expires = struct.unpack_from("<d", page, start + 40)[0]
    row = page[start : start + size]

    def text(offset: int) -> str:
        return row[offset:].split(b"\0", 1)[0].decode("utf-8", "replace") if 0 < offset < len(row) else ""

    # A date that is no number would break every comparison.
    moment = expires + _APPLE_EPOCH if expires == expires and abs(expires) < 1e11 else 0.0
    return Cookie(text(site), text(name), text(path), text(value), moment, bool(flags & 1), bool(flags & 4))


def check_cookies(cookies: list[Cookie], now: float | None = None) -> Iterator[Hit]:
    now = time.time() if now is None else now
    for cookie in cookies:
        if not SESSION_COOKIE.search(cookie.name):
            continue
        place, name = quote(cookie.site) or "unknown site", quote(cookie.name)
        yield "STORAGE-SESSION-COOKIE", place, name
        if not cookie.secure:
            yield "COOKIE-NO-SECURE", place, name
        if not cookie.http_only:
            yield "COOKIE-NO-HTTPONLY", place, name
        if cookie.expires - now > _LONG_LIFE:
            yield "COOKIE-LONG-LIFE", place, f"{name}, about {(cookie.expires - now) / 86400:.0f} days"


# MARK: Packed settings


def unpack(value: Any) -> Iterator[tuple[str, Any]]:
    """Settings that are packed as text or data inside other settings, with the way to them.

    Only JSON, property lists and base64 are opened. Compressed data is not, because a small piece can grow to fill
    the memory.
    """
    budget = [_MAX_PACKED_BYTES, _MAX_PACKED]
    stack: list[tuple[str, Any, int]] = [("", value, 0)]
    while stack and budget[1] > 0:
        outer, item, layer = stack.pop()
        for path, leaf in _packed_leaves(item):
            inner = _open(leaf, budget)
            if inner is None:
                continue
            place = f"{outer} > {path}" if outer else path
            yield place, inner
            budget[1] -= 1
            if budget[1] <= 0:
                return
            if layer + 1 < _MAX_LAYERS:
                stack.append((place, inner, layer + 1))


def _packed_leaves(value: Any) -> Iterator[tuple[str, str | bytes]]:
    stack: list[tuple[str, Any, int]] = [("", value, 0)]
    for _ in range(_MAX_STEPS):
        if not stack:
            return
        path, item, depth = stack.pop()
        if isinstance(item, (str, bytes)):
            yield path or "whole file", item
        elif depth < _MAX_DEPTH and isinstance(item, dict):
            stack += [(f"{path}.{key}" if path else str(key), v, depth + 1) for key, v in item.items()]
        elif depth < _MAX_DEPTH and isinstance(item, list):
            stack += [(f"{path}[{number}]", v, depth + 1) for number, v in enumerate(item)]


def _open(leaf: str | bytes, budget: list[int]) -> Any:
    if isinstance(leaf, str):
        text = leaf.strip()
        if len(text) < 12 or len(text) > budget[0]:
            return None
        if text[0] in "{[":
            data = text.encode("utf-8", "replace")
        elif _BASE64.fullmatch(text):
            try:
                plain = text.replace("-", "+").replace("_", "/").rstrip("=")
                data = base64.b64decode(plain + "=" * (-len(plain) % 4))
            except (binascii.Error, ValueError):
                return None
        else:
            return None
    else:
        data = leaf
    if len(data) > budget[0] or data.lstrip()[:1] not in (b"{", b"[", b"b", b"<"):
        return None
    budget[0] -= len(data)
    kind, value = read_document(data)
    return value if kind in ("json", "plist") and isinstance(value, (dict, list)) and value else None


# MARK: Keychain


def keychain_rows(items: list[Any], groups: list[str]) -> list[dict[str, Any]]:
    """How many items of each kind and lock class an app can reach. Names and values are left out."""
    counts: dict[tuple[str, str, str], int] = {}
    for item in items:
        if not isinstance(item, dict) or item.get("accessGroup") not in groups:
            continue
        # iOS lists an item twice when the app's own view and the database both have it. Only the second has a lock.
        if lock := lock_of(item):
            key = (str(item.get("class")), str(item["accessGroup"]), lock)
            counts[key] = counts.get(key, 0) + 1
    return [
        {"class": kind, "group": group, "lock": lock, "items": count}
        for (kind, group, lock), count in sorted(counts.items())
    ][:200]


def own_groups(entitlements: Any) -> list[str]:
    """The keychain groups an app belongs to. A wildcard would take in the items of other apps, so it is left out."""
    values = entitlements if isinstance(entitlements, dict) else {}
    found = [values.get("application-identifier")]
    for name in ("keychain-access-groups", "com.apple.security.application-groups"):
        rows = values.get(name)
        found += rows if isinstance(rows, list) else []
    return list(dict.fromkeys(name for name in found if isinstance(name, str) and name and "*" not in name))


def check_keychain(rows: list[dict[str, Any]]) -> Iterator[Hit]:
    for row in rows:
        lock, place = str(row.get("lock")), quote(row.get("group") or "keychain")
        shown = f"{row.get('items')} of class {quote(row.get('class'))}: {lock}"
        if lock.startswith("always"):
            yield "KEYCHAIN-ALWAYS-OPEN", place, shown
        elif not lock.endswith("this device only") and not lock.startswith("unknown"):
            yield "KEYCHAIN-MOVES-TO-BACKUP", place, shown
