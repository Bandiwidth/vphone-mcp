"""Values an app keeps on the phone that could be tokens, to look for them in its recorded traffic.

The values stay in memory. What comes out of the comparison are names of files, fields and requests.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from typing import Any

from . import database, stored
from .checks import leaves, quote

MAX_VALUES = 50_000
_MIN_LENGTH = 16
_MAX_LENGTH = 8192
_MAX_ROWS = 2000
# With at least one letter and one digit, which leaves out words, dates and plain numbers.
_VALUE = re.compile(
    r"(?<![A-Za-z0-9._~+/%-])(?=[A-Za-z._~+/%-]{0,200}[0-9])(?=[0-9._~+/%-]{0,200}[A-Za-z])"
    r"[A-Za-z0-9._~+/%-]{16,8192}={0,2}(?![A-Za-z0-9._~+/%-])"
)


def is_candidate(text: str) -> bool:
    return _MIN_LENGTH <= len(text) <= _MAX_LENGTH and bool(_VALUE.fullmatch(text))


def in_text(text: str) -> Iterator[str]:
    yield from (match[0] for match in _VALUE.finditer(text))


def in_value(value: Any) -> Iterator[tuple[str, str]]:
    """Place and value, also in settings that are packed in others."""
    for outer, inner in [("", value), *stored.unpack(value)]:
        for path, _, text in leaves(inner):
            for found in in_text(text):
                yield quote(f"{outer} > {path}" if outer else path), found


def in_cookies(cookies: list[stored.Cookie]) -> Iterator[tuple[str, str]]:
    for cookie in cookies:
        # Known to be a cookie's value, so it needs no digit to count.
        if _MIN_LENGTH <= len(cookie.value) <= _MAX_LENGTH:
            yield f"cookie {quote(cookie.name)} of {quote(cookie.site)}", cookie.value


def in_database(connection: sqlite3.Connection, tables: list[dict[str, Any]]) -> Iterator[tuple[str, str]]:
    for table, column, text in database.texts(connection, tables, _MAX_ROWS):
        for found in in_text(text):
            yield quote(f"{table}.{column}"), found
