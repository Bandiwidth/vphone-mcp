"""Reads SQLite databases that came from a phone. SQLite works on a copy, so the evidence stays as it was saved."""

from __future__ import annotations

import re
import shutil
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..errors import PhoneError
from ..redact import is_sensitive_key, redact_text

HEADER = b"SQLite format 3\0"
MAX_DATABASE_BYTES = 256 << 20
_MAX_SECONDS = 15.0
_MAX_TABLES = 200
_MAX_CELL = 500
_MAX_SCANNED_ROWS = 200
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,4096}\.eyJ[A-Za-z0-9_-]{6,8192}\.")
_MORE_SENSITIVE = re.compile(r"(?:^|_)(?:ssn|cvv|cvc|pin)(?:$|_)|credit_?card|card_?number", re.IGNORECASE)


def is_sensitive_column(name: str) -> bool:
    return is_sensitive_key(name) or bool(_MORE_SENSITIVE.search(name))


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _guard(hide: bool) -> Any:
    """Allows reading only. With `hide`, sensitive columns read as NULL, whatever a query does with them."""

    def allow(action: int, first: str | None, second: str | None, _database: str | None, _source: str | None) -> int:
        if action == sqlite3.SQLITE_READ:
            hidden = hide and second and is_sensitive_column(second)
            return sqlite3.SQLITE_IGNORE if hidden else sqlite3.SQLITE_OK
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and second != "load_extension":
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_PRAGMA and first == "table_info":
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    return allow


@contextmanager
def opened(database: Path, wal: Path | None, workspace: Path) -> Iterator[sqlite3.Connection]:
    """A database with the changes in its WAL file. `workspace` is made for the copy and removed again."""
    connection = None
    workspace.mkdir(mode=0o700)
    try:
        copy = workspace / "copy.db"
        shutil.copyfile(database, copy)
        if wal is not None:
            shutil.copyfile(wal, workspace / "copy.db-wal")
        connection = sqlite3.connect(copy, timeout=5, isolation_level=None)
        if hasattr(connection, "setlimit"):
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 64 << 20)
        # Views and triggers in the file may then use only harmless functions.
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        connection.text_factory = lambda raw: raw.decode("utf-8", "replace")
        deadline = time.monotonic() + _MAX_SECONDS
        connection.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
        yield connection
    except sqlite3.Error as error:
        raise PhoneError("database_unreadable", f"SQLite cannot read this file: {redact_text(str(error))}") from None
    finally:
        if connection is not None:
            connection.close()
        shutil.rmtree(workspace, ignore_errors=True)


def overview(connection: sqlite3.Connection) -> dict[str, Any]:
    """Tables with their columns, and how many sensitive columns hold something. No values."""
    connection.set_authorizer(_guard(hide=False))
    names = connection.execute(
        "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name LIMIT ?",
        (_MAX_TABLES + 1,),
    ).fetchall()
    tables, sensitive = [], []
    for name, kind in names[:_MAX_TABLES]:
        row: dict[str, Any] = {"name": name, "type": kind}
        try:
            columns = connection.execute(f"PRAGMA table_info({_quoted(name)})").fetchall()
            row["columns"] = [{"name": c[1], "type": c[2]} for c in columns[:200]]
            if kind == "table":
                row["rows"] = connection.execute(f"SELECT count(*) FROM {_quoted(name)}").fetchone()[0]  # noqa: S608
                for column in row["columns"]:
                    if is_sensitive_column(column["name"]):
                        value = _quoted(column["name"])
                        filled = f"SELECT count(*) FROM {_quoted(name)} WHERE length({value}) > 0"  # noqa: S608
                        count = connection.execute(filled).fetchone()[0]
                        sensitive.append({"table": name, "column": column["name"], "filled_rows": count})
        except sqlite3.Error as error:
            row["problem"] = redact_text(str(error))
        tables.append(row)
    return {"tables": tables, "sensitive_columns": sensitive, "more_tables": len(names) > _MAX_TABLES}


def token_columns(connection: sqlite3.Connection, tables: list[dict[str, Any]]) -> Iterator[tuple[str, str]]:
    """Columns with ordinary names whose first rows hold JSON web tokens."""
    connection.set_authorizer(_guard(hide=False))
    for table in tables:
        if table["type"] != "table":
            continue
        for column in table.get("columns", []):
            if is_sensitive_column(column["name"]):
                continue
            cells = f"SELECT {_quoted(column['name'])} FROM {_quoted(table['name'])} LIMIT ?"  # noqa: S608
            try:
                found = connection.execute(cells, (_MAX_SCANNED_ROWS,)).fetchall()
            except sqlite3.Error:
                continue
            if any(isinstance(cell, str) and _JWT.search(cell) for (cell,) in found):
                yield table["name"], column["name"]


def texts(connection: sqlite3.Connection, tables: list[dict[str, Any]], rows: int) -> Iterator[tuple[str, str, str]]:
    """Table, column and text of the first rows, as they are. For comparing inside this server, never to show."""
    connection.set_authorizer(_guard(hide=False))
    for table in tables:
        for column in table.get("columns", []) if table["type"] == "table" else ():
            value = _quoted(column["name"])
            cells = f"SELECT {value} FROM {_quoted(table['name'])} WHERE length({value}) BETWEEN 16 AND 65536 LIMIT ?"  # noqa: S608
            try:
                found = connection.execute(cells, (rows,)).fetchall()
            except sqlite3.Error:
                continue
            yield from ((table["name"], column["name"], cell) for (cell,) in found if isinstance(cell, str))


def _cell(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, str):
        # Redact before shortening, so that a secret that is cut off is still recognized.
        return redact_text(value)[:_MAX_CELL]
    return value


def query(connection: sqlite3.Connection, sql: str, limit: int) -> dict[str, Any]:
    """One SELECT. The guard refuses everything that is not reading, so the text needs no check of its own."""
    connection.set_authorizer(_guard(hide=True))
    try:
        cursor = connection.execute(sql)
        found = cursor.fetchmany(limit + 1)
    except (sqlite3.Error, sqlite3.Warning, ValueError) as error:
        raise PhoneError(
            "invalid_query",
            f"SQLite refused the query: {redact_text(str(error))}",
            hint="Give one SELECT statement. Nothing else is allowed.",
        ) from None
    names: list[str] = []
    for column in cursor.description or ():
        name = str(column[0])
        names.append(name if name not in names else f"{name} ({len(names) + 1})")
    return {
        "rows": [dict(zip(names, map(_cell, row), strict=True)) for row in found[:limit]],
        "more_rows": len(found) > limit,
    }
