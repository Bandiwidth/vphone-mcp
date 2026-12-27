"""Asks OSV, a public list of known weaknesses, about the libraries in an app. Only names and versions are sent."""

from __future__ import annotations

import json
import re
from typing import Any

from ..appaudit.checks import quote
from ..errors import PhoneError
from .web import Web

HOST = "api.osv.dev"
MAX_LIBRARIES = 500
_BATCH = 100
_MAX_ANSWER = 4 << 20
_MAX_DETAILS = 40
_MAX_PER_LIBRARY = 50
# OSV knows more kinds, but only these are found in an app with a name that OSV knows, too.
_KINDS = {"npm": "npm"}
_NPM_NAME = re.compile(r"(?:@[a-z0-9~-][a-z0-9._~-]{0,100}/)?[a-z0-9~-][a-z0-9._~-]{0,200}", re.IGNORECASE)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{2,60}")

Row = dict[str, Any]


def split(libraries: list[Row]) -> tuple[list[Row], dict[str, int]]:
    """The libraries that can be looked up, and how many of each kind cannot."""
    good, others = [], {}
    for row in libraries:
        kind = str(row.get("kind"))
        if kind in _KINDS and _NPM_NAME.fullmatch(str(row.get("name"))) and row.get("version"):
            good.append(row)
        else:
            others[kind] = others.get(kind, 0) + 1
    return good, others


def _ask(web: Web, path: str, body: Any = None) -> Row:
    data = None if body is None else json.dumps(body).encode()
    answer = web.request(HOST, path, _MAX_ANSWER, data)
    try:
        value = json.loads(answer.body) if answer.status == 200 and not answer.cut else None
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        raise PhoneError("bad_reply", f"{HOST} gave no usable answer (status {answer.status}).")
    return value


def look_up(web: Web, libraries: list[Row]) -> tuple[list[Row], bool]:
    """Each library with the IDs of its known weaknesses, and whether some answers were not complete."""
    out, partly = [], False
    for start in range(0, len(libraries), _BATCH):
        part = libraries[start : start + _BATCH]
        queries = [
            {"package": {"name": row["name"], "ecosystem": _KINDS[row["kind"]]}, "version": row["version"]}
            for row in part
        ]
        results = _ask(web, "/v1/querybatch", {"queries": queries}).get("results")
        # The answers have no names. If their number is wrong, they cannot be matched to the libraries.
        if not isinstance(results, list) or len(results) != len(part):
            raise PhoneError("bad_reply", f"{HOST} gave another number of answers than questions.")
        for row, result in zip(part, results, strict=True):
            result = result if isinstance(result, dict) else {}
            found = result.get("vulns") if isinstance(result.get("vulns"), list) else []
            names = [str(item.get("id")) for item in found if isinstance(item, dict)]
            names = [name for name in names if _ID.fullmatch(name)]
            partly |= bool(result.get("next_page_token")) or len(names) > _MAX_PER_LIBRARY
            out.append({**{k: row[k] for k in ("name", "version", "kind")}, "known": names[:_MAX_PER_LIBRARY]})
    return out, partly


def details(web: Web, rows: list[Row]) -> tuple[dict[str, str], int]:
    """A short text for each weakness, and for how many there is none."""
    names = list(dict.fromkeys(name for row in rows for name in row["known"]))
    out: dict[str, str] = {}
    for name in names[:_MAX_DETAILS]:
        try:
            value = _ask(web, f"/v1/vulns/{name}")
        except PhoneError:
            continue
        extra = value.get("database_specific")
        severity = extra.get("severity") if isinstance(extra, dict) else None
        text = quote(value.get("summary") or "")
        out[name] = f"{text} ({quote(severity).capitalize()})" if isinstance(severity, str) else text
    return out, len(names) - len(out)
