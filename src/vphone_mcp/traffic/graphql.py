"""Finds GraphQL operations in requests. Only names and counts are kept, never arguments or variables."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs

from ..redact import redact_text
from .store import Exchange

_TEXT = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\\r\n])*"|#[^\r\n]*')
_HEAD = re.compile(r"\b(query|mutation|subscription)\b\s*([A-Za-z_]\w{0,100})?")
_NAME = re.compile(r"[A-Za-z_]\w{0,100}")
_MAX_BATCH = 50


def _requests(exchange: Exchange) -> list[dict[str, Any]]:
    body = exchange.request.body.json
    rows = body if isinstance(body, list) else [body]
    in_path = exchange.url.path.lower().rstrip("/").endswith(("graphql", "/gql"))
    found = []
    for row in rows[:_MAX_BATCH]:
        if isinstance(row, dict):
            query = row.get("query")
            # A search API can have a field with this name, too.
            if isinstance(query, str) and (
                in_path or re.match(r"\s*(?:query|mutation|subscription|fragment|\{)", query)
            ):
                found.append(row)
            elif in_path and ("extensions" in row or "operationName" in row or "id" in row):
                found.append(row)
    if not found and exchange.request.kind == "application/graphql" and exchange.request.body.text:
        found = [{"query": exchange.request.body.text}]
    if not found and in_path and exchange.url.query:
        fields = {name: values[0] for name, values in parse_qs(exchange.url.query).items()}
        if "query" in fields or "extensions" in fields:
            try:
                fields["extensions"] = json.loads(fields.get("extensions", "null"))
            except ValueError:
                pass
            found = [fields]
    return found


def _top_fields(text: str) -> tuple[int, list[str]]:
    """The depth of a query, and the names on its first level."""
    depth = deepest = round_brackets = 0
    names: list[str] = []
    for token in re.finditer(r"[{}()]|\.\.\.|[A-Za-z_]\w*(?:\s*:\s*[A-Za-z_]\w*)?", text):
        part = token[0]
        if part == "(":
            round_brackets += 1
        elif part == ")":
            round_brackets = max(0, round_brackets - 1)
        elif round_brackets:
            continue
        elif part == "{":
            depth += 1
            deepest = max(deepest, depth)
        elif part == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                break
        elif depth == 1 and part != "..." and len(names) < 20:
            names.append(part.rpartition(":")[2].strip()[:100])
    return deepest, names


def operations(exchange: Exchange) -> list[dict[str, Any]]:
    out = []
    rows = _requests(exchange)
    for row in rows:
        text = _TEXT.sub(" ", str(row.get("query") or ""))
        head = _HEAD.search(text.partition("{")[0])
        named = _NAME.fullmatch(str(row.get("operationName") or ""))
        depth, fields = _top_fields(text)
        out.append(
            {
                "name": redact_text(named[0] if named else (head and head[2]) or "without a name"),
                "kind": head[1] if head else "query" if text.strip() else "saved on the server",
                "depth": depth,
                "fields": fields,
                "batch": len(rows),
            }
        )
    return out


def shows_schema(exchange: Exchange) -> bool:
    """Whether the server described its whole API."""
    body = exchange.response.body
    if isinstance(body.json, (dict, list)):
        rows = body.json if isinstance(body.json, list) else [body.json]
        data = [row.get("data") for row in rows if isinstance(row, dict)]
        return any(isinstance(d, dict) and isinstance(d.get("__schema"), dict) for d in data)
    # A whole description is often larger than what is kept of a body.
    return bool(body.cut and body.text and re.match(r'\s*\{\s*"data"\s*:\s*\{\s*"__schema"\s*:\s*\{', body.text))


def error_details(exchange: Exchange) -> str | None:
    """Which inner details the errors in an answer give away."""
    body = exchange.response.body.json
    errors = body.get("errors") if isinstance(body, dict) else None
    for error in errors if isinstance(errors, list) else ():
        if not isinstance(error, dict):
            continue
        more = error.get("extensions")
        if isinstance(more, dict):
            for name in ("exception", "stacktrace", "debugMessage", "trace"):
                if more.get(name):
                    return f"extensions.{name}"
        if "Did you mean" in str(error.get("message")):
            return "suggestions of field names"
    return None
