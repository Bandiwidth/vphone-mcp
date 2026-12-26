"""Describes an API from its traffic: endpoints, parameters and the form of the data, but never a value."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qsl, unquote

from ..redact import redact_text
from .clean import is_secret_name, looks_random
from .store import Exchange, Message

_ID = re.compile(r"\d+|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{16,}", re.IGNORECASE)
_EMAIL = re.compile(r"[^\s@/]{1,100}@[^\s@/]{1,100}\.[A-Za-z]{2,24}")
_FORMATS = (
    ("uuid", re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)),
    ("date-time", re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?")),
    ("date", re.compile(r"\d{4}-\d\d-\d\d")),
    ("email", _EMAIL),
    ("uri", re.compile(r"[a-z][a-z0-9+.-]{1,20}://\S+", re.IGNORECASE)),
)
_METHODS = frozenset("get put post delete options head patch trace".split())
_MAX_KEYS = 100
_MAX_DEPTH = 12


def _placeholder(text: str) -> str | None:
    text = unquote(text)
    if _ID.fullmatch(text):
        return "id"
    if _EMAIL.fullmatch(text):
        return "email"
    return "token" if looks_random(text) or text.startswith("eyJ") else None


def normalize_path(path: str) -> str:
    """Parts that differ from call to call become {id}, {email} or {token}, with a number from the second one on."""
    counts: dict[str, int] = {}
    out = []
    for part in (path or "/").split("/"):
        name = _placeholder(part)
        if name:
            counts[name] = counts.get(name, 0) + 1
            part = "{" + name + (f"_{counts[name]}" if counts[name] > 1 else "") + "}"
        out.append(part)
    text = redact_text("/".join(out))
    return text if text.startswith("/") else "/" + text


def endpoint(exchange: Exchange) -> str:
    port = exchange.url.port
    usual = port in (None, 443 if exchange.is_encrypted else 80)
    return f"{exchange.method} {exchange.host}{'' if usual else f':{port}'}{normalize_path(exchange.url.path)}"


# MARK: The form of data


class Shape:
    """What was seen in one place of the data."""

    def __init__(self) -> None:
        self.types: set[str] = set()
        self.formats: set[str | None] = set()
        self.fields: dict[str, Shape] = {}
        self.objects = 0
        self.seen: dict[str, int] = {}
        self.items: Shape | None = None
        self.is_map = False

    def add(self, value: Any, depth: int = 0) -> None:
        if value is None:
            self.types.add("null")
        elif isinstance(value, bool):
            self.types.add("boolean")
        elif isinstance(value, int):
            self.types.add("integer")
        elif isinstance(value, float):
            self.types.add("number")
        elif isinstance(value, str):
            self.types.add("string")
            self.formats.add(next((name for name, pattern in _FORMATS if pattern.fullmatch(value[:2000])), None))
        elif isinstance(value, list):
            self.types.add("array")
            self.items = self.items or Shape()
            for item in value[:200] if depth < _MAX_DEPTH else ():
                self.items.add(item, depth + 1)
        elif isinstance(value, dict):
            self.types.add("object")
            self.objects += 1
            if depth >= _MAX_DEPTH:
                return
            # Names that are data themselves, such as user IDs, must not end up in the description.
            if len(value) > _MAX_KEYS or any(_placeholder(str(key)) for key in value):
                self.is_map = True
            for key, item in value.items():
                key = "*" if self.is_map else redact_text(str(key)[:200])
                self.fields.setdefault(key, Shape()).add(item, depth + 1)
                self.seen[key] = self.seen.get(key, 0) + 1

    def merged(self) -> Shape:
        """All fields as one, for a map."""
        out = Shape()
        for shape in self.fields.values():
            out.types |= shape.types
            out.formats |= shape.formats
            out.is_map |= shape.is_map
            out.objects += shape.objects
            out.items = out.items or shape.items
            for key, field in shape.fields.items():
                out.fields.setdefault(key, field)
                out.seen[key] = out.seen.get(key, 0) + shape.seen.get(key, 0)
        return out

    def schema(self) -> dict[str, Any]:
        types = sorted(self.types - ({"integer"} if "number" in self.types else set()))
        out: dict[str, Any] = {"type": types[0] if len(types) == 1 else types} if types else {}
        if len(self.formats) == 1 and (name := next(iter(self.formats))):
            out["format"] = name
        if "array" in self.types:
            out["items"] = self.items.schema() if self.items else {}
        if "object" in self.types:
            if self.is_map:
                out["additionalProperties"] = self.merged().schema()
            else:
                out["properties"] = {key: shape.schema() for key, shape in sorted(self.fields.items())}
                always = sorted(key for key, count in self.seen.items() if count == self.objects)
                if always:
                    out["required"] = always
        return out


# MARK: Endpoints


class Operation:
    def __init__(self) -> None:
        self.calls = 0
        self.statuses: dict[int, int] = {}
        self.query: dict[str, Shape] = {}
        self.sent: dict[str, Shape] = {}
        self.answers: dict[int, dict[str, Shape]] = {}
        self.sign_in: set[str] = set()
        self.open_calls = 0

    def add(self, exchange: Exchange) -> None:
        self.calls += 1
        for name, value in parse_qsl(exchange.url.query, keep_blank_values=True):
            key = "*" if _placeholder(name) else redact_text(name[:200])
            self.query.setdefault(key, Shape()).add(_typed(value))
        ways = sign_in_ways(exchange)
        self.sign_in |= ways
        self.open_calls += not ways
        _add_body(self.sent, exchange.request)
        if exchange.status is not None:
            self.statuses[exchange.status] = self.statuses.get(exchange.status, 0) + 1
            _add_body(self.answers.setdefault(exchange.status, {}), exchange.response)


def _typed(value: str) -> Any:
    if re.fullmatch(r"-?\d{1,15}", value):
        return int(value)
    return {"true": True, "false": False}.get(value, value)


def _add_body(shapes: dict[str, Shape], message: Message) -> None:
    if not message.body.size and not message.body.text:
        return
    kind = message.kind or "application/octet-stream"
    shape = shapes.setdefault(kind[:100], Shape())
    if message.body.json is not None:
        shape.add(message.body.json)
    elif kind == "application/x-www-form-urlencoded" and message.body.text:
        shape.add({name: _typed(value) for name, value in parse_qsl(message.body.text, keep_blank_values=True)})


def sign_in_ways(exchange: Exchange) -> set[str]:
    """How a request says who sent it."""
    ways = set()
    for name, value in exchange.request.headers:
        low = name.lower()
        if not value.strip():
            continue
        if low == "authorization":
            scheme = value.split(None, 1)[0].lower()
            ways.add(scheme if scheme in ("bearer", "basic", "digest", "dpop") else "other")
        elif low == "cookie":
            ways.add("cookie")
        elif re.search(r"api-?key|auth-?token|access-?token|session", low):
            ways.add(f"header {low[:60]}")
    for name, value in parse_qsl(exchange.url.query):
        if value and is_secret_name(name) and not re.search(r"page|cursor|csrf|next|continu", name, re.IGNORECASE):
            ways.add("query")
    return ways


class Api:
    """The endpoints of one host."""

    def __init__(self) -> None:
        self.operations: dict[tuple[str, str, str], Operation] = {}
        self.calls = 0
        self.has_hsts = False

    def add(self, exchange: Exchange) -> None:
        self.calls += 1
        self.has_hsts |= bool(exchange.response.value("strict-transport-security"))
        port = exchange.url.port
        usual = port in (None, 443 if exchange.is_encrypted else 80)
        scheme = {"ws": "http", "wss": "https"}.get(exchange.url.scheme, exchange.url.scheme)
        server = f"{scheme}://{exchange.host}{'' if usual else f':{port}'}"
        key = (server, normalize_path(exchange.url.path), exchange.method)
        self.operations.setdefault(key, Operation()).add(exchange)

    def rows(self) -> list[dict[str, Any]]:
        return [
            {
                "endpoint": f"{method} {server}{path}",
                "calls": operation.calls,
                "statuses": dict(sorted(operation.statuses.items())),
                "sign_in": sorted(operation.sign_in) or None,
            }
            for (server, path, method), operation in sorted(self.operations.items())
        ]

    def document(self, host: str) -> dict[str, Any]:
        """An OpenAPI 3.1 description of what was seen. There can be more."""
        schemes: dict[str, dict[str, Any]] = {}
        paths: dict[str, dict[str, Any]] = {}
        for (server, path, method), operation in sorted(self.operations.items()):
            if method.lower() not in _METHODS:
                continue
            item: dict[str, Any] = {"summary": f"Seen {operation.calls} times", "servers": [{"url": server}]}
            parameters = [
                {"name": name, "in": "path", "required": True, "schema": {"type": "string"}}
                for name in re.findall(r"\{([a-z]+(?:_\d+)?)\}", path)
            ]
            parameters += [
                {"name": name, "in": "query", "schema": shape.schema()}
                for name, shape in sorted(operation.query.items())
                if name != "*"
            ]
            if parameters:
                item["parameters"] = parameters
            if operation.sent and method.lower() not in ("get", "head", "trace"):
                item["requestBody"] = {"content": _content(operation.sent)}
            item["responses"] = {
                str(status): {"description": f"Status {status}"} | ({"content": _content(shapes)} if shapes else {})
                for status, shapes in sorted(operation.answers.items())
            } or {"default": {"description": "No answer was seen"}}
            security: list[dict[str, list[str]]] = [{}] if operation.open_calls and operation.sign_in else []
            for way in sorted(operation.sign_in):
                name = re.sub(r"[^a-z0-9]+", "-", way)
                scheme = _security(way)
                if scheme:
                    schemes[name] = scheme
                    security.append({name: []})
            if security:
                item["security"] = security
            paths.setdefault(path, {})
            if method.lower() in paths[path]:
                paths[path][method.lower()]["servers"] += item["servers"]
            else:
                paths[path][method.lower()] = item
        document: dict[str, Any] = {
            "openapi": "3.1.0",
            "info": {
                "title": f"API of {host}, as seen in recorded traffic",
                "version": "seen",
                "description": "Made from recorded requests by vphone-mcp. It holds names and types, but no values. "
                "The server can have endpoints and fields that were not used while recording.",
            },
            "servers": [{"url": url} for url in sorted({server for server, _, _ in self.operations})],
            "paths": paths,
        }
        if schemes:
            document["components"] = {"securitySchemes": schemes}
        return document


def _content(shapes: dict[str, Shape]) -> dict[str, Any]:
    return {kind: {"schema": schema} if (schema := shape.schema()) else {} for kind, shape in sorted(shapes.items())}


def _security(way: str) -> dict[str, Any] | None:
    if way in ("bearer", "basic", "digest", "dpop"):
        return {"type": "http", "scheme": way}
    if way.startswith("header "):
        return {"type": "apiKey", "in": "header", "name": way[7:]}
    names = {"cookie": ("cookie", "cookie"), "query": ("query", "key"), "other": ("header", "Authorization")}
    place, name = names[way]
    return {"type": "apiKey", "in": place, "name": name}


def describe(exchanges: Iterable[Exchange]) -> dict[str, Api]:
    apis: dict[str, Api] = {}
    for exchange in exchanges:
        apis.setdefault(exchange.host, Api()).add(exchange)
    return apis
