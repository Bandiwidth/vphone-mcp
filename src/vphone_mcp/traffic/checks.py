"""Checks on recorded requests. They only read what was saved, and send nothing to a server.

Each check yields hits: a rule, what it is about (an endpoint or a host), the place, and a quote without values.
"""

from __future__ import annotations

import dataclasses
import re
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from ..appaudit.checks import _JWT, _PERSONAL, _SECRETS, check_token, leaves, quote, read_token
from ..redact import MARK, is_sensitive_key
from . import graphql, schema
from .clean import cookie_name, is_secret_name
from .store import Body, Exchange, Message

Hit = tuple[str, str, str, str]

_MAX_TOKENS = 20
_NO_SECRET = re.compile(r"page|cursor|csrf|xsrf|next|continu|token_?type|expires", re.IGNORECASE)
_SESSION_COOKIE = re.compile(r"sess|auth|token|jwt|login|remember|\bsid\b|user", re.IGNORECASE)
_TRACE = re.compile(
    r"Traceback \(most recent call last\)|\bat [\w.$<>]{3,200}\([\w.]{1,100}\.(?:java|kt|scala):\d+\)"
    r"|\bat [^\n]{1,200}\.(?:js|ts):\d+:\d+\)?|\bin [^\n]{1,200}\.(?:cs|vb):line \d+|\.php(?:\(\d+\)|:\d+| on line \d+)"
    r"|ORA-\d{5}|SQLSTATE\[|You have an error in your SQL syntax|\w{1,60}\.go:\d+ \+0x",
)
# Fields that no app needs. Others, such as a role, are often there on purpose.
_INNER_FIELD = re.compile(
    r"(?:password|passwd|pwd)_?(?:hash|salt|digest)|hashed_?password|^password$|^salt$|^ssn$|social_?security|"
    r"^cvv2?$|^cvc$|card_?number|private_?key|client_?secret|(?:mfa|totp|otp)_?secret|security_?answer",
    re.IGNORECASE,
)


def _place(exchange: Exchange, where: str) -> str:
    return f"request {exchange.reference}, {where}"


def _tokens(exchange: Exchange) -> Iterator[tuple[str, str]]:
    """JSON web tokens anywhere in a request or its answer, with where they stood."""
    seen = set()
    for part, message in (("sent", exchange.request), ("answer", exchange.response)):
        texts = [(f"header {name[:80]}", value) for name, value in message.headers]
        if message.body.text:
            texts.append(("body", message.body.text))
        if part == "sent":
            texts.append(("address", exchange.url.geturl()))
        for where, text in texts:
            for match in _JWT.finditer(text):
                if match[0] not in seen and len(seen) < _MAX_TOKENS:
                    seen.add(match[0])
                    yield match[0], f"{part}, {where}"


def token_facts(exchange: Exchange) -> list[dict[str, Any]]:
    """What the tokens of a request say about themselves, without the values of a person."""
    out = []
    for token, where in _tokens(exchange):
        if parts := read_token(token):
            header, content = parts
            row: dict[str, Any] = {"where": where, "algorithm": quote(header.get("alg") or "none")}
            # Not named "claims_of_token" or the like, which would be hidden as a secret.
            row["claims"] = sorted(quote(name) for name in content)[:50]
            for name, label in (("iat", "issued"), ("exp", "expires")):
                if isinstance(content.get(name), (int, float)):
                    row[label] = _moment(content[name])
            out.append(row)
    return out


def _moment(value: float) -> str:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value))
    except (ValueError, OverflowError, OSError):
        return "out of range"


def _has_personal(message: Message) -> str | None:
    """The name of a field with personal data."""
    if message.body.json is None:
        return None
    return next((path for path, _, text in leaves(message.body.json) if _PERSONAL.search(text[:2000])), None)


def _form(message: Message) -> dict[str, str]:
    if message.body.text and message.kind == "application/x-www-form-urlencoded":
        return dict(parse_qsl(message.body.text, keep_blank_values=True))
    body = message.body.json
    return {k: v for k, v in body.items() if isinstance(v, str)} if isinstance(body, dict) else {}


def check(exchange: Exchange) -> Iterator[Hit]:
    label = schema.endpoint(exchange)
    for rule, place, found in _checks(exchange):
        yield rule, label, _place(exchange, place), found


def _checks(exchange: Exchange) -> Iterator[tuple[str, str, str]]:
    yield from _address(exchange)
    yield from _sign_in(exchange)
    yield from _oauth(exchange)
    yield from _answer(exchange)
    for operation in graphql.operations(exchange):
        if operation["batch"] > 1 and exchange.succeeded:
            yield "GQL-BATCH", "sent, body", f"{operation['batch']} operations in one request"
            break
    if graphql.shows_schema(exchange):
        yield "GQL-INTROSPECTION", "answer, body", "__schema"
    if details := graphql.error_details(exchange):
        yield "GQL-ERROR-DETAILS", "answer, body", details


def _address(exchange: Exchange) -> Iterator[tuple[str, str, str]]:
    if not exchange.is_encrypted:
        yield "NET-PLAIN-HTTP", "address", exchange.url.scheme
    if exchange.url.username or exchange.url.password:
        yield "NET-SECRET-IN-URL", "address, user and password", MARK
    for name, value in parse_qsl(exchange.url.query):
        place = f"address, {quote(name)}"
        if is_secret_name(name) and not _NO_SECRET.search(name) or _JWT.search(value):
            yield "NET-SECRET-IN-URL", place, MARK
        elif _PERSONAL.search(value):
            yield "NET-PERSONAL-IN-URL", place, MARK
    if _JWT.search(exchange.url.path):
        yield "NET-SECRET-IN-URL", "address, path", MARK
    elif _PERSONAL.search(unquote(exchange.url.path)):
        yield "NET-PERSONAL-IN-URL", "address, path", MARK


def _sign_in(exchange: Exchange) -> Iterator[tuple[str, str, str]]:
    now = exchange.time or time.time()
    if "basic" in schema.sign_in_ways(exchange):
        yield "NET-BASIC-AUTH", "sent, header Authorization", f"Basic {MARK}"
    for token, where in _tokens(exchange):
        yield from check_token(token, where, now)
        parts = read_token(token)
        expiry = parts[1].get("exp") if parts else None
        used = where.lower() == "sent, header authorization"
        if used and exchange.succeeded and exchange.time and isinstance(expiry, (int, float)):
            if expiry < exchange.time - 300:
                yield "JWT-EXPIRED-ACCEPTED", where, f"expired {round(exchange.time - expiry)} seconds before"
    for value in exchange.response.values("set-cookie"):
        name, _, rest = value.partition(";")
        flags = {part.partition("=")[0].strip().lower() for part in rest.split(";")}
        shown = quote(cookie_name(name))
        if not _SESSION_COOKIE.search(shown):
            continue
        if "secure" not in flags:
            yield "COOKIE-NO-SECURE", "answer, header Set-Cookie", shown
        if "httponly" not in flags:
            yield "COOKIE-NO-HTTPONLY", "answer, header Set-Cookie", shown


def _oauth(exchange: Exchange) -> Iterator[tuple[str, str, str]]:
    query = dict(parse_qsl(exchange.url.query, keep_blank_values=True))
    kinds = query.get("response_type", "").split()
    if kinds and "client_id" in query:
        if "code" in kinds and "code_challenge" not in query:
            yield "OAUTH-NO-PKCE", "address", "no code_challenge"
        elif "code" in kinds and query.get("code_challenge_method", "plain").lower() == "plain":
            yield "OAUTH-PLAIN-PKCE", "address, code_challenge_method", "plain"
        if "token" in kinds:
            yield "OAUTH-IMPLICIT", "address, response_type", quote(" ".join(kinds))
        target = urlsplit(query.get("redirect_uri", ""))
        if target.scheme and target.scheme.lower() not in ("http", "https"):
            yield "OAUTH-CUSTOM-SCHEME", "address, redirect_uri", quote(target.scheme)
    form = _form(exchange.request)
    if form.get("grant_type") == "password":
        yield "OAUTH-PASSWORD-GRANT", "sent, body, grant_type", "password"
    if "grant_type" in form and form.get("client_secret"):
        yield "OAUTH-CLIENT-SECRET", "sent, body, client_secret", MARK
    if exchange.url.path.endswith(("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")):
        yield from _server_options(exchange.response.body.json)


def _server_options(options: Any) -> Iterator[tuple[str, str, str]]:
    if not isinstance(options, dict):
        return

    def texts(name: str) -> list[str]:
        value = options.get(name)
        return [str(item) for item in value] if isinstance(value, list) else []

    weak = {
        "grant_types_supported": [g for g in texts("grant_types_supported") if g in ("implicit", "password")],
        "code_challenge_methods_supported": [m for m in texts("code_challenge_methods_supported") if m == "plain"],
        "id_token_signing_alg_values_supported": [
            a for a in texts("id_token_signing_alg_values_supported") if a.lower() == "none"
        ],
    }
    for name, values in weak.items():
        if values:
            yield "OAUTH-WEAK-SERVER-OPTIONS", f"answer, body, {name}", ", ".join(values)


def _answer(exchange: Exchange) -> Iterator[tuple[str, str, str]]:
    response, signed_in = exchange.response, schema.sign_in_ways(exchange)
    if response.value("access-control-allow-credentials").strip().lower() == "true":
        origin = response.value("access-control-allow-origin").strip()
        sent = exchange.request.value("origin").strip()
        # A server that names the sender's own origin may do so for everyone.
        if origin == "*" or origin == "null" or origin and origin == sent and urlsplit(sent).hostname != exchange.host:
            yield "HDR-CORS-ANY-ORIGIN", "answer, header Access-Control-Allow-Origin", quote(origin)
    if signed_in and exchange.succeeded and exchange.method == "GET" and response.kind.endswith("json"):
        rules = response.value("cache-control").lower()
        if not re.search(r"no-store|no-cache|private", rules):
            yield "HDR-CACHEABLE", "answer, header Cache-Control", quote(rules) or "not there"

    text = response.body.text or ""
    if (exchange.status or 0) >= 400 and (found := _TRACE.search(text)):
        yield "API-STACK-TRACE", "answer, body", quote(found[0])[:60]
    for rule, pattern in _SECRETS:
        if pattern.search(text) and rule != "SECRET-GOOGLE-API-KEY":
            yield "NET-KEY-IN-RESPONSE", "answer, body", MARK
            break
    if response.body.json is not None and exchange.succeeded:
        names = {name for name in _filled(response.body.json) if _INNER_FIELD.search(name)}
        for name in sorted(names)[:10]:
            yield "API-SENSITIVE-FIELDS", "answer, body", quote(name)
        if not signed_in and not _signs_in(exchange) and (path := _has_personal(response)):
            yield "API-PERSONAL-NO-AUTH", f"answer, body, {quote(re.sub(r'[0-9]+', 'N', path))}", MARK
    if signed_in and exchange.succeeded and re.search(r"/\d{1,12}(?=/|$)", exchange.url.path):
        yield "API-NUMBERED-OBJECTS", "address, path", quote(schema.normalize_path(exchange.url.path))


def _signs_in(exchange: Exchange) -> bool:
    """Whether the request itself brings a password or a code, as a sign-in does."""
    return any(is_sensitive_key(name) or name in ("code", "assertion") for name in _form(exchange.request))


def _filled(value: Any) -> Iterator[str]:
    """The names of all fields that hold something."""
    stack, count = [value], 0
    while stack and count < 50_000:
        item = stack.pop()
        count += 1
        if isinstance(item, dict):
            yield from (str(name) for name, inner in item.items() if inner not in (None, "", [], {}, False, True))
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def without_bodies(exchange: Exchange) -> Exchange:
    """Enough for `host_hits`, so that a long recording does not have to stay in memory."""
    return dataclasses.replace(
        exchange,
        request=Message(exchange.request.headers, Body()),
        response=Message(exchange.response.headers, Body()),
        websocket=None,
    )


def host_hits(exchanges: list[Exchange]) -> Iterator[Hit]:
    """Checks that need all requests to a host."""
    hosts: dict[str, list[Exchange]] = {}
    for exchange in exchanges:
        if exchange.is_encrypted and exchange.status is not None:
            hosts.setdefault(exchange.host, []).append(exchange)
    for host, rows in sorted(hosts.items()):
        if not any(row.response.value("strict-transport-security") for row in rows):
            yield "HDR-NO-HSTS", host, _place(rows[0], "answer"), "Strict-Transport-Security is not there"
        if own := next((row for row in rows if row.is_own), None):
            yield "NET-NO-PINNING", host, _place(own, "connection"), "the capture's certificate was accepted"
