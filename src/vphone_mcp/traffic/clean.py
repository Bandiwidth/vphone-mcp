"""Hides secrets in requests and answers before anyone sees them.

`redact.py` works on any text. Here the parts of a request are known, so whole values go by the name they stand under:
all cookies, sign-in headers, and fields such as `code` that are secret only in web traffic.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit

from ..redact import MARK, is_sensitive_key, redact_text
from .store import Body, Header, Message

# Compared without case, hyphens and underscores.
_SECRET_NAMES = frozenset(
    "cvv cvc cvv2 ssn socialsecuritynumber taxid cardnumber creditcard pan iban pin assertion clientassertion "
    "samlresponse codeverifier sig signature sid auth nonce xamzsignature xgoogsignature otp totp mfacode "
    "smscode verificationcode".split()
)
# Secret in an address, where they are part of a sign-in or a signed link, but common words elsewhere.
_SECRET_IN_URL = _SECRET_NAMES | {"code", "state", "key", "hmac", "ticket"}
_SECRET_HEADER = re.compile(r"auth|cookie|token|secret|session|signature|api-?key|^x-.*-?key$|csrf|xsrf", re.IGNORECASE)
_OPEN_HEADERS = ("access-control-", "www-authenticate", "sec-websocket-version")
_SCHEME = re.compile(r"(Bearer|Basic|Digest|Negotiate|AWS4-HMAC-SHA256|DPoP)\s", re.IGNORECASE)
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)
_COOKIE_ATTRIBUTES = frozenset("path domain expires max-age secure httponly samesite partitioned priority".split())
_XML = re.compile(r"(<([A-Za-z][\w:.-]{0,80})(?:\s[^<>]{0,200})?>)([^<]+)(?=</\2>)")
_FORM_PART = re.compile(r'(name="([^"\r\n]{1,200})"[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n)(.*?)(?=\r?\n--|\Z)', re.DOTALL)


def _plain(name: str) -> str:
    return re.sub(r"[-_\s.]", "", name).lower()


def is_secret_name(name: str, *, in_url: bool = False) -> bool:
    # Forms can nest names, as in user[password].
    last = re.split(r"[\[\].]", name.rstrip("]"))[-1] or name
    return is_sensitive_key(name) or _plain(last) in (_SECRET_IN_URL if in_url else _SECRET_NAMES)


def looks_random(text: str) -> bool:
    """A long value of mixed letters and digits, such as a token without a name. A UUID counts as a plain ID."""
    if len(text) < 20 or _UUID.fullmatch(text) or not re.fullmatch(r"[A-Za-z0-9_.~+=/-]+", text):
        return False
    if text.startswith("/"):
        return False
    # In a title such as top-10-tips-for-travel, letters and digits do not share a word.
    words = re.split(r"[-_.~+=/]", text)
    return any(len(word) >= 8 and re.search(r"\d", word) and re.search(r"[A-Za-z]", word) for word in words)


def clean_pairs(text: str, *, in_url: bool) -> str:
    """A query or a form, with its values readable, not percent-encoded."""
    rows = []
    for name, value in parse_qsl(text, keep_blank_values=True, max_num_fields=None):
        if value and (is_secret_name(name, in_url=in_url) or looks_random(value)):
            value = MARK
        elif value.lstrip()[:1] in ("{", "["):
            value = clean_text(value)
        elif "://" in value[:20]:
            value = clean_url(value)
        rows.append(f"{redact_text(name)}={redact_text(value)}")
    return "&".join(rows)


def clean_path(path: str) -> str:
    return redact_text("/".join(MARK if looks_random(unquote(part)) else part for part in path.split("/")))


def clean_url(url: str | SplitResult) -> str:
    try:
        parts = urlsplit(url) if isinstance(url, str) else url
        host = parts.netloc.rpartition("@")[2]
    except ValueError:
        return redact_text(str(url))
    text = f"{parts.scheme}://{host}" if parts.scheme and host else f"{parts.scheme}:" if parts.scheme else ""
    text += clean_path(parts.path)
    if parts.query:
        text += "?" + (clean_pairs(parts.query, in_url=True) if "=" in parts.query else MARK)
    if parts.fragment:
        text += "#" + (
            clean_pairs(parts.fragment, in_url=True) if "=" in parts.fragment else clean_path(parts.fragment)
        )
    return text


def cookie_name(cookie: str) -> str:
    return redact_text(cookie.partition("=")[0].strip()) if "=" in cookie else ""


def _clean_header(name: str, value: str) -> str:
    low = name.lower()
    if low == "cookie":
        return "; ".join(f"{cookie_name(part) or 'cookie'}={MARK}" for part in value.split(";") if part.strip())
    if low == "set-cookie":
        first, *rest = value.split(";")
        known = [part.strip() for part in rest if part.partition("=")[0].strip().lower() in _COOKIE_ATTRIBUTES]
        return "; ".join([f"{cookie_name(first) or 'cookie'}={MARK}", *known])
    if value and _SECRET_HEADER.search(low) and not low.startswith(_OPEN_HEADERS):
        scheme = _SCHEME.match(value)
        return f"{scheme[1]} {MARK}" if scheme else MARK
    if low in ("location", "content-location", "referer", "origin", ":path", "refresh", "link"):
        return clean_url(value)
    return MARK if looks_random(value) else redact_text(value)


def clean_headers(headers: list[Header]) -> list[str]:
    return [f"{redact_text(name)}: {_clean_header(name, value)}" for name, value in headers]


def clean_value(value: Any, name: str = "", depth: int = 0) -> Any:
    if depth > 60:
        return MARK
    if isinstance(value, dict):
        return {redact_text(str(k)): clean_value(v, str(k), depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_value(item, name, depth + 1) for item in value]
    if value is None or isinstance(value, bool) or value == "":
        return value
    # Error codes are words or short numbers. A sign-in code has digits, too, so those with digits are hidden.
    if is_secret_name(name) or _plain(name) == "code" and re.search(r"\d", str(value)):
        return MARK
    if not isinstance(value, str):
        return value
    if value.lstrip()[:1] in ("{", "["):
        return clean_text(value)
    if re.match(r"[a-z][a-z0-9+.-]{1,30}://", value, re.IGNORECASE):
        return clean_url(value)
    return MARK if looks_random(value) else redact_text(value)


def clean_text(text: str) -> str:
    """Any text: JSON, several lines of JSON, XML, or prose."""
    if text.lstrip()[:1] in ("{", "["):
        try:
            return json.dumps(clean_value(json.loads(text)), ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
        lines = text.splitlines()
        if len(lines) > 1:
            return "\n".join(
                clean_text(line) if line.lstrip()[:1] in ("{", "[") else redact_text(line) for line in lines
            )
    text = _XML.sub(lambda m: m[1] + (MARK if is_secret_name(m[2].rpartition(":")[2]) else m[3]), text)
    return redact_text(text)


def clean_body(message: Message) -> str | None:
    body: Body = message.body
    if body.text is None:
        return None
    if message.kind == "application/x-www-form-urlencoded":
        return clean_pairs(body.text, in_url=True)
    if message.kind.startswith("multipart/"):
        parts = _FORM_PART.sub(lambda m: m[1] + (MARK if m[3] and is_secret_name(m[2]) else m[3]), body.text)
        return redact_text(parts)
    return clean_text(body.text)
