"""Reads saved traffic: this server's own recordings, and HAR files from browsers and other proxies."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlencode, urlsplit

from ..errors import PhoneError

# As in recorder.py, which cannot share it.
FORMAT = "vphone-mcp-traffic/1"
MAX_HAR_BYTES = 200 << 20
_MAX_BODY_CHARS = 1 << 20

Header = tuple[str, str]


@dataclass(frozen=True)
class Body:
    size: int = 0
    text: str | None = None
    cut: bool = False
    # Why there is no text: binary, media, or too large.
    left_out: str | None = None

    @cached_property
    def json(self) -> Any:
        """The body as JSON, or None. Text that only looks like a number is not treated as JSON."""
        if not self.text or self.cut or self.text.lstrip()[:1] not in ("{", "["):
            return None
        try:
            return json.loads(self.text)
        except (ValueError, RecursionError):
            return None


@dataclass(frozen=True)
class Message:
    headers: list[Header] = field(default_factory=list)
    body: Body = field(default_factory=Body)

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name]

    def value(self, name: str) -> str:
        return ", ".join(self.values(name))

    @property
    def kind(self) -> str:
        """The content type without its settings."""
        return self.value("content-type").partition(";")[0].strip().lower()


@dataclass(frozen=True)
class Exchange:
    """One request, and the answer if there was one."""

    reference: str
    time: float
    method: str
    url: SplitResult
    host: str
    request: Message
    status: int | None
    response: Message
    # Recorded by this server, so the phone accepted the capture's certificate for it.
    is_own: bool
    ms: int | None = None
    http: str | None = None
    tls: str | None = None
    error: str | None = None
    websocket: dict[str, Any] | None = None

    @property
    def is_encrypted(self) -> bool:
        return self.url.scheme in ("https", "wss")

    @property
    def succeeded(self) -> bool:
        return self.status is not None and 200 <= self.status < 300


@dataclass(frozen=True)
class Notice:
    """Something that is not a request. `refused` by the phone or the proxy, `silent`, `other`, `full`, `damaged`."""

    kind: str
    host: str = ""
    by: str = ""


def _own_body(row: Any) -> Body:
    row = row if isinstance(row, dict) else {}
    size = row.get("size") if isinstance(row.get("size"), int) else 0
    if isinstance(row.get("text"), str):
        return Body(size, row["text"], cut=row.get("cut") is True)
    return Body(size, left_out="binary" if "base64" in row else str(row.get("left_out") or "binary"))


def _headers(rows: Any) -> list[Header]:
    out = []
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, dict):
            row = (row.get("name"), row.get("value"))
        if isinstance(row, (list, tuple)) and len(row) == 2 and isinstance(row[0], str):
            out.append((row[0], str(row[1] if row[1] is not None else "")))
    return out


def _split(url: Any) -> tuple[SplitResult, str]:
    parts = urlsplit(str(url))
    host = (parts.hostname or "").rstrip(".").lower()
    # Reading the port fails for one that is no number.
    if parts.scheme not in ("http", "https", "ws", "wss") or not host or parts.port == 0:
        raise ValueError
    return parts, host


def _number(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _own(row: dict[str, Any], reference: str) -> Exchange:
    url, host = _split(row["url"])
    request, response = row.get("request") or {}, row.get("response") or {}
    return Exchange(
        reference=reference,
        time=_number(row.get("time")),
        method=str(row.get("method") or "").upper()[:20],
        url=url,
        host=host,
        request=Message(_headers(request.get("headers")), _own_body(request.get("body"))),
        status=row["status"] if isinstance(row.get("status"), int) else None,
        response=Message(_headers(response.get("headers")), _own_body(response.get("body"))),
        is_own=True,
        ms=row.get("ms"),
        http=row.get("http"),
        tls=row.get("tls"),
        error=row.get("error"),
        websocket=row["websocket"] if isinstance(row.get("websocket"), dict) else None,
    )


def _har_body(part: Any) -> Body:
    part = part if isinstance(part, dict) else {}
    text, size = part.get("text"), part.get("size")
    if isinstance(part.get("params"), list) and not text:
        rows = [row for row in part["params"] if isinstance(row, dict)]
        text = urlencode([(str(row.get("name")), str(row.get("value") or "")) for row in rows])
    size = size if isinstance(size, int) and size >= 0 else len(text) if isinstance(text, str) else 0
    if not isinstance(text, str):
        return Body(size, left_out="not in the file" if size else None)
    if part.get("encoding") == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8")
        except (binascii.Error, ValueError):
            return Body(size, left_out="binary")
    return Body(size, text[:_MAX_BODY_CHARS], cut=len(text) > _MAX_BODY_CHARS)


def _har_message(part: Any, body: str) -> Message:
    part = part if isinstance(part, dict) else {}
    headers, content = _headers(part.get("headers")), part.get(body)
    kind = content.get("mimeType") if isinstance(content, dict) else None
    if kind and not any(name.lower() == "content-type" for name, _ in headers):
        headers.append(("Content-Type", str(kind)))
    return Message(headers, _har_body(content))


def _har(entry: Any, reference: str) -> Exchange:
    request, response = entry["request"], entry.get("response")
    url, host = _split(request["url"])
    status = response.get("status") if isinstance(response, dict) else None
    try:
        moment = datetime.fromisoformat(str(entry.get("startedDateTime")).replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError, OSError):
        moment = 0.0
    messages = entry.get("_webSocketMessages")
    websocket = None
    if isinstance(messages, list):
        rows = [row for row in messages if isinstance(row, dict)]
        texts = [
            {"from": "phone" if r.get("type") in ("send", "request") else "server", "text": str(r.get("data") or "")}
            for r in rows[:200]
        ]
        websocket = {"count": len(rows), "messages": texts}
    return Exchange(
        reference=reference,
        time=moment,
        method=str(request.get("method") or "").upper()[:20],
        url=url,
        host=host,
        request=_har_message(request, "postData"),
        # Browsers write 0 for a request without an answer.
        status=status if isinstance(status, int) and status > 0 else None,
        response=_har_message(response, "content"),
        is_own=False,
        ms=round(_number(entry.get("time"))),
        http=str(request["httpVersion"]) if request.get("httpVersion") else None,
        websocket=websocket,
    )


def is_own_format(path: Path) -> bool:
    with path.open("rb") as stream:
        first = stream.readline(4096)
    try:
        row = json.loads(first)
    except (ValueError, RecursionError):
        return False
    return isinstance(row, dict) and row.get("format") == FORMAT


def har_entries(path: Path) -> list[Any]:
    """Raises an error that says what is wrong when the file is no HAR file."""
    if path.stat().st_size > MAX_HAR_BYTES:
        raise PhoneError("file_too_large", f"The limit for a HAR file is {MAX_HAR_BYTES >> 20} MB.")
    try:
        entries = json.loads(path.read_bytes())["log"]["entries"]
    except (ValueError, KeyError, TypeError, RecursionError):
        entries = None
    if not isinstance(entries, list):
        raise PhoneError(
            "not_traffic",
            "The file is neither a HAR file nor a recording of this server.",
            hint="A mitmproxy file can be converted with: mitmdump -nr FILE --set hardump=traffic.har",
        )
    return entries


def read(path: Path, number: int) -> Iterator[Exchange | Notice]:
    """Everything in one file, in its order. References are `<number of the file>:<number of the request>`."""
    count = 0
    if not is_own_format(path):
        for entry in har_entries(path):
            count += 1
            try:
                yield _har(entry, f"{number:04d}:{count}")
            except (ValueError, KeyError, TypeError, AttributeError):
                yield Notice("damaged")
        return
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            # The last line of a recording that still goes on can be half written.
            try:
                row = json.loads(line)
                kind = row.get("type")
                if kind == "flow":
                    count += 1
                    yield _own(row, f"{number:04d}:{count}")
                elif kind in ("refused", "silent", "other", "full"):
                    yield Notice(kind, str(row.get("host") or "").rstrip(".").lower(), str(row.get("by") or ""))
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                yield Notice("damaged")
