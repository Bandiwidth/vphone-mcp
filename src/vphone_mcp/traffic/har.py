"""Writes recorded traffic as a HAR 1.2 file, with everything in it. Only for the tool that the user turns on."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from .. import __version__
from .store import Body, Exchange, Header, Message

WARNING = (
    "This file holds passwords, tokens, cookies and personal data as they were sent. Do not open, print, share or "
    "upload it. Tell the user where it is, and to delete it when it is not needed any more."
)


def _pairs(rows: Iterable[Header]) -> list[dict[str, str]]:
    return [{"name": name, "value": value} for name, value in rows]


def _cookies(message: Message, header: str) -> list[dict[str, str]]:
    lines = message.values(header)
    parts = [part for line in lines for part in (line.split(";") if header == "cookie" else [line.split(";")[0]])]
    return _pairs((n.strip(), v.strip()) for n, sign, v in (part.partition("=") for part in parts) if sign)


def _missing(body: Body) -> dict[str, str]:
    if body.text is None:
        return {"comment": f"Not recorded: {body.left_out}"} if body.left_out else {}
    return {"comment": "The end is missing, because it was too long to record."} if body.cut else {}


def _moment(value: float) -> str:
    try:
        moment = datetime.fromtimestamp(value, timezone.utc)
    except (ValueError, OverflowError, OSError):
        moment = datetime.fromtimestamp(0, timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def entry(exchange: Exchange) -> dict[str, Any]:
    sent, answer, version = exchange.request, exchange.response, str(exchange.http or "unknown")
    duration = exchange.ms if isinstance(exchange.ms, (int, float)) else 0
    request: dict[str, Any] = {
        "method": exchange.method,
        "url": exchange.url.geturl(),
        "httpVersion": version,
        "cookies": _cookies(sent, "cookie"),
        "headers": _pairs(sent.headers),
        "queryString": _pairs(parse_qsl(exchange.url.query, keep_blank_values=True)),
        "headersSize": -1,
        "bodySize": sent.body.size,
    }
    if sent.body.size or sent.body.text:
        body = {"mimeType": sent.value("content-type"), "text": sent.body.text or ""}
        request["postData"] = body | _missing(sent.body)
    content = {"size": answer.body.size, "mimeType": answer.value("content-type"), "text": answer.body.text or ""}
    row: dict[str, Any] = {
        "startedDateTime": _moment(exchange.time),
        "time": duration,
        "request": request,
        "response": {
            # Browsers write 0 for a request without an answer.
            "status": exchange.status or 0,
            "statusText": "",
            "httpVersion": version,
            "cookies": _cookies(answer, "set-cookie"),
            "headers": _pairs(answer.headers),
            "content": content | _missing(answer.body),
            "redirectURL": answer.value("location"),
            "headersSize": -1,
            "bodySize": answer.body.size,
        },
        "cache": {},
        "timings": {"send": 0, "wait": duration, "receive": 0},
        "comment": f"vphone-mcp request {exchange.reference}",
    }
    messages = (exchange.websocket or {}).get("messages")
    if isinstance(messages, list):
        row["_webSocketMessages"] = [
            {"type": "send" if m.get("from") == "phone" else "receive", "data": str(m.get("text") or "")}
            for m in messages
            if isinstance(m, dict)
        ]
    return row


def write(path: Path, exchanges: Iterable[Exchange]) -> int:
    """One entry after the other, so that a long recording does not have to fit in memory. Returns how many."""
    head = {"version": "1.2", "creator": {"name": "vphone-mcp", "version": __version__}, "comment": WARNING}
    count = 0
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", errors="replace", newline="\n") as stream:
        stream.write('{"log":' + json.dumps(head)[:-1] + ', "entries": [')
        for exchange in exchanges:
            stream.write((",\n" if count else "\n") + json.dumps(entry(exchange), ensure_ascii=False))
            count += 1
        stream.write("\n]}}\n")
    return count
