"""Reads the kinds of text files that apps use."""

from __future__ import annotations

import json
import plistlib
import re
from typing import Any
from xml.parsers.expat import ExpatError

_MAX_JSON_DEPTH = 128
_JSON_STRUCTURE = re.compile(r'\\[\s\S]|["{}\[\]]')


def _json_depth_ok(text: str) -> bool:
    """Limit nested containers before the platform's JSON decoder allocates them."""
    depth = 0
    quoted = False
    for match in _JSON_STRUCTURE.finditer(text):
        symbol = match[0]
        if symbol == '"':
            quoted = not quoted
        elif not quoted and symbol in ("[", "{"):
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                return False
        elif not quoted and symbol in ("]", "}"):
            if depth == 0:
                return False
            depth -= 1
    return True


def read_plist(data: bytes) -> Any:
    """The value in a property list, or None when it is damaged."""
    try:
        return plistlib.loads(data)
    except (
        ValueError,
        ExpatError,
        OverflowError,
        RecursionError,
        AttributeError,
        TypeError,
        IndexError,
    ):
        return None


def read_document(data: bytes, *, structured: bool = True) -> tuple[str, Any]:
    """The kind of a file (plist, json, text or binary) and its value, text, or None."""
    if structured and (data.startswith(b"bplist00") or b"<plist" in data[:2048]):
        value = read_plist(data)
        if value is not None:
            return "plist", value
    if b"\0" in data:
        return "binary", None
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "binary", None
    if structured and text.lstrip()[:1] in ("{", "[") and _json_depth_ok(text):
        try:
            return "json", json.loads(text)
        except (ValueError, RecursionError):
            pass
    return "text", text
