"""Reads the kinds of text files that apps use."""

from __future__ import annotations

import json
import plistlib
from typing import Any
from xml.parsers.expat import ExpatError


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
    if structured and text.lstrip()[:1] in ("{", "["):
        try:
            return "json", json.loads(text)
        except (ValueError, RecursionError):
            pass
    return "text", text
