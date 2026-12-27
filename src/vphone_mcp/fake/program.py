"""Invented files in the forms iOS uses: a program that cannot run, a cookie file and a signing profile."""

from __future__ import annotations

import plistlib
import struct
from datetime import datetime
from typing import Any

_APPLE_EPOCH = 978_307_200


def make_program(
    texts: list[str] | None = None,
    names: list[str] | None = None,
    libraries: list[str] | None = None,
    *,
    encrypted: bool = False,
    fat: bool = False,
) -> bytes:
    """A 64-bit program with a header, one part with text and a table of names. There is no code in it."""
    text = b"\0".join(t.encode() for t in texts or ["Hello from Demo Notes"]) + b"\0"
    table = b"\0" + b"".join(n.encode() + b"\0" for n in names or [])
    start = 4096
    if encrypted:
        text = bytes(byte ^ 0xA5 for byte in text)

    commands = [
        struct.pack("<II16sQQQQIIII", 0x19, 152, b"__TEXT", 0, 0, 0, start + len(text), 5, 5, 1, 0)
        + struct.pack("<16s16sQQIIIIIIII", b"__cstring", b"__TEXT", 0, len(text), start, 0, 0, 0, 2, 0, 0, 0),
        struct.pack("<IIIIII", 0x02, 24, start, 0, start + len(text), len(table)),
        struct.pack("<IIIIII", 0x32, 24, 2, 14 << 16, 27 << 16, 0),
        struct.pack("<IIIIII", 0x2C, 24, start, len(text), int(encrypted), 0),
    ]
    for name in libraries or ["/usr/lib/libSystem.B.dylib"]:
        data = name.encode() + b"\0"
        data += b"\0" * (-len(data) % 8)
        commands.append(struct.pack("<IIIIII", 0x0C, 24 + len(data), 24, 0, 0, 0) + data)
    body = b"".join(commands)
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, len(commands), len(body), 0x200085, 0)
    program = (header + body).ljust(start, b"\0") + text + table
    if not fat:
        return program
    head = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, 4096, len(program), 12)
    return head.ljust(4096, b"\0") + program


def make_cookies(rows: list[dict[str, Any]]) -> bytes:
    """Each row has site, name, value and expires, and may have secure and http_only."""
    cookies = []
    for row in rows:
        texts = [row["site"], row["name"], row.get("path", "/"), row["value"]]
        offsets, position = [], 56
        for text in texts:
            offsets.append(position)
            position += len(text.encode()) + 1
        flags = bool(row.get("secure")) | bool(row.get("http_only")) << 2
        head = struct.pack("<8I8xdd", position, 0, flags, 0, *offsets, row["expires"] - _APPLE_EPOCH, 0.0)
        cookies.append(head + b"".join(text.encode() + b"\0" for text in texts))
    start, places = 12 + 4 * len(cookies), []
    for cookie in cookies:
        places.append(start)
        start += len(cookie)
    page = b"\0\0\1\0" + struct.pack(f"<I{len(places)}I", len(places), *places) + b"\0\0\0\0" + b"".join(cookies)
    return b"cook" + struct.pack(">II", 1, len(page)) + page + b"\0" * 8


def make_profile(**values: Any) -> bytes:
    """The property list of a signing profile between bytes that stand for the signature."""
    profile = {
        "Name": "Demo Development",
        "TeamName": "Demo Team",
        "ExpirationDate": datetime(2030, 1, 1),
        "ProvisionedDevices": ["00000000-FAKE-DEVICE"],
        "Entitlements": {"application-identifier": "DEMO.*", "get-task-allow": True},
    } | values
    return b"0\x82\x10\x00" + plistlib.dumps(profile) + b"\0signature"
