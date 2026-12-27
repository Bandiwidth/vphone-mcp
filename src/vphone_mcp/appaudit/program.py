"""Reads an app's program without running it: how it was built, what it loads, and the text in it.

A program comes from an app, so every number in it can be a lie. Each position is checked against the file's size
before it is used, and there is a limit on everything that is counted.
"""

from __future__ import annotations

import bisect
import mmap
import re
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import PhoneError
from ..redact import redact_text
from . import checks
from .checks import Hit, quote

_FAT, _FAT_64, _MACHO_64 = 0xCAFEBABE, 0xCAFEBABF, 0xFEEDFACF
_ARM64 = 0x0100000C
_MAX_SLICES = 16
_MAX_COMMANDS = 5000
_MAX_SECTIONS = 2000
_MAX_NAMES = 500
# A long value without a word in it, such as a key that stands there without its name.
_RANDOM = re.compile(
    r"(?=[^\d]*\d)(?=[^A-Za-z]*[A-Za-z])(?:[0-9a-f]{32,}|(?=[^A-Z]*[A-Z])(?=[^a-z]*[a-z])[A-Za-z0-9+/=]{32,})"
)
_BATCH = 1 << 20
_MAX_TEXT = 64 << 20
_MAX_HITS = 300
_MAX_MARKS = 40

_SEGMENT, _SYMBOLS, _VERSION_MIN, _BUILD = 0x19, 0x02, 0x25, 0x32
_LIBRARIES = frozenset({0x0C, 0x20, 0x80000018, 0x8000001F})
_ENCRYPTION = frozenset({0x21, 0x2C})
_POSITION_INDEPENDENT = 0x200000
# Machine code and tables, where text would only be there by chance.
_NO_TEXT = frozenset(
    "__text __stubs __stub_helper __objc_stubs __auth_stubs __unwind_info __eh_frame __got __auth_got __la_symbol_ptr "
    "__gcc_except_tab __init_offsets".split()
)
_RUN = re.compile(rb"[\x20-\x7e\t]{6,4096}")
_WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,2048}")

_JAILBREAK = re.compile(
    r"/Applications/(?:Cydia|Sileo|Zebra|Filza|SBSettings|WinterBoard|blackra1n|RockApp)\.app|/Library/MobileSubstrate"
    r"|MobileSubstrate|SubstrateLoader|TweakInject|/usr/sbin/sshd|/usr/libexec/(?:sftp-server|cydia)|/etc/apt\b"
    r"|/var/lib/(?:apt|cydia)|/var/jb\b|/private/jailbreak|\b(?:cydia|sileo|zbra|undecimus|filza)://"
    r"|\.installed_unc0ver|\.bootstrapped|\bis_?(?:jail_?broken|device_?rooted)\b|jailbr(?:oken|eak)",
    re.IGNORECASE,
)
_TOOLS = re.compile(r"FridaGadget|frida-(?:server|agent)|re\.frida|gum-js-loop|\bcynject\b|libhooker", re.IGNORECASE)
_PROTECTION = re.compile(
    r"iXGuard|Guardsquare|\bArxan\b|\bPromon\b|obfuscator-llvm|SwiftShield|\bAppdome\b|freeRASP|\bTalsec\b"
    r"|IOSSecuritySuite|DTTJailbreakDetection",
    re.IGNORECASE,
)
_DEVELOPER_PATH = re.compile(r"/Users/[^/\s\"':]{1,64}/([^\s\"':]{1,200})")
_PLAIN_HTTP = re.compile(r"\bhttp://([a-z0-9.-]{3,253})(?::\d{1,5})?(?:/[^\s\"'<>\\]{0,200})?", re.IGNORECASE)
# Names of formats that look like addresses. Nothing is ever sent to them.
_NAMES_ONLY = (
    "w3.org apple.com adobe.com purl.org xmlns.com xmlsoap.org openxmlformats.org microsoft.com json-schema.org "
    "iptc.org cipa.jp apache.org xml.org opengis.net aiim.org"
).split()
# Names of functions and classes, as they stand in the table of names. That table is readable in encrypted programs.
_OLD_HASHES = {
    b"\0_CC_MD5": "MD5",
    b"\0_CC_MD4": "MD4",
    b"\0_CC_MD2": "MD2",
    b"\0_CC_SHA1": "SHA-1",
    b"9CryptoKit8InsecureO3MD5": "MD5",
    b"9CryptoKit8InsecureO4SHA1": "SHA-1",
}
_CALLS = {b"\0_ptrace\0": "ptrace", b"\0_csops\0": "csops", b"\0__dyld_get_image_name\0": "_dyld_get_image_name"}
_OLD_WEB_VIEW = b"\0_OBJC_CLASS_$_UIWebView\0"
_STACK_CHECK = b"\0___stack_chk_fail\0"


def _damaged(why: str) -> PhoneError:
    return PhoneError("damaged", f"The app's program cannot be read: {why}.")


@dataclass
class Image:
    """One architecture of a program. All positions count from the start of the file."""

    start: int
    size: int
    architecture: str
    flags: int = 0
    libraries: list[str] = field(default_factory=list)
    minimum_ios: str | None = None
    sdk: str | None = None
    hidden: tuple[int, int] | None = None
    texts: list[tuple[str, int, int]] = field(default_factory=list)
    names: tuple[int, int] = (0, 0)

    @property
    def is_encrypted(self) -> bool:
        return self.hidden is not None

    def is_hidden(self, position: int, size: int) -> bool:
        return self.hidden is not None and position < self.hidden[1] and position + size > self.hidden[0]


@dataclass
class Text:
    """Many short texts in one, with the place in the file where each stood."""

    text: str
    starts: list[int]
    positions: list[int]

    def position(self, index: int) -> int:
        number = bisect.bisect_right(self.starts, index) - 1
        return self.positions[number] + index - self.starts[number]


@contextmanager
def opened(path: Path) -> Iterator[mmap.mmap]:
    """Mapped, not loaded: a program can be larger than the memory that is free."""
    if path.stat().st_size < 32:
        raise _damaged("it is too short")
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        yield data


def _version(value: int) -> str:
    return f"{value >> 16}.{value >> 8 & 0xFF}" + (f".{value & 0xFF}" if value & 0xFF else "")


def _name(data: bytes) -> str:
    return data.split(b"\0", 1)[0].decode("ascii", "replace")


def _slices(data: mmap.mmap) -> list[tuple[int, int, int]]:
    """Kind of processor, start and size of each program in the file."""
    magic, count = struct.unpack_from(">II", data, 0)
    if magic not in (_FAT, _FAT_64):
        return [(0, 0, len(data))]
    form, width = (">IIIII", 20) if magic == _FAT else (">IIQQII", 32)
    if not 0 < count <= _MAX_SLICES or 8 + count * width > len(data):
        raise _damaged("its list of architectures is wrong")
    found = []
    for number in range(count):
        kind, _, start, size, *_ = struct.unpack_from(form, data, 8 + number * width)
        if start + size > len(data) or size < 32:
            raise _damaged("an architecture lies outside the file")
        found.append((kind, start, size))
    return found


def read(data: mmap.mmap) -> Image:
    slices = _slices(data)
    _, start, size = next((row for row in slices if row[0] == _ARM64), slices[0])
    magic, kind, _, _, count, length, flags = struct.unpack_from("<7I", data, start)
    if magic != _MACHO_64:
        raise _damaged("it is no 64-bit program for iOS")
    if count > _MAX_COMMANDS or 32 + length > size:
        raise _damaged("its header is wrong")
    image = Image(start, size, "arm64" if kind == _ARM64 else f"unknown ({kind:#x})", flags)
    position, end = start + 32, start + 32 + length
    for _ in range(count):
        if position + 8 > end:
            raise _damaged("its header is too short")
        command, width = struct.unpack_from("<II", data, position)
        if width < 8 or position + width > end:
            raise _damaged("a part of its header has a wrong size")
        try:
            _command(image, command, bytes(data[position : position + width]))
        except struct.error:
            raise _damaged("a part of its header is too short") from None
        position += width
    return image


def _command(image: Image, command: int, row: bytes) -> None:
    if command == _SEGMENT:
        for number in range(min(struct.unpack_from("<I", row, 64)[0], _MAX_SECTIONS)):
            head = 72 + number * 80
            name = _name(struct.unpack_from("16s", row, head)[0])
            size, offset = struct.unpack_from("<QI", row, head + 40)
            inside = 0 < offset and 0 < size and offset + size <= image.size
            if inside and name not in _NO_TEXT and len(image.texts) < _MAX_SECTIONS:
                image.texts.append((name, image.start + offset, image.start + offset + size))
    elif command in _LIBRARIES:
        start = struct.unpack_from("<I", row, 8)[0]
        if len(image.libraries) < _MAX_NAMES:
            image.libraries.append(_name(row[start:])[:300])
    elif command in _ENCRYPTION:
        offset, size, kind = struct.unpack_from("<III", row, 8)
        if kind:
            image.hidden = (image.start + offset, image.start + offset + size)
    elif command == _SYMBOLS:
        offset, size = struct.unpack_from("<II", row, 16)
        if offset + size <= image.size:
            image.names = (image.start + offset, image.start + offset + size)
    elif command == _BUILD:
        minimum, sdk = struct.unpack_from("<II", row, 12)
        image.minimum_ios, image.sdk = _version(minimum), _version(sdk)
    elif command == _VERSION_MIN:
        minimum, sdk = struct.unpack_from("<II", row, 8)
        image.minimum_ios, image.sdk = _version(minimum), _version(sdk)


def texts(data: mmap.mmap, image: Image) -> Iterator[Text]:
    """The readable text of a program, in pieces. Encrypted parts are left out: they hold only noise."""
    parts: list[str] = []
    starts: list[int] = []
    positions: list[int] = []
    length = total = 0
    for name, start, end in image.texts:
        if image.is_hidden(start, end - start):
            continue
        wide = name == "__ustring"
        for match in (_WIDE_RUN if wide else _RUN).finditer(data, start, end):
            part = match[0].decode("utf-16-le" if wide else "ascii")
            starts.append(length)
            positions.append(match.start())
            parts.append(part)
            length += len(part) + 1
            if length >= _BATCH:
                total += length
                yield Text("\n".join(parts), starts, positions)
                if total >= _MAX_TEXT:
                    return
                parts, starts, positions, length = [], [], [], 0
    if parts:
        yield Text("\n".join(parts), starts, positions)


def _plain_http(text: str) -> Iterator[tuple[int, str]]:
    for match in _PLAIN_HTTP.finditer(text):
        host = match[1].lower().rstrip(".")
        if "." in host and not any(host == name or host.endswith("." + name) for name in _NAMES_ONLY):
            yield match.start(), match[0]


def _text_hits(piece: Text) -> Iterator[tuple[str, int, str]]:
    text = piece.text
    for rule, index, found in checks.program_hits(text):
        yield rule, index, found
    for index, found in _plain_http(text):
        yield "APP-PLAIN-HTTP-ADDRESS", index, quote(found)
    for match in _DEVELOPER_PATH.finditer(text):
        # The folder's name is that of a person.
        yield "APP-BUILD-PATH", match.start(), quote(f"/Users/NAME/{match[1]}")
    for name in ("allowFileAccessFromFileURLs", "allowUniversalAccessFromFileURLs"):
        if (index := text.find(name)) >= 0:
            yield "WEB-FILE-ACCESS", index, name
    if (index := text.find("setInspectable:")) >= 0:
        yield "WEB-INSPECTABLE", index, "setInspectable:"


def check(path: Path) -> tuple[dict[str, Any], list[Hit]]:
    """What a program says about itself, and hits. What it does when it runs is not known from this."""
    marks: dict[str, list[str]] = {"jailbreak_marks": [], "analysis_tool_marks": [], "protection_marks": []}
    hits: list[Hit] = []
    with opened(path) as data:
        image = read(data)

        def has(name: bytes) -> bool:
            return data.find(name, *image.names) >= 0

        def note(kind: str, value: str) -> None:
            if value not in marks[kind] and len(marks[kind]) < _MAX_MARKS:
                marks[kind].append(value)

        for name in dict.fromkeys(label for key, label in _OLD_HASHES.items() if has(key)):
            hits.append(("CRYPTO-OLD-HASH", "names the program uses", name))
        if has(_OLD_WEB_VIEW):
            hits.append(("WEB-OLD-VIEW", "names the program uses", "UIWebView"))
        for piece in texts(data, image):
            for rule, index, found in _text_hits(piece):
                if len(hits) < _MAX_HITS:
                    hits.append((rule, f"program, position {piece.position(index):#x}", found))
            for kind, pattern in (
                ("jailbreak_marks", _JAILBREAK),
                ("analysis_tool_marks", _TOOLS),
                ("protection_marks", _PROTECTION),
            ):
                for match in pattern.finditer(piece.text):
                    note(kind, match[0])
        facts: dict[str, Any] = {
            "state": "encrypted" if image.is_encrypted else "readable",
            "architecture": image.architecture,
            "minimum_ios": image.minimum_ios,
            "sdk": image.sdk,
            "position_independent": bool(image.flags & _POSITION_INDEPENDENT),
            "stack_check": has(_STACK_CHECK),
            "libraries_loaded": [quote(name) for name in image.libraries][:200],
            "calls_of_interest": [label for key, label in _CALLS.items() if has(key)],
            **marks,
        }
    if facts["jailbreak_marks"]:
        shown = ", ".join(facts["jailbreak_marks"][:8])
        hits.append(("APP-JAILBREAK-CHECK", "text in the program", quote(shown)))
    return facts, hits


def search(path: Path, words: str, offset: int, limit: int) -> tuple[bool, list[dict[str, str]], bool]:
    """Texts of a program that hold these words: whether it is encrypted, one page of them, and whether there are more.

    Secrets are hidden first and the search looks at the rest, so that it cannot be used to guess one.
    """
    wanted, rows, seen = words.casefold(), [], 0
    with opened(path) as data:
        image = read(data)
        for piece in texts(data, image):
            shown = redact_text(piece.text).split("\n")
            if len(shown) != len(piece.positions):
                # A secret went over several texts, such as a key in PEM form. What is gone there stays hidden here.
                left = set(shown)
                alone = [redact_text(text) for text in piece.text.split("\n")]
                shown = [text if text in left else "" for text in alone]
            for text, position in zip(shown, piece.positions, strict=True):
                if not text or _RANDOM.fullmatch(text):
                    continue
                if wanted in text.casefold():
                    seen += 1
                    if seen > offset + limit:
                        return image.is_encrypted, rows, True
                    if seen > offset:
                        rows.append({"position": f"{position:#x}", "text": text[:500]})
    return image.is_encrypted, rows, False
