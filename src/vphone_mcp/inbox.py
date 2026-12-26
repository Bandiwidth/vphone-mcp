"""Files the user has set aside for a phone. Uploads and installs can use nothing else on this computer."""

from __future__ import annotations

import plistlib
import re
import zipfile
from pathlib import Path, PureWindowsPath
from typing import Any
from xml.parsers.expat import ExpatError

from .errors import PhoneError

MAX_UPLOAD_BYTES = 4 << 30
_MAX_INFO_BYTES = 4 << 20
_BUNDLE_ID = re.compile(r"[A-Za-z0-9.-]{1,255}")
_INFO = re.compile(r"Payload/[^/]+\.app/Info\.plist")
_UNSAFE = re.compile(r'[\x00-\x1f\x7f:*?"<>|]')


def check_bundle_id(bundle_id: str) -> str:
    if not _BUNDLE_ID.fullmatch(bundle_id):
        raise PhoneError("invalid_bundle_id", "A bundle ID has only letters, digits, dots and hyphens.")
    return bundle_id


class Inbox:
    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def file(self, name: str) -> Path:
        # Checked as text first: resolving a network path would already contact another computer.
        parts = PureWindowsPath(name).parts
        if not name or name[0] in "/\\" or _UNSAFE.search(name) or ".." in parts:
            raise PhoneError("invalid_file", "Give a file name or relative path inside the inbox folder.")
        try:
            path = (self.folder / name).resolve(strict=True)
            inside = path.is_relative_to(self.folder.resolve(strict=True)) and path.is_file()
            size = path.stat().st_size
        except OSError:
            inside, size = False, 0
        if not inside:
            raise PhoneError(
                "file_not_in_inbox",
                f"There is no such file in the inbox folder, {self.folder}.",
                hint="Ask the user to put the file there. Other folders on this computer are off limits.",
            )
        if size > MAX_UPLOAD_BYTES:
            raise PhoneError("file_too_large", f"The file is {size} bytes and the limit is {MAX_UPLOAD_BYTES}.")
        return path


def inspect_app(path: Path) -> dict[str, Any]:
    """Name, bundle ID and version of an IPA, read from its Info.plist without unpacking it."""
    if path.suffix.lower() not in (".ipa", ".tipa"):
        raise PhoneError("not_an_app", "Only .ipa and .tipa files can be installed.")
    try:
        with zipfile.ZipFile(path) as archive:
            found = [entry for entry in archive.infolist() if _INFO.fullmatch(entry.filename)]
            if len(found) != 1 or found[0].file_size > _MAX_INFO_BYTES:
                raise ValueError
            with archive.open(found[0]) as stream:
                info = plistlib.loads(stream.read(_MAX_INFO_BYTES))
        bundle_id = info["CFBundleIdentifier"]
        if not isinstance(bundle_id, str) or not _BUNDLE_ID.fullmatch(bundle_id):
            raise ValueError
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        OverflowError,
        RecursionError,
        NotImplementedError,
        RuntimeError,
        EOFError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        ExpatError,
    ):
        raise PhoneError("not_an_app", "The file is not an app archive with one readable Info.plist.") from None
    if bundle_id.lower().startswith("com.apple."):
        raise PhoneError("system_app", "This server does not install over Apple's own apps.")
    name = info.get("CFBundleDisplayName") or info.get("CFBundleName")
    version = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")
    return {"bundle_id": bundle_id, "name": str(name or "")[:200], "version": str(version or "")[:100]}
