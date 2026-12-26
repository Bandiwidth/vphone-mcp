from __future__ import annotations

import posixpath
import re

from .errors import PhoneError

# Where vphone-windows puts apps before it installs them.
UPLOAD_FOLDER = "/private/var/root/Library/Caches"

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ALIASES = ("/var", "/etc", "/tmp")  # noqa: S108
_DENIED_FOLDERS = frozenset({"keychains", "keybags"})
_DENIED_FILE_PREFIX = "keychain-2"
_WRITABLE = ("/private/var/mobile/", "/private/var/tmp/", "/private/tmp/")  # noqa: S108
_OWN_UPLOAD = re.compile(re.escape(UPLOAD_FOLDER) + r"/vphone-mcp-[0-9a-f]{12}\.ipa")


def check_guest_path(path: str) -> str:
    """Return the path in one canonical spelling, or refuse it.

    Checked by name only. A symbolic link on the phone can still lead to a denied place, because vphone has no
    call that resolves a file's real path.
    """
    if not path.startswith("/") or len(path) > 1024 or _CONTROL.search(path):
        raise PhoneError("invalid_path", "Give an absolute phone path without control characters.")
    if ".." in path.split("/"):
        raise PhoneError("invalid_path", "The path must not contain '..'.")
    clean = posixpath.normpath("/" + path.lstrip("/"))
    for alias in _ALIASES:
        if clean == alias or clean.startswith(alias + "/"):
            clean = "/private" + clean
    parts = [part.casefold() for part in clean.split("/")]
    if _DENIED_FOLDERS.intersection(parts) or any(part.startswith(_DENIED_FILE_PREFIX) for part in parts):
        raise PhoneError("path_denied", "Keychain and keybag files are off limits for this server.")
    return clean


def check_writable_path(path: str, *, own_uploads: bool = False) -> str:
    """Like `check_guest_path`, and only below the user's own folders. The phone's agent is root and allows all."""
    clean = check_guest_path(path)
    if not clean.startswith(_WRITABLE) and not (own_uploads and _OWN_UPLOAD.fullmatch(clean)):
        raise PhoneError(
            "path_not_writable",
            "This server changes files only below /var/mobile, /var/tmp and /tmp on the phone.",
        )
    return clean
