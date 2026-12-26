from __future__ import annotations

import posixpath
import re

from .errors import PhoneError

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ALIASES = ("/var", "/etc", "/tmp")  # noqa: S108
_DENIED_FOLDERS = frozenset({"keychains", "keybags"})
_DENIED_FILE_PREFIX = "keychain-2"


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
