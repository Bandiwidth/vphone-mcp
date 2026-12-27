"""Chooses the files of an app that the checks can use. An app can plant links, so each file's way is checked."""

from __future__ import annotations

import posixpath
from collections.abc import Iterator
from typing import Any

from ..errors import PhoneError
from ..guest_path import check_guest_path
from ..phone import Phone
from . import package
from .stored import COOKIE_FILE

DATABASES = (".sqlite", ".sqlite3", ".db", ".store")
MAX_FILES = 150
MAX_TOTAL_BYTES = 200 << 20
MAX_FILE_BYTES = 16 << 20
MAX_DATABASE_FILE_BYTES = 64 << 20
# The app's own program comes on top of the total.
MAX_PROGRAM_BYTES = 200 << 20
MAX_GROUPS = 10

# Small pages: vphone can lose replies of more than about 8 KB.
_PAGE = 50
_MAX_FOLDER_PAGES = 40
_MAX_FIND_PAGES = 10
_FIND_LIMIT = 500
_BUNDLE_PATTERNS = (
    ".xcprivacy",
    ".plist",
    ".js",
    ".env",
    ".pem",
    ".key",
    ".config",
    ".lock",
    ".xml",
    ".yaml",
    ".yml",
    ".txt",
)
_DATA_PATTERNS = (COOKIE_FILE, "Preferences/", ".sqlite", ".db", ".store", ".json", ".plist", ".xml", ".txt", ".log")
_TEXT = (
    ".plist .xcprivacy .json .js .jsbundle .env .pem .key .config .conf .lock .xml .yaml .yml .txt .log .html".split()
)
_SHARED = "/private/var/mobile/Containers/Shared/AppGroup/"
_MAX_NAMES = 3000
_BORING = (".storyboardc/", ".nib/", ".lproj/", "/_CodeSignature/", "/SC_Info/", "/node_modules/")


def is_database(path: str) -> bool:
    return path.casefold().endswith(DATABASES)


def app_folders(info: dict[str, Any]) -> tuple[str | None, str | None, list[str]]:
    """The app's program and data folders, if they are where iOS keeps them."""
    folders: list[str | None] = []
    notes = []
    for name, fits in (
        ("bundle_path", lambda path: path.endswith(".app")),
        ("data_path", lambda path: path.startswith("/private/var/mobile/Containers/Data/")),
    ):
        try:
            path = check_guest_path(str(info.get(name) or ""))
        except PhoneError:
            path = ""
        folders.append(path if path and fits(path) else None)
        if folders[-1] is None:
            notes.append(f"The phone gave no usable {name}, so nothing was taken from there.")
    return folders[0], folders[1], notes


def shared_folders(info: dict[str, Any]) -> tuple[list[dict[str, str]], list[str]]:
    """The folders the app shares with others of its group, if they are where iOS keeps them."""
    groups = info.get("group_containers")
    found: list[dict[str, str]] = []
    notes = []
    for name, value in sorted(groups.items()) if isinstance(groups, dict) else ():
        try:
            path = check_guest_path(str(value or ""))
        except PhoneError:
            path = ""
        if not path.startswith(_SHARED) or len(path) == len(_SHARED):
            notes.append("The phone gave no usable path for a shared folder, so nothing was taken from there.")
        elif len(found) >= MAX_GROUPS:
            notes.append(f"The app shares more than {MAX_GROUPS} folders. The others were left out.")
            break
        else:
            found.append({"group": name[:200], "path": path})
    return found, notes


def program_path(walker: Walker, bundle: str, info: dict[str, Any]) -> str | None:
    """The app's own program, by the name the phone gives, or that of the app's folder."""
    names = (posixpath.basename(str(info.get("executable") or "")), posixpath.basename(bundle).removesuffix(".app"))
    entries = walker.entries(bundle) or {}
    name = next((name for name in names if name and (entries.get(name) or {}).get("type") == "file"), None)
    try:
        return check_guest_path(f"{bundle}/{name}") if name else None
    except PhoneError:
        return None


def names_inside(walker: Walker, bundle: str) -> tuple[list[str], list[str]]:
    """Names in the app that the checks look at without opening the files, and notes about what is missing."""
    names: dict[str, None] = {}
    notes = []
    for folder in ("", "Frameworks", "PlugIns"):
        top = (walker.entries(bundle) or {}).get(folder) if folder else {"type": "dir"}
        if top and top.get("type") == "dir":
            for name in walker.entries(f"{bundle}/{folder}".rstrip("/")) or ():
                names[f"{folder}/{name}".lstrip("/")] = None
    for pattern in package.LEFTOVERS:
        found, more = walker.find(bundle, pattern)
        names |= dict.fromkeys(path[len(bundle) + 1 :] for path in found)
        if more:
            notes.append(f"The app's program folder has more '{pattern}' files than the phone lists.")
    return list(names)[:_MAX_NAMES], notes


class Walker:
    """Lists folders on the phone and remembers them."""

    def __init__(self, phone: Phone, roots: list[str]) -> None:
        self.phone, self.roots = phone, roots
        self.program: str | None = None
        self._folders: dict[str, dict[str, dict[str, Any]] | None] = {}

    def entries(self, folder: str) -> dict[str, dict[str, Any]] | None:
        """What is in a folder, by name. None if it is gone or too long to list completely."""
        if folder not in self._folders:
            self._folders[folder] = self._list(folder)
        return self._folders[folder]

    def _list(self, folder: str) -> dict[str, dict[str, Any]] | None:
        rows: dict[str, dict[str, Any]] = {}
        cursor = None
        for _ in range(_MAX_FOLDER_PAGES):
            try:
                page = self.phone.call("files.list", {"path": folder, "limit": _PAGE, "cursor": cursor})
            except PhoneError as error:
                if error.code == "phone_not_found":
                    return None
                raise
            entries = page.get("entries")
            for row in entries if isinstance(entries, list) else ():
                if isinstance(row, dict) and isinstance(row.get("name"), str):
                    rows[row["name"]] = row
            cursor = page.get("next_cursor")
            if not cursor:
                return None if page.get("truncated") else rows
        return None

    def _is_real_folder(self, folder: str) -> bool:
        if folder in self.roots:
            return True
        parent, name = posixpath.split(folder)
        if not any(folder.startswith(root + "/") for root in self.roots) or not self._is_real_folder(parent):
            return False
        return ((self.entries(parent) or {}).get(name) or {}).get("type") == "dir"

    def file_size(self, path: str) -> int | str:
        """The size of an ordinary file, or why it is not taken."""
        parent, name = posixpath.split(path)
        if not self._is_real_folder(parent):
            return "its folder is a link, or could not be checked"
        entries = self.entries(parent)
        if entries is None:
            return "its folder is too long to check, or gone"
        row = entries.get(name)
        if row is None:
            return "gone"
        if row.get("type") != "file":
            return "a link or not an ordinary file"
        size = row.get("size")
        return size if isinstance(size, int) and not isinstance(size, bool) else "the phone gave no size"

    def find(self, root: str, pattern: str) -> tuple[list[str], bool]:
        """Paths below a folder, and whether there are more than the phone tells."""
        found: list[str] = []
        cursor = None
        for _ in range(_MAX_FIND_PAGES):
            page = self.phone.call(
                "files.find", {"root": root, "pattern": pattern, "limit": _PAGE, "cursor": cursor}, timeout=120
            )
            matches = page.get("matches")
            rows = matches if isinstance(matches, list) else []
            found += [row for row in rows if isinstance(row, str) and row.startswith(root + "/")]
            cursor = page.get("next_cursor")
            if not cursor:
                return found, bool(page.get("truncated")) or len(found) >= _FIND_LIMIT
        return found, True


def _priority(path: str, bundle: str | None, stores: list[str]) -> int | None:
    """Lower comes first. None: not useful for any check."""
    name = posixpath.basename(path)
    lower = name.casefold()
    if any(part in path for part in _BORING):
        return None
    if bundle and path.startswith(bundle + "/"):
        inside = path[len(bundle) + 1 :]
        if inside in ("Info.plist", "PrivacyInfo.xcprivacy"):
            return 0
        if lower.endswith(".xcprivacy") or inside == package.PROFILE:
            return 1
        if name == "Info.plist":
            return 1 if inside.startswith(("Frameworks/", "PlugIns/")) and inside.count("/") == 2 else None
        if name in ("Podfile.lock", "package.json"):
            return 1
        if lower.startswith(".env") or lower.endswith((".env", ".pem", ".key", ".config")):
            return 2
        if any(word in lower for word in ("config", "secret", "service", "setting", "key", "amplify", "aws")):
            return 3 if lower.endswith(tuple(_TEXT)) else None
        return 6 if lower.endswith(tuple(_TEXT)) else None
    if any(path.startswith(store + "/") for store in stores):
        if lower.endswith(COOKIE_FILE):
            return 4
        if "/Library/Preferences/" in path:
            return 4 if lower.endswith(".plist") else None
        if is_database(path):
            return 5
        return 7 if lower.endswith(tuple(_TEXT)) else None
    return None


def limit_of(walker: Walker, path: str) -> int:
    if path == walker.program:
        return MAX_PROGRAM_BYTES
    return MAX_DATABASE_FILE_BYTES if is_database(path) else MAX_FILE_BYTES


def candidates(walker: Walker, bundle: str | None, stores: list[str]) -> tuple[list[str], list[str]]:
    """Files worth saving, the most useful first, and notes about what the search may have missed."""
    paths: dict[str, int] = {}
    notes: list[str] = []

    def add(path: str) -> None:
        rank = 1 if path == walker.program else _priority(path, bundle, stores)
        if rank is not None:
            try:
                path.encode()
                paths.setdefault(check_guest_path(path), rank)
            except (PhoneError, UnicodeEncodeError):
                return

    if bundle:
        # The search stops at 500 matches, so the most important files do not depend on it.
        for name in walker.entries(bundle) or ():
            add(f"{bundle}/{name}")
        for group in ("Frameworks", "PlugIns"):
            top = (walker.entries(bundle) or {}).get(group)
            if top and top.get("type") == "dir":
                for name in walker.entries(f"{bundle}/{group}") or ():
                    if name.endswith((".framework", ".appex")):
                        add(f"{bundle}/{group}/{name}/Info.plist")
    for root, patterns in ((bundle, _BUNDLE_PATTERNS), *((store, _DATA_PATTERNS) for store in stores)):
        for pattern in patterns if root else ():
            found, more = walker.find(root, pattern)
            if more:
                place = "program" if root == bundle else "shared" if root.startswith(_SHARED) else "data"
                notes.append(f"The app's {place} folder has more '{pattern}' files than the phone lists.")
            for path in found:
                add(path)
    return sorted(paths, key=lambda path: (paths[path], path)), notes


def chosen(walker: Walker, paths: list[str], skipped: list[dict[str, str]]) -> Iterator[tuple[str, int]]:
    """The files to save, within the limits. What is left out is noted in `skipped`."""
    count = total = 0
    for path in paths:
        size = walker.file_size(path)
        reason = size if isinstance(size, str) else None
        if isinstance(size, int):
            limit = limit_of(walker, path)
            if size > limit:
                reason = f"larger than {limit >> 20} MB"
            elif path == walker.program:
                size = 0
            elif count >= MAX_FILES:
                reason = f"more than {MAX_FILES} files"
            elif total + size > MAX_TOTAL_BYTES:
                reason = f"more than {MAX_TOTAL_BYTES >> 20} MB in all"
        if reason:
            skipped.append({"path": path, "reason": reason})
            continue
        count += 1
        total += size
        yield path, size
