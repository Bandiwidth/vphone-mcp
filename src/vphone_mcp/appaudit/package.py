"""What an app's package says besides its settings: the signing profile, and files that do not belong in a release."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import Any

from ..documents import read_plist
from ..errors import PhoneError
from .checks import Hit, is_on, quote

PROFILE = "embedded.mobileprovision"
# Searched for by name when files are collected.
LEFTOVERS = (".p12", ".pfx", ".dylib", ".map", ".dSYM", ".sh", ".swift", ".xctest", ".git", ".bak", ".orig")
_MAX_PROFILE = 4 << 20
_KEY_FILE = re.compile(r"\.(?:p12|pfx)$", re.IGNORECASE)
_LEFTOVER = re.compile(
    r"\.(?:map|sh|swift|bak|orig)$|\.dSYM(?:/|$)|(?:^|/)\.git(?:/|ignore$|attributes$|modules$|$)|\.dylib$",
    re.IGNORECASE,
)
_TEST_TOOL = re.compile(
    r"^(?:lib)?(?:XCTest\w*|XCTAutomationSupport|XCUIAutomation|XCUnit|_?Testing|EarlGrey\w*|KIF|FLEX|RevealServer|"
    r"FridaGadget|frida-gadget|LookinServer|DoraemonKit|SnapshotTesting)(?:\.framework|\.dylib|$)",
    re.IGNORECASE,
)
_JAILBREAK_SCHEMES = frozenset("cydia sileo zbra zebra undecimus filza activator installer apt-repo".split())


def read_profile(data: bytes) -> dict[str, Any]:
    """The property list in a signing profile. The signature around it is not checked."""
    start, end = data.find(b"<?xml"), data.rfind(b"</plist>")
    value = read_plist(data[start : end + 8]) if 0 <= start < end and len(data) <= _MAX_PROFILE else None
    if not isinstance(value, dict):
        raise PhoneError("damaged", "is not a readable signing profile")
    return value


def _moment(value: Any) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if isinstance(value, datetime) else None


def profile_facts(profile: dict[str, Any]) -> dict[str, Any]:
    rights = profile.get("Entitlements")
    devices = profile.get("ProvisionedDevices")
    expires = _moment(profile.get("ExpirationDate"))
    count = len(devices) if isinstance(devices, list) else 0
    if is_on(profile.get("ProvisionsAllDevices")):
        kind = "enterprise"
    elif is_on(rights.get("get-task-allow")) if isinstance(rights, dict) else False:
        kind = "development"
    else:
        kind = "ad hoc" if count else "app store"
    return {
        "kind": kind,
        "name": quote(profile.get("Name") or ""),
        "team": quote(profile.get("TeamName") or ""),
        "expires": expires.date().isoformat() if expires else None,
        # The devices themselves are not shown: their IDs belong to people.
        "devices": count,
        "rights": sorted(quote(name) for name in rights)[:100] if isinstance(rights, dict) else [],
    }


def check_profile(profile: dict[str, Any], now: datetime | None = None) -> Iterator[Hit]:
    facts = profile_facts(profile)
    if facts["kind"] in ("development", "ad hoc", "enterprise"):
        yield "APP-NOT-STORE-BUILD", "kind of profile", facts["kind"]
    expires = _moment(profile.get("ExpirationDate"))
    if expires and expires < (now or datetime.now(timezone.utc)):
        yield "APP-PROFILE-EXPIRED", "ExpirationDate", str(facts["expires"])
    rights = profile.get("Entitlements")
    app_id = str(rights.get("application-identifier") or "") if isinstance(rights, dict) else ""
    if app_id.endswith("*"):
        yield "APP-PROFILE-WILDCARD", "application-identifier", quote(app_id)


def check_names(names: Iterable[str]) -> Iterator[Hit]:
    """Files by their names, each below the app's folder. What is in them is not looked at."""
    seen = set()
    for name in names:
        parts = name.split("/")
        tool = next((part for part in parts if _TEST_TOOL.match(part) or part.lower().endswith(".xctest")), None)
        if tool:
            if tool not in seen:
                yield "APP-TEST-TOOL", "files of the app", quote(tool)
            seen.add(tool)
        elif _KEY_FILE.search(name):
            yield "APP-KEY-FILE", "files of the app", quote(name)
        elif _LEFTOVER.search(name) and not (name.endswith(".dylib") and "Frameworks" in parts):
            yield "APP-LEFTOVER-FILE", "files of the app", quote(name)


def check_loaded(libraries: Iterable[str]) -> Iterator[Hit]:
    """Test tools that the program loads when it starts."""
    for library in libraries:
        name = next((part for part in library.split("/") if _TEST_TOOL.match(part)), None)
        if name:
            yield "APP-TEST-TOOL", "loaded by the program", quote(posixpath.basename(library))


def check_asked_schemes(info: dict[str, Any]) -> Iterator[Hit]:
    """Apps ask iOS whether a jailbreak's app store is there, and have to list its scheme for that."""
    schemes = info.get("LSApplicationQueriesSchemes")
    rows = schemes if isinstance(schemes, list) else []
    if found := sorted({str(name).lower() for name in rows} & _JAILBREAK_SCHEMES):
        yield "APP-JAILBREAK-CHECK", "LSApplicationQueriesSchemes", ", ".join(found)
