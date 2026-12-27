"""When iOS lets an app read a keychain item."""

from __future__ import annotations

from typing import Any

# The codes in the keychain's own database, in the words of Apple's kSecAttrAccessible values.
_LOCKS = {
    "ak": "when unlocked",
    "ck": "after first unlock",
    "dk": "always",
    "aku": "when unlocked, this device only",
    "cku": "after first unlock, this device only",
    "dku": "always, this device only",
    "akpu": "when unlocked and a passcode is set, this device only",
}


def lock_of(item: dict[str, Any]) -> str | None:
    """None when the phone does not say, as for items it lists through the app's own view."""
    code = item.get("protection")
    return _LOCKS.get(code, f"unknown ({code[:8]})") if isinstance(code, str) and code else None
