"""The one seam between the tools and a phone.

Tools talk to `Phone`, and `Phone` talks to a `PhoneDriver`: `socket_driver.py` for vphone on a Mac and
`http_driver.py` for vphone-windows. Another way to reach a phone is a new class like these and a line in
`machines.py`; no tool changes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .errors import PhoneError, not_supported

# How long one ordinary request may take. A phone in an emulator can need over 30 seconds while it starts.
PATIENCE = 90.0

# method -> (params sent, result fields relied on)
MethodUse = Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]]


@dataclass(frozen=True)
class Capture:
    """A screenshot the driver has saved, turned so that it is upright."""

    path: Path
    width: int | None
    height: int | None
    details: dict[str, Any] | None = None


class PhoneDriver(Protocol):
    """Drivers raise `PhoneError` only. They do not retry: `Phone` does that for every driver."""

    kind: str
    # How far this way to reach a phone was tried, in words for the user.
    support: str
    # The vphoned version whose published method list this driver was written against.
    pinned_version: str
    # File ending of the images `screenshot` saves.
    image_suffix: str
    # Methods the driver itself needs for a tool, by tool name.
    tool_methods: Mapping[str, MethodUse]
    # Tools that this way to reach a phone cannot offer, whatever the phone's own methods are.
    lacks: tuple[str, ...]

    def ping(self) -> PhoneError | None:
        """Return when the phone's agent answers, with the problem if it says that something in it is not well."""

    def rpc(self, method: str, params: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        """Call one vphoned method and return its result."""

    def screenshot(self, destination: Path) -> Capture:
        """Save the whole screen at `destination`."""

    def pull(self, guest_path: str, destination: Path) -> int:
        """Copy one phone file to `destination` and return its size in bytes."""

    def push(self, source: Path, guest_path: str) -> int:
        """Copy one file to the phone, replacing what is there, and return its size in bytes."""

    def network(self, mode: str | None) -> dict[str, Any]:
        """How the running phone reaches the network, after switching to `mode` if one is given."""


def dropped() -> PhoneError:
    return PhoneError("connection_dropped", "The connection closed before the whole reply arrived.", retryable=True)


def timed_out(seconds: float) -> PhoneError:
    return PhoneError(
        "timeout",
        f"The phone did not answer within {seconds:g} seconds.",
        hint="It may still be starting, or be busy. Wait a minute, then ask with machine_status.",
    )


def not_connected() -> PhoneError:
    return PhoneError(
        "not_connected",
        "The phone is running, but its agent is not connected.",
        hint="It may still be starting. If this happens only for one large request, ask for less at a time.",
        retryable=True,
    )


def reply_too_large(limit: int) -> PhoneError:
    return PhoneError(
        "reply_too_large",
        f"The reply is larger than {limit} bytes and was discarded.",
        hint="Ask for less: a smaller limit, max_lines or max_elements, or a narrower filter.",
    )


def guest_refusal(message: str, code: Any = None, hint: Any = None) -> PhoneError:
    """The error for a request vphoned answered with a failure."""
    # vphoned gives an unknown method the same code as a missing file, so the text decides.
    prefix = "unknown method: "
    if message.lower().startswith(prefix):
        return not_supported(message[len(prefix) :].strip())
    return PhoneError(
        f"phone_{code}" if isinstance(code, str) else "phone_error",
        message[:2000],
        hint=hint[:1000] if isinstance(hint, str) else None,
    )
