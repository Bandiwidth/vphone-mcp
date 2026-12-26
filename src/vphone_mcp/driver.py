"""The one seam between the tools and a phone.

Tools talk to `Phone`, and `Phone` talks to a `PhoneDriver`. Another way of reaching a phone, such as an HTTP
bridge, is a new class with these four methods and a factory in `machines.py`; no tool changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class Capture:
    """A screenshot the driver has saved. `preview` is a small image for the model, when there is one."""

    path: Path
    width: int | None
    height: int | None
    preview: bytes | None = None
    details: dict[str, Any] | None = None


class PhoneDriver(Protocol):
    """Drivers raise `PhoneError` only. They do not retry: `Phone` does that for every driver."""

    kind: str

    def ping(self) -> None:
        """Return when the phone's agent answers."""

    def rpc(self, method: str, params: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        """Call one vphoned method and return its result."""

    def screenshot(self, destination: Path) -> Capture:
        """Save the screen as PNG at `destination`."""

    def pull(self, guest_path: str, destination: Path) -> int:
        """Copy one phone file to `destination` and return its size in bytes."""
