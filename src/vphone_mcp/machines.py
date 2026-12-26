"""Which phones this server may touch, and how it reaches them."""

from __future__ import annotations

import json
import os
import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .driver import PhoneDriver
from .errors import PhoneError
from .phone import Phone
from .socket_driver import VphoneSocketDriver

ENV_ALLOWED = "VPHONE_MCP_ALLOWED_MACHINES"
ENV_LIBRARY = "VPHONE_MCP_LIBRARY"
ENV_ARTIFACTS = "VPHONE_MCP_ARTIFACTS"

_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}")

DriverFactory = Callable[[Path], PhoneDriver]


def socket_driver(folder: Path) -> PhoneDriver:
    return VphoneSocketDriver(folder / "vphone.sock")


@dataclass(frozen=True)
class Config:
    library: Path
    allowed: tuple[str, ...]
    artifacts: Path

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Config:
        library = env.get(ENV_LIBRARY) or env.get("VPHONE_LIBRARY_ROOT") or "~/.vphone/machines"
        artifacts = env.get(ENV_ARTIFACTS) or "~/.vphone-mcp/sessions"
        names = tuple(dict.fromkeys(n.strip() for n in env.get(ENV_ALLOWED, "").split(",") if n.strip()))
        for name in names:
            if not _NAME.fullmatch(name):
                raise ValueError(f"{ENV_ALLOWED}: {name!r} is not a machine name. Wildcards are not supported.")
        paths = []
        for variable, value in ((ENV_LIBRARY, library), (ENV_ARTIFACTS, artifacts)):
            path = Path(value).expanduser()
            if not path.is_absolute():
                raise ValueError(f"{variable} must be an absolute path.")
            paths.append(path)
        return cls(paths[0], names, paths[1])


class Machines:
    def __init__(
        self, library: Path, allowed: tuple[str, ...], *, driver_factory: DriverFactory = socket_driver
    ) -> None:
        self.library = library
        self.allowed = allowed
        self._factory = driver_factory
        self._phones: dict[str, Phone] = {}
        self._lock = threading.Lock()

    def folder(self, name: str) -> Path:
        # One answer for every other name, so it does not reveal which machines exist.
        if name not in self.allowed or not _NAME.fullmatch(name):
            raise PhoneError(
                "machine_not_allowed",
                "This server is not allowed to use that machine.",
                hint=f"Allowed: {', '.join(self.allowed) or 'none'}. Only the user can change {ENV_ALLOWED}.",
            )
        folder = self.library / name
        if not folder.is_dir():
            raise PhoneError("machine_not_found", f"There is no machine named {name} in the vphone library.")
        if folder.is_symlink() or folder.resolve().parent != self.library.resolve():
            raise PhoneError("unsafe_machine", f"{name} is a link that leads outside the vphone library.")
        return folder

    def phone(self, name: str) -> Phone:
        folder = self.folder(name)
        with self._lock:
            if name not in self._phones:
                self._phones[name] = Phone(name, self._factory(folder))
            return self._phones[name]

    def bundle_version(self, name: str) -> str | None:
        """The Core Bundle version Launchpad recorded for this machine, if any."""
        path = self.folder(name) / "launchpad.json"
        try:
            if path.is_symlink() or path.stat().st_size > 65536:
                return None
            value = json.loads(path.read_text(encoding="utf-8")).get("bundle")
        except (OSError, ValueError, AttributeError):
            return None
        return value if isinstance(value, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", value) else None

    def listing(self) -> dict[str, Any]:
        rows = []
        for name in self.allowed:
            try:
                folder = self.folder(name)
            except PhoneError as error:
                rows.append({"name": name, "state": error.code})
                continue
            has_socket = os.path.lexists(folder / "vphone.sock")
            rows.append(
                {
                    "name": name,
                    "state": "has_control_socket" if has_socket else "not_running",
                    "vphone_version": self.bundle_version(name),
                }
            )
        hidden = 0
        if self.library.is_dir():
            hidden = sum(
                1
                for item in self.library.iterdir()
                if item.is_dir() and not item.name.startswith(".") and item.name not in self.allowed
            )
        return {"machines": rows, "hidden_machines": hidden}
