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
from .emulator import EmulatorCheck, has_record, running_folder
from .errors import PhoneError
from .http_driver import VphonedHttpDriver
from .permissions import Permissions
from .phone import Phone
from .socket_driver import VphoneSocketDriver

ENV_ALLOWED = "VPHONE_MCP_ALLOWED_MACHINES"
ENV_WINDOWS = "VPHONE_MCP_WINDOWS_PHONES"
ENV_LIBRARY = "VPHONE_MCP_LIBRARY"
ENV_ARTIFACTS = "VPHONE_MCP_ARTIFACTS"
ENV_INBOX = "VPHONE_MCP_INBOX"
ENV_VPHONE_CLI = "VPHONE_MCP_VPHONE_CLI"
ENV_WINDOWS_APP = "VPHONE_MCP_WINDOWS_APP"
ENV_MITMDUMP = "VPHONE_MCP_MITMDUMP"

_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}")


@dataclass(frozen=True)
class WindowsPhone:
    """A phone of vphone-windows on this PC. There is no host to set: it is always 127.0.0.1."""

    folder: Path
    port: int


DriverFactory = Callable[[Path], PhoneDriver]
WindowsDriverFactory = Callable[[WindowsPhone], PhoneDriver]


def socket_driver(folder: Path) -> PhoneDriver:
    return VphoneSocketDriver(folder / "vphone.sock")


def windows_driver(phone: WindowsPhone) -> PhoneDriver:
    check = EmulatorCheck(phone.folder, phone.port, running_folder())
    return VphonedHttpDriver(phone.folder, phone.port, identify=check)


def _windows_phones(text: str) -> dict[str, WindowsPhone]:
    if not text.strip():
        return {}
    example = '{"my-phone": {"folder": "C:/path/to/phone", "port": 4456}}'
    try:
        value = json.loads(text)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise ValueError(f"{ENV_WINDOWS} must be JSON like {example}")
    phones = {}
    for name, row in value.items():
        if not _NAME.fullmatch(name):
            raise ValueError(f"{ENV_WINDOWS}: {name!r} is not a machine name. Wildcards are not supported.")
        if not isinstance(row, dict) or set(row) != {"folder", "port"}:
            raise ValueError(f"{ENV_WINDOWS}: {name} needs exactly a folder and a port, like {example}")
        folder, port = row["folder"], row["port"]
        if not isinstance(folder, str) or not Path(folder).is_absolute():
            raise ValueError(f"{ENV_WINDOWS}: the folder of {name} must be an absolute path.")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"{ENV_WINDOWS}: the port of {name} must be a number from 1 to 65535.")
        phones[name] = WindowsPhone(Path(folder), port)
    return phones


def _program(env: Mapping[str, str], variable: str) -> Path | None:
    value = env.get(variable, "").strip()
    if not value:
        return None
    # A relative path would depend on the folder this server happens to start in.
    if not (path := Path(value).expanduser()).is_absolute():
        raise ValueError(f"{variable} must be an absolute path.")
    return path


@dataclass(frozen=True)
class Config:
    library: Path
    allowed: tuple[str, ...]
    artifacts: Path
    windows: Mapping[str, WindowsPhone]
    inbox: Path
    permissions: Permissions
    vphone_cli: Path | None = None
    windows_app: Path | None = None
    mitmdump: Path | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Config:
        library = env.get(ENV_LIBRARY) or env.get("VPHONE_LIBRARY_ROOT") or "~/.vphone/machines"
        artifacts = env.get(ENV_ARTIFACTS) or "~/.vphone-mcp/sessions"
        inbox = env.get(ENV_INBOX) or "~/.vphone-mcp/inbox"
        names = tuple(dict.fromkeys(n.strip() for n in env.get(ENV_ALLOWED, "").split(",") if n.strip()))
        for name in names:
            if not _NAME.fullmatch(name):
                raise ValueError(f"{ENV_ALLOWED}: {name!r} is not a machine name. Wildcards are not supported.")
        paths = []
        for variable, value in ((ENV_LIBRARY, library), (ENV_ARTIFACTS, artifacts), (ENV_INBOX, inbox)):
            path = Path(value).expanduser()
            if not path.is_absolute():
                raise ValueError(f"{variable} must be an absolute path.")
            paths.append(path)
        windows = _windows_phones(env.get(ENV_WINDOWS, ""))
        if both := sorted(set(names) & set(windows)):
            raise ValueError(f"{both[0]} is in both {ENV_ALLOWED} and {ENV_WINDOWS}. Give one another name.")
        cli, app = _program(env, ENV_VPHONE_CLI), _program(env, ENV_WINDOWS_APP)
        if app is None and env.get("LOCALAPPDATA"):
            app = Path(env["LOCALAPPDATA"]) / "Programs" / "vphone-windows"
        proxy = _program(env, ENV_MITMDUMP)
        return cls(paths[0], names, paths[1], windows, paths[2], Permissions.from_env(env), cli, app, proxy)


class Machines:
    def __init__(
        self,
        library: Path,
        allowed: tuple[str, ...],
        windows: Mapping[str, WindowsPhone] | None = None,
        *,
        permissions: Permissions | None = None,
        driver_factory: DriverFactory = socket_driver,
        windows_driver_factory: WindowsDriverFactory = windows_driver,
        windows_running: Path | None = None,
    ) -> None:
        self.library = library
        self.windows = dict(windows or {})
        self.permissions = permissions or Permissions()
        self._mac = allowed
        self.allowed = (*allowed, *self.windows)
        self._factory = driver_factory
        self._windows_factory = windows_driver_factory
        self.windows_running = windows_running or running_folder()
        self._phones: dict[str, Phone] = {}
        self._lock = threading.Lock()

    def require_allowed(self, name: str) -> None:
        # One answer for every other name, so it does not reveal which machines exist.
        if name not in self.allowed or not _NAME.fullmatch(name):
            raise PhoneError(
                "machine_not_allowed",
                "This server is not allowed to use that machine.",
                hint=f"Allowed: {', '.join(self.allowed) or 'none'}. "
                f"Only the user can change {ENV_ALLOWED} and {ENV_WINDOWS}.",
            )

    def folder(self, name: str) -> Path:
        self.require_allowed(name)
        if name in self.windows:
            folder = self.windows[name].folder
            if not (folder / "ecid").is_file():
                raise PhoneError("machine_not_found", f"The folder set for {name} is not a vphone-windows phone.")
            return folder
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
                windows = self.windows.get(name)
                driver = self._windows_factory(windows) if windows else self._factory(folder)
                self._phones[name] = Phone(name, driver, self.permissions)
            return self._phones[name]

    def forget(self, name: str) -> None:
        """Drop what is remembered about a phone, because another one may be in its place now."""
        with self._lock:
            self._phones.pop(name, None)

    def bundle_version(self, name: str) -> str | None:
        """The Core Bundle version Launchpad recorded for this machine. vphone-windows records none."""
        path = self.folder(name) / "launchpad.json"
        if name in self.windows:
            return None
        try:
            if path.is_symlink() or path.stat().st_size > 65536:
                return None
            value = json.loads(path.read_text(encoding="utf-8")).get("bundle")
        except (OSError, ValueError, AttributeError):
            return None
        return value if isinstance(value, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", value) else None

    def listing(self) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        for name, phone in self.windows.items():
            row = {"name": name, "runs_on": "vphone-windows"}
            try:
                self.folder(name)
            except PhoneError as error:
                rows.append(row | {"state": error.code})
                continue
            started = has_record(self.windows_running, phone.folder, phone.port)
            rows.append(row | {"state": "has_start_record" if started else "not_running", "vphone_version": None})
        for name in self._mac:
            try:
                folder = self.folder(name)
            except PhoneError as error:
                rows.append({"name": name, "runs_on": "vphone", "state": error.code})
                continue
            has_socket = os.path.lexists(folder / "vphone.sock")
            rows.append(
                {
                    "name": name,
                    "runs_on": "vphone",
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
