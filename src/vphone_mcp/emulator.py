"""Which Windows process answers on a phone's port, and whether vphone-windows says it runs the allowed phone.

vphone-windows writes one file per emulator it starts, `%APPDATA%/vphone-windows/running/<pid>.json`. The check
asks Windows which process holds the other end of this very connection, so no other program can take the port
between the check and the use. It cannot stop a program that already runs as this user or as administrator:
such a program can write that file, or change the emulator itself.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import PhoneError

EMULATOR = "qemu-system-aarch64.exe"
_MAX_RECORD_BYTES = 65536
_SECOND = 10_000_000
# FILETIME counts from 1601 and the launcher's .NET ticks from year 1, both in units of 100 ns.
_FILETIME_TO_TICKS = 504_911_232_000_000_000


@dataclass(frozen=True)
class Process:
    pid: int
    image: str
    started: int
    is_current_user: bool


def running_folder(env: Mapping[str, str] = os.environ) -> Path:
    return Path(env.get("APPDATA") or tempfile.gettempdir()) / "vphone-windows" / "running"


def _key(folder: str | Path) -> str:
    return os.path.normcase(os.path.abspath(folder)).replace("\\", "/").rstrip("/")


def _read_record(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_RECORD_BYTES + 1)
        record = json.loads(raw) if len(raw) <= _MAX_RECORD_BYTES else None
    except (OSError, ValueError, RecursionError):
        record = None
    return record if isinstance(record, dict) else {}


def _matches(record: dict[str, Any], folder: Path, port: int) -> bool:
    phone = record.get("VM")
    return isinstance(phone, str) and bool(phone) and _key(phone) == _key(folder) and record.get("Vsock") == port


def has_record(running: Path, folder: Path, port: int) -> bool:
    """Whether vphone-windows noted a start of this phone. The file can outlive the phone."""
    try:
        return any(_matches(_read_record(path), folder, port) for path in running.glob("*.json"))
    except OSError:
        return False


class EmulatorCheck:
    def __init__(
        self,
        folder: Path,
        port: int,
        running: Path,
        *,
        owner: Callable[[socket.socket], int | None] | None = None,
        inspect: Callable[[int], Process | None] | None = None,
    ) -> None:
        self._folder = folder
        self._port = port
        self._running = running
        self._owner = owner or connection_owner
        self._inspect = inspect or inspect_process

    def __call__(self, connection: socket.socket) -> tuple[int, int]:
        pid = self._owner(connection)
        if not pid:
            raise PhoneError(
                "unverified_phone",
                "Windows did not say which program answers on the phone's port, so it was not used.",
                retryable=True,
            )
        process = self._inspect(pid)
        if process is None or not process.is_current_user:
            raise PhoneError(
                "unverified_phone",
                "The program on the phone's port belongs to another user or runs as administrator, so it was not used.",
                hint="Start the phone in vphone-windows as the same user as this server, without administrator rights.",
            )
        if process.image.lower() != EMULATOR:
            raise PhoneError(
                "wrong_phone",
                "The program on the phone's port is not the vphone-windows emulator, so it was not used.",
                hint="Only the user can fix this: check the port in this server's settings.",
            )
        record = _read_record(self._running / f"{pid}.json")
        try:
            same_start = abs(int(record.get("Started", "")) - process.started) < _SECOND
        except (TypeError, ValueError):
            same_start = False
        if not same_start:
            raise PhoneError(
                "unverified_phone",
                "vphone-windows has no record of starting this emulator, so it was not used.",
                hint="Start the phone with vphone-windows itself, not with a command of your own.",
            )
        if not _matches(record, self._folder, self._port):
            raise PhoneError(
                "wrong_phone",
                "The emulator on this port runs another phone, or the allowed phone from a folder with another path.",
                hint="Only the user can fix this: check the folder and port in this server's settings.",
            )
        return process.pid, process.started


def _windows_only() -> None:
    if sys.platform != "win32":
        raise PhoneError(
            "unsupported_platform",
            "A vphone-windows phone can only be reached on the Windows PC that runs it.",
        )


def connection_owner(connection: socket.socket) -> int | None:
    """The process that holds the server end of an open IPv4 connection on this PC."""
    _windows_only()
    import ctypes
    from ctypes import wintypes

    class Row(ctypes.Structure):
        _fields_ = [
            (name, wintypes.DWORD) for name in ("state", "local", "local_port", "remote", "remote_port", "pid")
        ]

    client, server = connection.getsockname(), connection.getpeername()
    table_of_connections = 4
    query = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    query.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    query.restype = wintypes.DWORD
    size = wintypes.DWORD(0)
    buffer = None
    # The table can grow between asking for its size and reading it.
    for _ in range(5):
        status = query(buffer, ctypes.byref(size), False, socket.AF_INET, table_of_connections, 0)
        if buffer is not None and status == 0:
            break
        size.value += 4096
        buffer = ctypes.create_string_buffer(size.value)
    else:
        return None

    def end(address: int, port: int) -> tuple[str, int]:
        return socket.inet_ntoa(address.to_bytes(4, "little")), socket.ntohs(port & 0xFFFF)

    count = wintypes.DWORD.from_buffer(buffer).value
    for row in (Row * count).from_buffer(buffer, ctypes.sizeof(wintypes.DWORD)):
        if end(row.local, row.local_port) == server and end(row.remote, row.remote_port) == client:
            return row.pid or None
    return None


def inspect_process(pid: int) -> Process | None:
    """What Windows says about a process, or None when this user may not look at it."""
    _windows_only()
    import ctypes
    from ctypes import wintypes

    kernel, security = ctypes.WinDLL("kernel32"), ctypes.WinDLL("advapi32")
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    security.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    security.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    security.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

    def user_of(process: int) -> Any:
        """A TOKEN_USER buffer, whose first field points to the user's SID inside it."""
        token_query, token_user = 0x8, 1
        token = wintypes.HANDLE()
        if not security.OpenProcessToken(process, token_query, ctypes.byref(token)):
            return None
        try:
            buffer, size = ctypes.create_string_buffer(256), wintypes.DWORD()
            found = security.GetTokenInformation(token, token_user, buffer, len(buffer), ctypes.byref(size))
            return buffer if found else None
        finally:
            kernel.CloseHandle(token)

    query_limited_information = 0x1000
    process = kernel.OpenProcess(query_limited_information, False, pid)
    if not process:
        return None
    try:
        path, length = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        started, *others = (wintypes.FILETIME() for _ in range(4))
        if not kernel.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(length)):
            return None
        if not kernel.GetProcessTimes(process, ctypes.byref(started), *(ctypes.byref(t) for t in others)):
            return None
        theirs, mine = user_of(process), user_of(kernel.GetCurrentProcess())
        if theirs is None or mine is None:
            return None
        same = security.EqualSid(
            ctypes.c_void_p.from_buffer(theirs).value, ctypes.c_void_p.from_buffer(mine).value
        )
    finally:
        kernel.CloseHandle(process)
    ticks = (started.dwHighDateTime << 32 | started.dwLowDateTime) + _FILETIME_TO_TICKS
    return Process(pid, path.value.rpartition("\\")[2], ticks, bool(same))
