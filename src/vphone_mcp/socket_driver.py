"""Driver for `vphone.sock`: one JSON line in, one JSON line out, then the connection closes."""

from __future__ import annotations

import base64
import binascii
import json
import os
import shutil
import socket
import stat
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import PINNED_VPHONE_VERSION
from .driver import Capture, dropped, guest_refusal, not_connected, reply_too_large
from .errors import PhoneError

MAX_REQUEST_BYTES = 1 << 20
MAX_REPLY_BYTES = 16 << 20
_MAX_SOCKET_PATH = 103

Connect = Callable[[Path, float], socket.socket]

# vphone localizes these, and gives them no code.
_NOT_CONNECTED = (
    "guest not connected",
    "客户机未连接",
    "the guest agent is not connected",
    "客户机代理未连接",
)
# vphone's own `tap` and `swipe` requests are left out on purpose: they take pixels, and `input.*` takes points.
_VERBS = frozenset({"ping", "rpc", "screenshot", "pull", "push", "network"})
_NETWORK_MODES = (None, "nat", "tunnel")


def connect_unix(path: Path, timeout: float) -> socket.socket:
    """Open a vphone socket, after checking that it is one and belongs to this user."""
    if not hasattr(socket, "AF_UNIX") or not hasattr(os, "getuid"):
        raise PhoneError(
            "unsupported_platform",
            "vphone.sock can only be opened on the Mac that runs vphone.",
            hint="Run this server on the Mac over SSH, or use vphone-mcp-demo to try the tools here.",
        )
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise PhoneError(
            "not_running",
            "The phone has no control socket.",
            hint="Start the phone in vphone, then try again.",
        ) from None
    except OSError as error:
        raise PhoneError("connection_failed", f"Cannot check the control socket: {error.strerror}") from None
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise PhoneError("unsafe_socket", "vphone.sock is not a socket owned by the current user.")

    link_folder: str | None = None
    target = str(path)
    if len(os.fsencode(target)) > _MAX_SOCKET_PATH:
        # vphone binds long paths through a short link to the folder, so reach them the same way.
        link_folder = tempfile.mkdtemp(prefix="vpm-", dir="/tmp")  # noqa: S108
        link = os.path.join(link_folder, "m")
        os.symlink(path.parent, link)
        target = os.path.join(link, path.name)
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout)
        connection.connect(target)
        return connection
    except (FileNotFoundError, ConnectionRefusedError):
        connection.close()
        raise PhoneError(
            "not_running",
            "Nothing answers on the phone's control socket.",
            hint="Start the phone in vphone, then try again.",
        ) from None
    except OSError as error:
        connection.close()
        raise PhoneError("connection_failed", f"Cannot open the control socket: {error}") from None
    finally:
        if link_folder:
            shutil.rmtree(link_folder, ignore_errors=True)


class VphoneSocketDriver:
    kind = "vphone.sock"
    pinned_version = PINNED_VPHONE_VERSION
    image_suffix = ".png"
    tool_methods: dict[str, Any] = {}
    lacks: tuple[str, ...] = ()

    def __init__(self, path: Path, *, connect: Connect = connect_unix, max_reply_bytes: int = MAX_REPLY_BYTES) -> None:
        self._path = path
        self._connect = connect
        self._max_reply_bytes = max_reply_bytes

    def ping(self) -> None:
        self._request({"t": "ping"}, timeout=15)

    def rpc(self, method: str, params: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        reply = self._request({"t": "rpc", "method": method, "params": params}, timeout=timeout)
        result = reply.get("result")
        if not isinstance(result, dict):
            raise PhoneError("bad_reply", f"{method} returned no result object.")
        return result

    def screenshot(self, destination: Path) -> Capture:
        reply = self._request({"t": "screenshot", "path": str(destination), "format": "png"}, timeout=30)
        self._require_file(destination)
        result = reply.get("result") if isinstance(reply.get("result"), dict) else {}
        screen = result.get("screen") if isinstance(result.get("screen"), dict) else {}
        details = {k: screen[k] for k in ("scale", "point_scale", "display_id") if k in screen}
        details["lossless"] = result.get("lossless") is True
        return Capture(
            destination, screen.get("width"), screen.get("height"), _decode_image(reply.get("image")), details
        )

    def pull(self, guest_path: str, destination: Path) -> int:
        self._request({"t": "pull", "path": guest_path, "local": str(destination)}, timeout=300)
        self._require_file(destination)
        return destination.stat().st_size

    def push(self, source: Path, guest_path: str) -> int:
        request = {"t": "push", "local": str(source), "path": guest_path, "mode": "644"}
        result = self._request(request, timeout=1800).get("result")
        size = result.get("size") if isinstance(result, dict) else None
        if type(size) is not int:
            raise PhoneError("bad_reply", "vphone did not report how much it copied.")
        return size

    def network(self, mode: str | None) -> dict[str, Any]:
        if mode not in _NETWORK_MODES:
            raise PhoneError("refused", f"This server does not switch a phone's network to {mode!r}.")
        result = self._request({"t": "network"} | ({"mode": mode} if mode else {}), timeout=60).get("result")
        if not isinstance(result, dict) or not isinstance(result.get("mode"), str):
            raise PhoneError("bad_reply", "vphone did not report the phone's network.")
        return result

    @staticmethod
    def _require_file(path: Path) -> None:
        if path.is_symlink() or not path.is_file():
            raise PhoneError("bad_reply", "vphone reported success but did not save the file.")

    def _request(self, body: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        if body["t"] not in _VERBS:
            raise PhoneError("refused", f"The socket request {body['t']!r} is not one this server sends.")
        line = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        if len(line) > MAX_REQUEST_BYTES:
            raise PhoneError("request_too_large", "The request is larger than vphone accepts (1 MiB).")
        deadline = time.monotonic() + timeout
        try:
            with self._connect(self._path, timeout) as connection:
                connection.sendall(line)
                raw = self._read_line(connection, deadline)
        except TimeoutError:
            raise PhoneError("timeout", f"The phone did not answer within {timeout:g} seconds.") from None
        except OSError:
            raise dropped() from None
        return _check(raw)

    def _read_line(self, connection: socket.socket, deadline: float) -> bytes:
        buffer = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            chunk = connection.recv(65536)
            if not chunk:
                raise dropped()
            end = chunk.find(b"\n")
            buffer += chunk if end < 0 else chunk[:end]
            if len(buffer) > self._max_reply_bytes:
                raise reply_too_large(self._max_reply_bytes)
            if end >= 0:
                return bytes(buffer)


def _decode_image(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _check(raw: bytes) -> dict[str, Any]:
    try:
        reply = json.loads(raw)
    except (ValueError, RecursionError):
        raise PhoneError("bad_reply", "The reply is not valid JSON.") from None
    if not isinstance(reply, dict) or not isinstance(reply.get("ok"), bool):
        raise PhoneError("bad_reply", "The reply is not a vphone reply object.")
    if reply["ok"]:
        return reply

    guest = reply.get("guest_error") if isinstance(reply.get("guest_error"), dict) else {}
    message = str(guest.get("message") or reply.get("error") or "The phone refused the request.")
    if any(text in message.lower() for text in _NOT_CONNECTED):
        raise not_connected()
    raise guest_refusal(message, guest.get("code"), guest.get("hint"))
