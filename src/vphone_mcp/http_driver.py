"""Driver for a phone run by vphone-windows: HTTP to vphoned, through the emulator's port on 127.0.0.1.

Each request is a new connection. It starts with `CONNECT 1339`, which the emulator answers with `OK`, and then
carries one HTTP exchange. The port asks for no token, so before anything else is asked, every connection is
checked twice: which process answers (`identify`, see `emulator.py`), and whether the phone behind it has the
ECID stored in the allowed phone's folder.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import socket
import time
from collections.abc import Callable, Hashable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import quote

from . import PINNED_WINDOWS_VPHONED_VERSION
from .driver import PATIENCE, Capture, MethodUse, dropped, guest_refusal, not_connected, reply_too_large, timed_out
from .errors import PhoneError
from .support import WINDOWS

LOOPBACK = "127.0.0.1"
GUEST_PORT = 1339
MAX_REQUEST_BYTES = 1 << 20
MAX_REPLY_BYTES = 16 << 20
MAX_FILE_BYTES = 512 << 20
_MAX_HEAD_BYTES = 64 << 10
_MAX_BRIDGE_LINE = 256
_ROUTES = frozenset(
    {("GET", "/v1/health"), ("POST", "/v1/rpc"), ("GET", "/v1/files/content"), ("PUT", "/v1/files/content")}
)
_ECID = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16})")
_UDID = re.compile(r"[0-9a-fA-F]{8}-([0-9a-fA-F]{1,16})")

# vphoned itself answers these, so the phone is reachable: only a part of it was slow to say how it is.
_UNWELL = frozenset({"phone_health_check_timed_out", "phone_health_check_busy"})

Connect = Callable[[str, int, float], socket.socket]
Identify = Callable[[socket.socket], Hashable]


def require_loopback(host: str) -> str:
    """Refuse everything but an IPv4 loopback address. Names are refused too: they can be made to point elsewhere."""
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        address = None
    if address is None or not address.is_loopback:
        raise PhoneError("not_loopback", "This server connects only to 127.0.0.1, never to another address.")
    return str(address)


def connect_loopback(host: str, port: int, timeout: float) -> socket.socket:
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout)
        connection.connect((require_loopback(host), port))
        return connection
    except ConnectionRefusedError:
        connection.close()
        raise PhoneError(
            "not_running",
            "Nothing answers on the phone's port.",
            hint="Start the phone in vphone-windows, then try again. With several phones, check which port it got.",
        ) from None
    except BaseException:
        connection.close()
        raise


def read_ecid(folder: Path) -> int:
    path = folder / "ecid"
    try:
        with path.open("rb") as stream:
            text = stream.read(65).decode("ascii").strip()
    except (OSError, UnicodeDecodeError):
        text = ""
    match = _ECID.fullmatch(text)
    if not match:
        raise PhoneError("unverified_phone", "The phone's folder has no readable ecid file to check the phone against.")
    return int(match[1], 16)


class VphonedHttpDriver:
    kind = "vphone-windows"
    support = WINDOWS
    pinned_version = PINNED_WINDOWS_VPHONED_VERSION
    image_suffix = ".jpg"
    tool_methods: dict[str, MethodUse] = {
        "screenshot": {
            "screen.screenshot": (
                (),
                ("data", "mime_type", "width", "height", "coordinate_scale", "point_width", "point_height"),
            )
        }
    }
    lacks = ("capture_start", "capture_stop")
    # For the connection and the check which phone it is, apart from the time for the request itself.
    CHECK_SECONDS = PATIENCE

    def __init__(
        self,
        folder: Path,
        port: int,
        *,
        identify: Identify,
        host: str = LOOPBACK,
        connect: Connect = connect_loopback,
        max_reply_bytes: int = MAX_REPLY_BYTES,
        max_file_bytes: int = MAX_FILE_BYTES,
    ) -> None:
        self._folder = folder
        self._host = require_loopback(host)
        self._port = port
        self._identify = identify
        self._connect = connect
        self._max_reply_bytes = max_reply_bytes
        self._max_file_bytes = max_file_bytes
        self._confirmed: Hashable = object()

    # MARK: Driver interface

    def ping(self) -> PhoneError | None:
        with self._ready(PATIENCE) as (connection, deadline):
            try:
                self._json(connection, "GET", "/v1/health", None, deadline)
            except PhoneError as error:
                if error.code in _UNWELL:
                    return error
                raise
        return None

    def rpc(self, method: str, params: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        body = _rpc_body(method, params)
        with self._ready(timeout) as (connection, deadline):
            return self._rpc(connection, method, body, deadline)

    def screenshot(self, destination: Path) -> Capture:
        result = self.rpc("screen.screenshot", {}, timeout=PATIENCE)
        try:
            image = base64.b64decode(result.get("data"), validate=True)
        except (binascii.Error, ValueError, TypeError):
            image = b""
        if not image.startswith(b"\xff\xd8\xff"):
            raise PhoneError("bad_reply", "The phone's screenshot is not a JPEG image.")
        with _saving():
            destination.write_bytes(image)
        details = {k: result[k] for k in ("coordinate_scale", "point_width", "point_height") if k in result}
        return Capture(destination, result.get("width"), result.get("height"), details | {"lossless": False})

    def pull(self, guest_path: str, destination: Path) -> int:
        target = f"/v1/files/content?path={quote(guest_path, safe='')}"
        partial = destination.with_name(destination.name + ".part")
        with self._ready(300) as (connection, deadline):
            status, length, reader = self._exchange(connection, "GET", target, None, deadline)
            if status != 200:
                raise self._refusal(status, self._body(reader, length))
            if length > self._max_file_bytes:
                raise PhoneError(
                    "file_too_large", f"The file is {length} bytes and the limit is {self._max_file_bytes}."
                )
            try:
                with _saving():
                    stream = partial.open("xb")
                with stream:
                    for chunk in reader.take(length):
                        with _saving():
                            stream.write(chunk)
                with _saving():
                    partial.replace(destination)
            finally:
                partial.unlink(missing_ok=True)
        return length

    def push(self, source: Path, guest_path: str) -> int:
        target = f"/v1/files/content?path={quote(guest_path, safe='')}&mode=644"
        with _reading():
            stream = source.open("rb")
            size = source.stat().st_size
        with stream, self._ready(1800) as (connection, deadline):
            status, length, reader = self._exchange(connection, "PUT", target, (stream, size), deadline)
            raw = self._body(reader, length)
        if status != 200:
            raise self._refusal(status, raw)
        result = _parse(raw).get("result")
        copied = result.get("size") if isinstance(result, dict) else None
        if type(copied) is not int:
            raise PhoneError("bad_reply", "The phone did not report how much it received.")
        return copied

    def network(self, mode: str | None) -> dict[str, Any]:
        raise PhoneError(
            "not_supported", "vphone-windows has no command for the phone's network, so it is left as it is."
        )

    # MARK: Checked connections

    @contextmanager
    def _ready(self, timeout: float) -> Iterator[tuple[socket.socket, float]]:
        """A checked connection and the deadline for the request, which starts only once the phone is known."""
        try:
            with _deadline(self.CHECK_SECONDS) as deadline:
                opened = self._open(deadline)
        except PhoneError as error:
            if error.code != "timeout":
                raise
            # Another code, because here it is certain that the request was never sent.
            raise PhoneError(
                "check_timeout",
                f"The phone did not say within {self.CHECK_SECONDS:g} seconds which phone it is, so the request was "
                "not sent.",
                hint=error.hint,
            ) from None
        with opened as connection, _deadline(timeout) as deadline:
            yield connection, deadline

    def _open(self, deadline: float) -> socket.socket:
        """A connection to the allowed phone, past the emulator's greeting."""
        for _ in range(2):
            connection = self._connect(self._host, self._port, _remaining(deadline))
            try:
                owner = self._identify(connection)
                self._greet(connection, deadline)
                if owner == self._confirmed:
                    return connection
                self._confirm_phone(connection, deadline)
                self._confirmed = owner
            except BaseException:
                connection.close()
                raise
            connection.close()
        raise dropped()

    @staticmethod
    def _greet(connection: socket.socket, deadline: float) -> None:
        reader = _Reader(connection, deadline)
        try:
            connection.sendall(f"CONNECT {GUEST_PORT}\n".encode())
            # One byte at a time: whatever follows this line belongs to the HTTP reply.
            line = reader.until(b"\n", _MAX_BRIDGE_LINE, step=1)
        except TimeoutError:
            raise
        except (OSError, PhoneError) as error:
            if isinstance(error, PhoneError) and error.code != "connection_dropped":
                raise
            # The emulator closes the connection when nothing in the phone listens yet.
            raise not_connected() from None
        if not line.startswith(b"OK"):
            raise PhoneError("bad_reply", "The port did not answer like the vphone-windows emulator.")

    def _confirm_phone(self, connection: socket.socket, deadline: float) -> None:
        expected = read_ecid(self._folder)
        try:
            udid = self._rpc(connection, "device.info", _rpc_body("device.info", {}), deadline).get("udid")
        except PhoneError as error:
            if error.code == "not_supported" or error.code.startswith("phone_"):
                raise PhoneError(
                    "unverified_phone", "The phone did not say which phone it is, so it was not used."
                ) from None
            raise
        match = _UDID.fullmatch(udid) if isinstance(udid, str) else None
        if not match:
            raise PhoneError(
                "unverified_phone",
                "The phone reports no usable UDID, so it could not be checked and was not used.",
                hint="If it was given another UDID, clear that setting on the phone.",
            )
        if int(match[1], 16) != expected:
            raise PhoneError(
                "wrong_phone",
                "The phone on this port is not the allowed one: its ECID differs from the phone folder's.",
                hint="Only the user can fix this: check the folder and port in this server's settings. "
                "A phone that was given another UDID also fails this check.",
            )

    # MARK: HTTP

    def _rpc(self, connection: socket.socket, method: str, body: bytes, deadline: float) -> dict[str, Any]:
        result = self._json(connection, "POST", "/v1/rpc", body, deadline).get("result")
        if not isinstance(result, dict):
            raise PhoneError("bad_reply", f"{method} returned no result object.")
        return result

    def _json(
        self, connection: socket.socket, verb: str, target: str, body: bytes | None, deadline: float
    ) -> dict[str, Any]:
        status, length, reader = self._exchange(connection, verb, target, body, deadline)
        raw = self._body(reader, length)
        reply = _parse(raw)
        if status != 200 or "error" in reply:
            raise self._refusal(status, raw)
        return reply

    def _body(self, reader: _Reader, length: int) -> bytes:
        if length > self._max_reply_bytes:
            raise reply_too_large(self._max_reply_bytes)
        return b"".join(reader.take(length))

    @staticmethod
    def _refusal(status: int, raw: bytes) -> PhoneError:
        error = _parse(raw).get("error")
        if not isinstance(error, dict) or not isinstance(error.get("message"), str):
            return PhoneError("bad_reply", f"The phone answered with HTTP status {status} and no reason.")
        return guest_refusal(error["message"], "not_found" if status == 404 else error.get("code"), error.get("hint"))

    def _exchange(
        self,
        connection: socket.socket,
        verb: str,
        target: str,
        body: bytes | tuple[BinaryIO, int] | None,
        deadline: float,
    ) -> tuple[int, int, _Reader]:
        if (verb, target.partition("?")[0]) not in _ROUTES:
            raise PhoneError("refused", f"{verb} {target.partition('?')[0]} is not one of this server's requests.")
        head = [f"{verb} {target} HTTP/1.1", "Host: localhost", "Connection: close"]
        chunks: Iterator[bytes] = iter(())
        if isinstance(body, tuple):
            stream, size = body
            head += ["Content-Type: application/octet-stream", f"Content-Length: {size}"]
            chunks = _file_chunks(stream, size)
        elif body is not None:
            head += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
            chunks = iter((body,))
        connection.settimeout(_remaining(deadline))
        # The write side stays open: vphoned drops the reply when it sees the client finish early.
        connection.sendall("\r\n".join([*head, "", ""]).encode("ascii"))
        for chunk in chunks:
            connection.settimeout(_remaining(deadline))
            connection.sendall(chunk)
        reader = _Reader(connection, deadline)
        status, length = _parse_head(reader.until(b"\r\n\r\n", _MAX_HEAD_BYTES))
        return status, length, reader


class _Reader:
    """Reads a connection up to fixed limits and a deadline. The peer closing early is an error."""

    def __init__(self, connection: socket.socket, deadline: float) -> None:
        self._connection = connection
        self._deadline = deadline
        self._buffer = bytearray()

    def _receive(self, size: int) -> bytes:
        self._connection.settimeout(_remaining(self._deadline))
        chunk = self._connection.recv(size)
        if not chunk:
            raise dropped()
        return chunk

    def until(self, mark: bytes, limit: int, *, step: int = 65536) -> bytes:
        while (end := self._buffer.find(mark)) < 0:
            if len(self._buffer) > limit:
                raise PhoneError("bad_reply", "The reply's header is too long.")
            self._buffer += self._receive(step)
        found = bytes(self._buffer[:end])
        del self._buffer[: end + len(mark)]
        return found

    def take(self, length: int) -> Iterator[bytes]:
        first = bytes(self._buffer[:length])
        self._buffer.clear()
        if first:
            yield first
        left = length - len(first)
        while left:
            chunk = self._receive(min(left, 65536))
            left -= len(chunk)
            yield chunk


def _parse_head(raw: bytes) -> tuple[int, int]:
    """Status and body length. The emulator keeps the connection open, so only a stated length ends a reply."""
    lines = raw.decode("latin-1").split("\r\n")
    status = re.fullmatch(r"HTTP/1\.[01] ([2-5][0-9]{2})(?: .*)?", lines[0])
    lengths = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or name.strip().lower() == "transfer-encoding":
            raise PhoneError("bad_reply", "The reply's HTTP header is not one vphoned sends.")
        if name.strip().lower() == "content-length":
            lengths.append(value.strip())
    if not status or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,18}", lengths[0]):
        raise PhoneError("bad_reply", "The reply is not HTTP with one valid Content-Length.")
    return int(status[1]), int(lengths[0])


def _parse(raw: bytes) -> dict[str, Any]:
    try:
        reply = json.loads(raw)
    except (ValueError, RecursionError):
        raise PhoneError("bad_reply", "The reply is not valid JSON.") from None
    if not isinstance(reply, dict):
        raise PhoneError("bad_reply", "The reply is not a JSON object.")
    return reply


def _rpc_body(method: str, params: dict[str, Any]) -> bytes:
    body = json.dumps({"method": method, "params": params, "id": 1}, ensure_ascii=False, separators=(",", ":")).encode()
    if len(body) > MAX_REQUEST_BYTES:
        raise PhoneError("request_too_large", "The request is larger than vphoned accepts (1 MiB).")
    return body


def _file_chunks(stream: BinaryIO, size: int) -> Iterator[bytes]:
    left = size
    while left:
        with _reading():
            chunk = stream.read(min(left, 1 << 20))
        if not chunk:
            raise PhoneError("file_changed", "The file became shorter while it was sent, so the upload was stopped.")
        left -= len(chunk)
        yield chunk


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


@contextmanager
def _deadline(timeout: float) -> Iterator[float]:
    try:
        yield time.monotonic() + timeout
    except TimeoutError:
        raise timed_out(timeout) from None
    except OSError:
        raise dropped() from None


@contextmanager
def _saving() -> Iterator[None]:
    try:
        yield
    except OSError as error:
        raise PhoneError("save_failed", f"Cannot save to the session folder: {error.strerror}") from None


@contextmanager
def _reading() -> Iterator[None]:
    try:
        yield
    except OSError as error:
        raise PhoneError("read_failed", f"Cannot read the file to send: {error.strerror}") from None
