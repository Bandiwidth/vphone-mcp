"""A stand-in for a vphone-windows 0.6.0 phone: the emulator's port, and vphoned 2.20.0's HTTP behind it.

Like the real ones, it closes the connection before `OK` when vphoned is not up, refuses what vphoned refuses,
drops the reply of a client that closes its write side early, and keeps the connection open after a reply.
"""

from __future__ import annotations

import base64
import functools
import json
import socket
import struct
import threading
from http.client import parse_headers
from io import BytesIO
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .. import PINNED_WINDOWS_VPHONED_VERSION
from .guest import FakeGuest, GuestRefusal

FAKE_ECID = 0xDE30001
_COLORS = [(52, 120, 246), (52, 199, 89), (255, 149, 0), (255, 59, 48), (175, 82, 222), (90, 200, 250)]


@functools.lru_cache
def make_jpeg(columns: int, rows: int) -> bytes:
    """A valid JPEG of single-color 8x8 blocks, since the standard library has no encoder.

    With flat blocks only the DC value of each block counts, so the Huffman tables can be the simplest legal
    ones: twelve 4-bit codes for the DC sizes and one 1-bit code for "no AC values".
    """

    def color(column: int, row: int) -> tuple[int, int, int]:
        x, y = column * 393 // columns, row * 852 // rows
        slot, line = (x - 24) // 90, (y - 90) // 110
        if 0 <= slot < 4 and 0 <= line < 3 and (x - 24) % 90 < 66 and (y - 90) % 110 < 66:
            return _COLORS[(line * 4 + slot) % 6]
        return (24, 32, 54)

    bits: list[str] = []
    previous = [0, 0, 0]
    for row in range(rows):
        for column in range(columns):
            r, g, b = color(column, row)
            channels = (
                0.299 * r + 0.587 * g + 0.114 * b - 128,
                -0.1687 * r - 0.3313 * g + 0.5 * b,
                0.5 * r - 0.4187 * g - 0.0813 * b,
            )
            for i, channel in enumerate(channels):
                value = round(channel * 8)
                step, previous[i] = value - previous[i], value
                size = abs(step).bit_length()
                bits.append(f"{size:04b}")
                if size:
                    bits.append(f"{step if step > 0 else step + (1 << size) - 1:0{size}b}")
                bits.append("0")
    stream = "".join(bits)
    stream += "1" * (-len(stream) % 8)
    scan = int(stream, 2).to_bytes(len(stream) // 8, "big").replace(b"\xff", b"\xff\x00")

    def segment(marker: int, data: bytes) -> bytes:
        return struct.pack(">BBH", 0xFF, marker, len(data) + 2) + data

    frame = struct.pack(">BHHB", 8, rows * 8, columns * 8, 3) + bytes((1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0))
    dc_table = bytes([0x00, 0, 0, 0, 12] + [0] * 12 + list(range(12)))
    ac_table = bytes([0x10, 1] + [0] * 15 + [0])
    return (
        b"\xff\xd8"
        + segment(0xE0, b"JFIF\0\1\1\0\0\1\0\1\0\0")
        + segment(0xDB, b"\0" + b"\1" * 64)
        + segment(0xC0, frame)
        + segment(0xC4, dc_table + ac_table)
        + segment(0xDA, bytes((3, 1, 0, 2, 0, 3, 0, 0, 63, 0)))
        + scan
        + b"\xff\xd9"
    )


class FakeHttpGuest(FakeGuest):
    """Faults are those of `FakeGuest` where they make sense over HTTP, plus `slow`, `health_busy` and
    `health_timed_out`."""

    version = PINNED_WINDOWS_VPHONED_VERSION
    udid = f"0000FE01-{FAKE_ECID:016X}"

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.connections = 0

    def connect(self, _host: Any, _port: Any, timeout: float = 5) -> socket.socket:
        client, server = socket.socketpair()
        client.settimeout(timeout)
        self.connections += 1
        threading.Thread(target=self.serve, args=(server,), daemon=True).start()
        return client

    def serve(self, connection: socket.socket) -> None:
        with connection:
            try:
                self._serve(connection)
            except OSError:
                return

    def _serve(self, connection: socket.socket) -> None:
        if self._read(connection, b"\n") != b"CONNECT 1339\n":
            return
        if self.faults and self.faults[0] in ("not_connected", "not_a_phone"):
            if self.faults.popleft() == "not_a_phone":
                connection.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        connection.sendall(b"OK 4456\n")
        head = self._read(connection, b"\r\n\r\n")
        if not head:
            return
        line, _, rest = head.partition(b"\r\n")
        headers = parse_headers(BytesIO(rest))
        body = b""
        while len(body) < int(headers.get("Content-Length", 0)):
            chunk = connection.recv(65536)
            if not chunk:
                return
            body += chunk
        verb, target, _ = line.decode("ascii").split(" ")
        request, status, kind, reply = self._answer(verb, target, headers, body)
        fault = self.method_faults.get(request.get("method", request["t"]))
        if fault is None and self.faults:
            fault = self.faults.popleft()
        if self._closed_early(connection):
            return
        self._send(connection, fault, self._http(status, kind, reply))

    def _send(self, connection: socket.socket, fault: str | bytes | None, reply: bytes) -> None:
        if fault == "drop":
            return
        if fault == "drop_mid_reply":
            connection.sendall(reply[: len(reply) // 2])
            return
        if isinstance(fault, bytes):
            connection.sendall(fault)
        elif fault == "garbage":
            connection.sendall(self._http(200, "application/json", b"this is not json"))
        elif fault == "health_busy":
            self._send_unwell(connection, "health_check_busy", "A health check is still running")
        elif fault == "health_timed_out":
            text = "Health dependencies did not respond before the deadline"
            self._send_unwell(connection, "health_check_timed_out", text)
        elif fault == "slow":
            stop = threading.Event()
            for byte in reply:
                connection.sendall(bytes((byte,)))
                stop.wait(0.02)
        elif fault != "hang":
            connection.sendall(reply)
        # The bridge stays open until the client closes.
        connection.settimeout(30)
        connection.recv(1)

    def _send_unwell(self, connection: socket.socket, code: str, message: str) -> None:
        body = json.dumps({"error": {"code": code, "message": message}}).encode()
        connection.sendall(self._http(503, "application/json", body))

    @staticmethod
    def _read(connection: socket.socket, mark: bytes) -> bytes:
        data = b""
        while not data.endswith(mark):
            byte = connection.recv(1)
            if not byte:
                return b""
            data += byte
        return data

    @staticmethod
    def _closed_early(connection: socket.socket) -> bool:
        connection.setblocking(False)
        try:
            return connection.recv(1) == b""
        except BlockingIOError:
            return False
        finally:
            connection.setblocking(True)

    @staticmethod
    def _http(status: int, kind: str, body: bytes) -> bytes:
        head = f"HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
        return head.encode() + b"Connection: close\r\n\r\n" + body

    # MARK: Requests

    def _answer(self, verb: str, target: str, headers: Any, body: bytes) -> tuple[dict[str, Any], int, str, bytes]:
        def error(status: int, message: str, code: str = "bad_request") -> tuple[int, str, bytes]:
            return status, "application/json", json.dumps({"error": {"code": code, "message": message}}).encode()

        def note(request: dict[str, Any]) -> dict[str, Any]:
            self.requests.append(request)
            return request

        url = urlsplit(target)
        if headers.get("Origin") or headers.get("Host") not in ("vphoned", "localhost", "127.0.0.1"):
            return note({"t": "refused"}), *error(403, "Requests from web pages are not accepted")
        if verb == "GET" and url.path == "/v1/health":
            return note({"t": "ping"}), 200, "application/json", b'{"status": "ok"}'
        if verb == "GET" and url.path == "/v1/files/content":
            path = parse_qs(url.query)["path"][0]
            request = note({"t": "pull", "path": path})
            if path not in self.files:
                return request, *error(404, "File could not be opened")
            return request, 200, "application/octet-stream", self.files[path]
        if verb == "PUT" and url.path == "/v1/files/content":
            path = parse_qs(url.query)["path"][0]
            self.files[path] = body
            reply = json.dumps({"result": {"path": path, "size": len(body)}}).encode()
            return note({"t": "push", "path": path}), 200, "application/json", reply
        if verb == "POST" and url.path == "/v1/rpc":
            if not str(headers.get("Content-Type")).startswith("application/json"):
                return note({"t": "refused"}), *error(415, "POST requires Content-Type: application/json")
            if len(body) > 1 << 20:
                return note({"t": "refused"}), *error(413, "JSON body exceeds 1 MiB")
            rpc = json.loads(body)
            request = note({"t": "rpc", "method": rpc["method"], "params": rpc["params"]})
            reply = {"type": "response", "id": rpc.get("id")}
            try:
                reply["result"], status = self.call(rpc["method"], rpc["params"]), 200
            except GuestRefusal as refusal:
                reply["error"], status = {"code": refusal.code, "message": str(refusal)}, 400
            return request, status, "application/json", json.dumps(reply, ensure_ascii=False).encode()
        return note({"t": "refused"}), *error(400, f"No route for {verb} {url.path}")

    def _screen_screenshot(self, _: dict[str, Any]) -> dict[str, Any]:
        sideways = self.turned in (90, 270)
        blocks, points = ((320, 148), (852, 393)) if sideways else ((148, 320), (393, 852))
        image = make_jpeg(*blocks)
        return {
            "data": base64.b64encode(image).decode(),
            "bytes": len(image),
            "mime_type": "image/jpeg",
            "width": blocks[0] * 8,
            "height": blocks[1] * 8,
            "coordinate_scale": 3,
            "point_width": points[0],
            "point_height": points[1],
            "region": {"x": 0, "y": 0, "width": points[0], "height": points[1]},
        }
