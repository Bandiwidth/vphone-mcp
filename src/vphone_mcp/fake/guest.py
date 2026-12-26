"""A stand-in for a phone, built from vphone's published method list. This class speaks `vphone.sock`.

It admits requests by the catalog's rules (unknown method, missing or undeclared params, wrong types, missing
force) and answers with invented data. Row contents follow vphone's source where it states them. The exact
fields of OCR blocks, log entries and crash rows are a guess until a real phone is tried.

It opens no port: each connection is one end of an in-process socket pair.
"""

from __future__ import annotations

import base64
import json
import plistlib
import posixpath
import socket
import struct
import threading
import time
import zlib
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import PINNED_VPHONE_VERSION
from ..catalog import Method, pinned

_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "boolean": (bool,),
    "integer": (int,),
    "number": (int, float),
    "array": (list,),
    "object": (dict,),
    "any": (object,),
}


class GuestRefusal(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def make_png(width: int, height: int, boxes: list[tuple[int, int, int, int, tuple[int, int, int]]]) -> bytes:
    rows = [bytearray(bytes((24, 32, 54)) * width) for _ in range(height)]
    for x, y, w, h, color in boxes:
        for row in rows[y : y + h]:
            row[x * 3 : (x + w) * 3] = bytes(color) * w

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    pixels = zlib.compress(b"".join(b"\0" + bytes(row) for row in rows))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


def _screen(scale: int) -> bytes:
    colors = [(52, 120, 246), (52, 199, 89), (255, 149, 0), (255, 59, 48), (175, 82, 222), (90, 200, 250)]
    boxes = [
        ((24 + (i % 4) * 90) * scale, (90 + (i // 4) * 110) * scale, 66 * scale, 66 * scale, colors[i % 6])
        for i in range(12)
    ]
    return make_png(393 * scale, 852 * scale, boxes)


DEMO_DATA = "/private/var/mobile/Containers/Data/Application/DEMO-0001"
DEMO_CRASH = "/private/var/mobile/Library/Logs/CrashReporter/DemoNotes-2026-12-26-101500.ips"


def demo_files() -> dict[str, bytes]:
    preferences = {
        "username": "demo@example.com",
        "refreshToken": "not-a-real-token-0001",
        "launchCount": 7,
        "avatar": b"\x01\x02",
    }
    crash = {
        "app_name": "DemoNotes",
        "bundleID": "com.example.demonotes",
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
        "termination": {"reason": "Segmentation fault: 11"},
    }
    return {
        f"{DEMO_DATA}/Documents/welcome.txt": b"Welcome to Demo Notes.\nThis phone is not real.\n",
        f"{DEMO_DATA}/Documents/config.json": b'{"server": "https://api.example.com", "api_key": "not-a-real-key"}',
        f"{DEMO_DATA}/Library/Preferences/com.example.demonotes.plist": plistlib.dumps(
            preferences, fmt=plistlib.FMT_BINARY
        ),
        f"{DEMO_DATA}/Library/notes.sqlite": b"SQLite format 3\0" + bytes(4080),
        DEMO_CRASH: json.dumps(crash, indent=2).encode(),
    }


def _apps() -> list[dict[str, Any]]:
    return [
        {
            "bundle_id": "com.apple.Preferences",
            "name": "Settings",
            "version": "1.0",
            "type": "system",
            "bundle_path": "/Applications/Preferences.app",
            "pid": 0,
        },
        {
            "bundle_id": "com.apple.mobilesafari",
            "name": "Safari",
            "version": "27.0",
            "type": "system",
            "bundle_path": "/Applications/MobileSafari.app",
            "pid": 311,
        },
        {
            "bundle_id": "com.example.demonotes",
            "name": "Demo Notes",
            "version": "2.1.0",
            "type": "user",
            "bundle_path": "/private/var/containers/Bundle/Application/DEMO-0001/DemoNotes.app",
            "data_path": DEMO_DATA,
            "pid": 402,
        },
    ]


class FakeGuest:
    version = PINNED_VPHONE_VERSION
    udid = "00000000-FAKE"

    def __init__(
        self,
        *,
        missing: frozenset[str] = frozenset(),
        missing_params: frozenset[tuple[str, str]] = frozenset(),
        guest_files: dict[str, bytes] | None = None,
    ) -> None:
        self.catalog: dict[str, Method] = {k: v for k, v in pinned(self.version).items() if k not in missing}
        self.missing_params = missing_params
        self.files = demo_files() if guest_files is None else guest_files
        self.requests: list[dict[str, Any]] = []
        # Each entry spoils one request, in order: drop, drop_mid_reply, not_connected, mid_call_drop, paused,
        # garbage, hang, or bytes to send as they are.
        self.faults: deque[str | bytes] = deque()
        self.method_faults: dict[str, str] = {}
        self.overrides: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}

    # MARK: Connection

    def connect(self, _path: Path, timeout: float) -> socket.socket:
        client, server = socket.socketpair()
        client.settimeout(timeout)
        threading.Thread(target=self.serve, args=(server,), daemon=True).start()
        return client

    def serve(self, connection: socket.socket) -> None:
        with connection:
            try:
                line = bytearray()
                while not line.endswith(b"\n"):
                    chunk = connection.recv(65536)
                    if not chunk:
                        return
                    line += chunk
                request = json.loads(line)
                self.requests.append(request)
                fault = self.method_faults.get(request.get("method", request.get("t")))
                if fault is None and self.faults:
                    fault = self.faults.popleft()
                reply = self._spoil(fault) if fault is not None else self._encode(self.respond(request))
                if fault == "drop_mid_reply":
                    reply = self._encode(self.respond(request))
                    reply = reply[: len(reply) // 2]
                if fault == "hang":
                    time.sleep(2)
                connection.sendall(reply)
            except OSError:
                return

    @staticmethod
    def _encode(reply: dict[str, Any]) -> bytes:
        return json.dumps(reply, ensure_ascii=False).encode() + b"\n"

    def _spoil(self, fault: str | bytes) -> bytes:
        if isinstance(fault, bytes):
            return fault
        messages = {
            "not_connected": "guest not connected",
            "mid_call_drop": "The guest agent is not connected. Wait for it to connect, then try again.",
            "paused": "The guest is paused.",
        }
        if fault in messages:
            return self._encode({"ok": False, "error": messages[fault]})
        return b"this is not json\n" if fault == "garbage" else b""

    # MARK: Requests

    def respond(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            verb = request.get("t")
            if verb == "ping":
                return {"ok": True}
            if verb == "rpc":
                return {
                    "ok": True,
                    "result": self.call(request.get("method", ""), request.get("params") or {}),
                }
            if verb == "screenshot":
                return self._screenshot(request)
            if verb == "pull":
                data = self._file(request["path"])
                Path(request["local"]).write_bytes(data)
                return {
                    "ok": True,
                    "result": {"path": request["path"], "local": request["local"], "size": len(data)},
                }
            return {"ok": False, "error": f"unknown command: {verb}"}
        except GuestRefusal as refusal:
            detail = {"code": refusal.code, "message": str(refusal)}
            return {"ok": False, "error": str(refusal), "guest_error": detail}

    def _screenshot(self, request: dict[str, Any]) -> dict[str, Any]:
        path = Path(request["path"])
        path.write_bytes(_screen(3))
        return {
            "ok": True,
            "path": str(path),
            "result": {
                "screen": {"width": 1179, "height": 2556, "scale": 3, "point_scale": 3},
                "lossless": True,
            },
            # A real phone sends JPEG here. The standard library can only make PNG.
            "image": base64.b64encode(_screen(1)).decode(),
        }

    def call(self, name: str, params: dict[str, Any]) -> dict[str, Any]:
        method = self.catalog.get(name)
        if method is None:
            raise GuestRefusal("not_found", f"Unknown method: {name}")
        self._admit(method, params)
        if name in self.overrides:
            return self.overrides[name](params)
        handler = getattr(self, "_" + name.replace(".", "_"), None)
        if handler is None:
            raise GuestRefusal("unavailable", f"The fake guest has no answer for {name}")
        return handler(params)

    def _admit(self, method: Method, params: dict[str, Any]) -> None:
        for name, value in params.items():
            declared = method.param(name)
            if name == "force" and method.force != "never":
                continue
            if declared is None or (method.name, name) in self.missing_params:
                raise GuestRefusal("invalid_param", f"{method.name} has no param {name}")
            if not isinstance(value, _TYPES[declared.type]) or (
                isinstance(value, bool) and declared.type in {"integer", "number"}
            ):
                raise GuestRefusal("invalid_param", f"{name} must be {declared.type}")
        for declared in method.params:
            if declared.required and declared.name not in params:
                raise GuestRefusal("invalid_param", f"{declared.name} is required")
        if method.force != "never" and params.get("force") is not True:
            raise GuestRefusal("force_required", f"Pass force: true to {method.force_reason or method.name}")

    @staticmethod
    def _paged(rows: list[Any], params: dict[str, Any], key: str) -> dict[str, Any]:
        limit = params.get("limit", 200)
        if not 1 <= limit <= 1000:
            raise GuestRefusal("invalid_param", "limit must be from 1 to 1000")
        try:
            start = int(params.get("cursor", "c0")[1:])
        except ValueError:
            raise GuestRefusal("invalid_param", "cursor is not valid") from None
        page: dict[str, Any] = {key: rows[start : start + limit], "total": len(rows)}
        page["truncated"] = start + limit < len(rows)
        if page["truncated"]:
            page["next_cursor"] = f"c{start + limit}"
        return page

    def _file(self, path: str) -> bytes:
        if path not in self.files:
            raise GuestRefusal("not_found", f"{path}: No such file or directory")
        return self.files[path]

    # MARK: Methods

    def _methods_list(self, _: dict[str, Any]) -> dict[str, Any]:
        return {
            "methods": [
                {
                    "name": m.name,
                    "description": f"{m.name} (fake guest)",
                    "force": m.force,
                    "params": [
                        {"name": p.name, "type": p.type, "required": p.required, "description": ""}
                        for p in m.params
                        if (m.name, p.name) not in self.missing_params
                    ],
                    "result": [
                        {"name": r.name, "type": r.type, "required": not r.optional, "nullable": r.nullable}
                        for r in m.results
                        if not r.hidden
                    ],
                }
                for m in self.catalog.values()
            ]
        }

    def _device_info(self, _: dict[str, Any]) -> dict[str, Any]:
        return {
            "model": "iPhone17,3",
            "ios_version": "27.0.1",
            "ios_build": "24A446",
            "device_name": {"name": "Fake iPhone"},
            "udid": self.udid,
            "battery": {"level": 80, "charging": False},
            "jailbreak": {"installed": False},
            "lock": {"locked": False},
            "screen": {"width": 1179, "height": 2556, "scale": 3},
            "storage": {"free_bytes": 40_000_000_000, "total_bytes": 64_000_000_000},
            "network": {"wifi": True},
            "uptime_seconds": 1234.5,
        }

    def _apps_list(self, params: dict[str, Any]) -> dict[str, Any]:
        wanted = params.get("filter", "all")
        apps = []
        for app in _apps():
            running = app["pid"] > 0
            if wanted in ("system", "user") and app["type"] != wanted or wanted == "running" and not running:
                continue
            state = "running" if running else "not_running"
            apps.append(app | {"state": state, "path": app["bundle_path"]})
        return self._paged(apps, params, "apps")

    def _apps_info(self, params: dict[str, Any]) -> dict[str, Any]:
        for app in _apps():
            if app["bundle_id"] == params["bundle_id"]:
                return {k: v for k, v in app.items() if k != "pid"} | {
                    "running": app["pid"] > 0,
                    "entitlements": {"application-identifier": f"DEMO.{app['bundle_id']}"},
                }
        raise GuestRefusal("not_found", f"No app with bundle id {params['bundle_id']}")

    def _apps_foreground(self, _: dict[str, Any]) -> dict[str, Any]:
        return {
            "bundle_id": "com.example.demonotes",
            "name": "Demo Notes",
            "pid": 402,
            "source": "fake",
            "verified": True,
        }

    def _files_list(self, params: dict[str, Any]) -> dict[str, Any]:
        folder = params["path"].rstrip("/")
        names: dict[str, bytes | None] = {}
        for path, data in self.files.items():
            if path.startswith(folder + "/"):
                first, _, rest = path[len(folder) + 1 :].partition("/")
                names[first] = None if rest else data
        if not names:
            raise GuestRefusal("not_found", f"{params['path']}: No such file or directory")
        entries = [
            {
                "name": name,
                "path": f"{folder}/{name}",
                "type": "dir" if data is None else "file",
                "size": 96 if data is None else len(data),
                "perm": "755" if data is None else "644",
                "mtime": 1798300000.0,
                "link_target_dir": False,
            }
            for name, data in sorted(names.items())
        ]
        return self._paged(entries, params, "entries") | {"path": params["path"]}

    def _files_find(self, params: dict[str, Any]) -> dict[str, Any]:
        root = params["root"].rstrip("/") + "/"
        text = params["pattern"].casefold()
        found = sorted(p for p in self.files if p.startswith(root) and text in p[len(root) :].casefold())
        return self._paged(found, params, "matches") | {"root": params["root"], "pattern": params["pattern"]}

    def _files_read(self, params: dict[str, Any]) -> dict[str, Any]:
        data = self._file(params["path"])
        offset, limit = params.get("offset", 0), params.get("limit", 512 * 1024)
        piece = data[offset : offset + limit]
        reply: dict[str, Any] = {
            "path": params["path"],
            "encoding": "base64",
            "content": base64.b64encode(piece).decode(),
            "size": len(data),
            "total": len(data),
            "truncated": offset + limit < len(data),
        }
        if reply["truncated"]:
            reply["next_offset"] = offset + len(piece)
        return reply

    def _logs_syslog(self, params: dict[str, Any]) -> dict[str, Any]:
        entries = [
            {"process": "SpringBoard", "level": "default", "message": "Demo Notes became active"},
            {
                "process": "DemoNotes",
                "level": "error",
                "message": "Sync failed: password=not-a-real-password",
            },
            {
                "process": "DemoNotes",
                "level": "info",
                "message": "GET /v1/notes Authorization: Bearer not.a.real.one",
            },
        ]
        process, text = params.get("process"), params.get("message_contains")
        entries = [
            e for e in entries if (not process or e["process"] == process) and (not text or text in e["message"])
        ]
        limit = params.get("max_lines", 500)
        return {
            "entries": entries[:limit],
            "count": min(len(entries), limit),
            "seconds": params.get("seconds", 2),
            "source": "fake",
            "truncated": len(entries) > limit,
        }

    def _logs_crashes(self, params: dict[str, Any]) -> dict[str, Any]:
        rows = [
            {
                "path": path,
                "name": posixpath.basename(path),
                "process": posixpath.basename(path).split("-")[0],
                "size": len(data),
                "mtime": 1798300000.0,
            }
            for path, data in self.files.items()
            if path.endswith(".ips")
        ]
        page = self._paged(rows, params, "crashes")
        return page | {"count": len(page["crashes"])}

    def _ui_tree(self, params: dict[str, Any]) -> dict[str, Any]:
        elements = [
            {
                "label": "Demo Notes",
                "role": "header",
                "clickable": False,
                "visible": True,
                "x": 196.0,
                "y": 80.0,
            },
            {
                "label": "New note",
                "role": "button",
                "clickable": True,
                "visible": True,
                "x": 350.0,
                "y": 80.0,
            },
            {
                "label": "Password",
                "role": "secure text field",
                "value": "not-a-real-password",
                "clickable": True,
                "visible": True,
                "x": 196.0,
                "y": 300.0,
            },
            {
                "label": "Hidden",
                "role": "button",
                "clickable": True,
                "visible": False,
                "x": 10.0,
                "y": 2000.0,
            },
        ]
        if params.get("visible_only"):
            elements = [e for e in elements if e["visible"]]
        if params.get("clickable_only"):
            elements = [e for e in elements if e["clickable"]]
        limit = params.get("max_elements", 500)
        return {
            "elements": elements[:limit],
            "count": len(elements[:limit]),
            "truncated": len(elements) > limit,
        }

    def _ui_ocr(self, _: dict[str, Any]) -> dict[str, Any]:
        return {"blocks": [{"text": "Demo Notes", "confidence": 0.98}], "count": 1, "engine": "fake"}
