"""What each tool does, without any MCP or connection detail."""

from __future__ import annotations

import json
import os
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from . import (
    PINNED_VPHONE_COMMIT,
    PINNED_VPHONE_VERSION,
    PINNED_WINDOWS_VERSION,
    PINNED_WINDOWS_VPHONED_COMMIT,
    PINNED_WINDOWS_VPHONED_VERSION,
    __version__,
    catalog,
)
from .documents import read_document
from .driver import PATIENCE
from .errors import PhoneError
from .guest_path import check_guest_path
from .machines import ENV_ALLOWED, ENV_WINDOWS, Machines
from .permissions import ACTION_METHODS, Permissions
from .phone import READ_ONLY_METHODS, Phone
from .redact import MARK, redact, redact_text
from .session import Session

MAX_REPLY_CHARS = 60_000
MAX_READ_BYTES = 16 << 20
MAX_PULL_BYTES = 512 << 20
MAX_IMAGE_BYTES = 5 << 20

_SELECTOR = ("text", "identifier", "role", "match")

# The vphoned methods behind each tool, with the params it sends and the result fields it relies on.
# The contract test checks all of this against the pinned catalog.
TOOL_METHODS: dict[str, dict[str, tuple[tuple[str, ...], tuple[str, ...]]]] = {
    "app_collect": {
        "apps.info": (("bundle_id",), ("bundle_id", "name", "bundle_path", "data_path", "version", "entitlements")),
        "files.list": (("path", "limit", "cursor"), ("entries", "truncated", "next_cursor")),
        "files.find": (("root", "pattern", "limit", "cursor"), ("matches", "truncated", "next_cursor")),
        "files.read": (("path", "binary", "limit"), ("size", "total")),
    },
    "machine_status": {
        "methods.list": ((), ("methods",)),
        "device.info": (
            (),
            (
                "model",
                "ios_version",
                "ios_build",
                "device_name",
                "jailbreak",
                "lock",
                "battery",
                "screen",
                "storage",
                "uptime_seconds",
            ),
        ),
    },
    "screen_text (tree)": {
        "ui.tree": (("max_elements", "visible_only", "clickable_only"), ("elements", "count", "truncated")),
    },
    "screen_text (ocr)": {"ui.ocr": (("min_confidence",), ("blocks", "count", "engine"))},
    "apps_list": {
        "apps.list": (("filter", "limit", "cursor"), ("apps", "total", "truncated", "next_cursor")),
    },
    "app_info": {"apps.info": (("bundle_id",), ("bundle_id", "name", "bundle_path"))},
    "app_foreground": {"apps.foreground": ((), ("bundle_id", "name", "pid", "source", "verified"))},
    "files_list": {
        "files.list": (("path", "limit", "cursor"), ("entries", "path", "total", "truncated", "next_cursor")),
    },
    "files_find": {
        "files.find": (
            ("root", "pattern", "limit", "cursor"),
            ("matches", "root", "total", "truncated", "next_cursor"),
        ),
    },
    "file_read": {"files.read": (("path", "binary", "limit"), ("size", "total"))},
    "file_pull": {"files.read": (("path", "binary", "limit"), ("size", "total"))},
    "logs_capture": {
        "logs.syslog": (
            ("seconds", "process", "level", "max_lines", "subsystem", "category", "message_contains"),
            ("entries", "count", "seconds", "source", "truncated"),
        ),
    },
    "crashes_list": {
        "logs.crashes": (("bundle_id", "limit", "cursor"), ("crashes", "total", "truncated", "next_cursor")),
    },
    "method_search": {"methods.list": ((), ("methods",))},
    "ui_wait": {
        "ui.wait": (_SELECTOR + ("timeout_ms",), ("found", "element", "waited_ms")),
        "ui.wait_gone": (_SELECTOR + ("timeout_ms",), ("disappeared", "waited_ms")),
    },
    "ui_tap": {
        "ui.wait": (_SELECTOR + ("index", "timeout_ms"), ("found", "element")),
        "ui.tap_element": (_SELECTOR + ("index",), ("element", "tapped")),
    },
    "ui_tap_point": {
        "device.screen": ((), ("width", "height")),
        "input.tap": (("x", "y"), ()),
        "input.double_tap": (("x", "y"), ()),
        "input.long_press": (("x", "y", "seconds"), ()),
    },
    "ui_swipe": {
        "device.screen": ((), ("width", "height")),
        "input.swipe": (("from", "to", "seconds"), ()),
    },
    "ui_type": {"input.type": (("text",), ()), "input.paste": (("text",), ())},
    "ui_press": {"input.button": (("name",), ()), "input.key": (("name",), ())},
    "screen_unlock": {
        "screen.unlock": (("timeout_ms",), ("locked", "screen_off", "was_locked", "was_screen_off")),
    },
    "app_install": {
        "apps.list": (("filter", "limit", "cursor"), ("apps", "truncated", "next_cursor")),
        "apps.install": (("path",), ("bundle_id", "upgraded", "registration", "method", "msg")),
    },
    "app_launch": {"apps.launch": (("bundle_id",), ("pid", "frontmost_verified", "warning"))},
    "app_terminate": {"apps.terminate": (("bundle_id",), ("already_stopped", "pids"))},
    "url_open": {"apps.open_url": (("url", "bundle_id"), ("bundle_id", "msg"))},
    "file_upload": {"files.list": (("path", "limit", "cursor"), ("entries", "truncated", "next_cursor"))},
    "folder_create": {
        "files.list": (("path", "limit", "cursor"), ("entries", "truncated", "next_cursor")),
        "files.mkdir": (("path",), ()),
    },
    "file_move": {
        "files.list": (("path", "limit", "cursor"), ("entries", "truncated", "next_cursor")),
        "files.rename": (("from", "to"), ()),
    },
    "file_copy": {
        "files.list": (("path", "limit", "cursor"), ("entries", "truncated", "next_cursor")),
        "files.copy": (("from", "to"), ()),
    },
    "file_delete": {
        "files.list": (("path", "limit", "cursor"), ("entries", "truncated", "next_cursor")),
        "files.remove": (("path",), ("removed",)),
    },
    "app_uninstall": {
        "apps.list": (("filter", "limit", "cursor"), ("apps", "truncated", "next_cursor")),
        "apps.uninstall": (("bundle_id",), ("uninstalled",)),
    },
    "capture_start": {
        "security.ca_list": ((), ("anchors",)),
        "security.ca_install": (("pem",), ("sha256",)),
    },
    "capture_stop": {
        "security.ca_list": ((), ("anchors",)),
        "security.ca_remove": (("sha256",), ("removed",)),
    },
    "clipboard_read": {"clipboard.get": ((), ("text", "has_text", "has_image", "types", "items"))},
    "keychain_list": {"keychain.list": (("class",), ("items",))},
    "keychain_value": {"keychain.get": (("class", "account", "service", "server", "group"), ("value",))},
}


def pick(source: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    return {name: source[name] for name in names if name in source}


def page_rows(result: dict[str, Any], key: str) -> list[Any]:
    rows = result.get(key)
    return rows if isinstance(rows, list) else []


def fit(rows: list[Any], budget: int = MAX_REPLY_CHARS) -> list[Any]:
    kept, used = [], 0
    for row in rows:
        used += len(json.dumps(row, ensure_ascii=False))
        if used > budget:
            break
        kept.append(row)
    return kept


def clean_element(row: Any) -> Any:
    if not isinstance(row, dict):
        return redact(row)
    clean = redact({k: v for k, v in row.items() if v not in (None, "")})
    labels = " ".join(str(row.get(k, "")) for k in ("role", "label", "identifier", "placeholder")).casefold()
    if "value" in clean and any(word in labels for word in ("secure", "password", "passcode")):
        clean["value"] = MARK
    return clean


def in_front(row: Any) -> dict[str, Any]:
    """The phone's answer about the app in front. One it did not verify is set apart, so nobody takes it as a fact."""
    if isinstance(row, dict) and row.get("verified") is True:
        return row
    return {
        "verified": False,
        "unverified_answer": row,
        "warning": "The phone could not verify which app is in front, so this is not known. While it starts, it names "
        "the Home Screen even if that is not shown yet. Take a screenshot.",
    }


def selector(text: str | None, identifier: str | None, role: str, match: str) -> dict[str, Any]:
    if bool(text and text.strip()) == bool(identifier and identifier.strip()) or not role.strip():
        raise PhoneError("invalid_selector", "Give either text or an identifier, not both, and a role.")
    name = {"identifier": identifier} if identifier else {"text": text}
    return name | {"role": role, "match": match}


def _image_type(data: bytes) -> str | None:
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    return None


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


class Tools:
    def __init__(self, machines: Machines, session: Session) -> None:
        self.machines = machines
        self.session = session
        self._texts: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._texts_lock = threading.Lock()

    # MARK: Server and machines

    def server_status(self) -> dict[str, Any]:
        library = self.machines.library
        return {
            "server_version": __version__,
            "read_only": self.machines.permissions == Permissions(),
            "pinned_vphone": {"version": PINNED_VPHONE_VERSION, "commit": PINNED_VPHONE_COMMIT},
            "pinned_vphone_windows": {
                "version": PINNED_WINDOWS_VERSION,
                "vphoned_version": PINNED_WINDOWS_VPHONED_VERSION,
                "vphoned_commit": PINNED_WINDOWS_VPHONED_COMMIT,
            },
            "library": {"path": str(library), "exists": library.is_dir()},
            "allowed_machines": list(self.machines.allowed),
            "allowlist_settings": [ENV_ALLOWED, ENV_WINDOWS],
            "session": {"id": self.session.id, "folder": str(self.session.folder)},
        }

    def machines_list(self) -> dict[str, Any]:
        return self.machines.listing()

    def machine_status(self, machine: str) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        version = self.machines.bundle_version(machine)
        status: dict[str, Any] = {
            "machine": machine,
            "connection": phone.driver.kind,
            "vphone_version": version,
            "pinned_version": phone.driver.pinned_version,
            "matches_pinned_version": None if version is None else version == phone.driver.pinned_version,
        }
        try:
            phone.ping()
        except PhoneError as error:
            return status | {"reachable": False, "problem": error.to_dict()}
        status["reachable"] = True
        try:
            live = set(phone.methods(refresh=True))
        except PhoneError as error:
            status["methods"] = {"problem": error.to_dict()}
        else:
            known = set(catalog.pinned(phone.driver.pinned_version))
            needs = TOOL_METHODS | phone.driver.tool_methods
            status["methods"] = {
                "count": len(live),
                "missing_compared_with_pinned": sorted(known - live),
                "new_compared_with_pinned": sorted(live - known),
            }
            status["unsupported_tools"] = sorted(
                {tool for tool, methods in needs.items() if not set(methods) <= live} | set(phone.driver.lacks)
            )
        try:
            info = phone.call("device.info")
        except PhoneError as error:
            status["device"] = {"problem": error.to_dict()}
        else:
            status["device"] = redact(pick(info, TOOL_METHODS["machine_status"]["device.info"][1]))
        return status

    def method_search(self, query: str, machine: str | None, limit: int) -> dict[str, Any]:
        words = query.casefold().split()
        pinned = catalog.pinned()
        if machine is not None:
            phone = self.machines.phone(machine)
            pinned = catalog.pinned(phone.driver.pinned_version)
            live = phone.methods()
            rows = [
                {
                    "name": name,
                    "description": row.get("description"),
                    "force": row.get("force"),
                    "params": [
                        pick(p, ("name", "type", "required")) for p in page_rows(row, "params") if isinstance(p, dict)
                    ],
                }
                for name, row in live.items()
            ]
            source = f"methods.list on {machine}"
        else:
            rows = [
                {
                    "name": m.name,
                    "description": None,
                    "force": m.force,
                    "params": [{"name": p.name, "type": p.type, "required": p.required} for p in m.params],
                }
                for m in pinned.values()
            ]
            source = f"vphone {PINNED_VPHONE_VERSION} reference; pass machine to see what that phone offers"
        for row in rows:
            entry = pinned.get(row["name"])
            row["changes_state"] = entry.is_mutating if entry else None
            row["used_by_this_server"] = row["name"] in READ_ONLY_METHODS or self.machines.permissions.allows(
                ACTION_METHODS.get(row["name"], "none")
            )
        found = [r for r in rows if all(w in f"{r['name']} {r['description'] or ''}".casefold() for w in words)]
        found.sort(key=lambda r: r["name"])
        return {"source": source, "total": len(found), "methods": fit(redact(found[:limit]))}

    # MARK: Screen

    def screenshot(self, machine: str, full_resolution: bool) -> tuple[dict[str, Any], bytes | None, str | None]:
        phone = self.machines.phone(machine)
        path = self.session.new_file(machine, "screenshots", f"screen{phone.driver.image_suffix}")
        capture = phone.screenshot(path)
        artifact = self.session.record(path, machine=machine, tool="screenshot", source="screen")
        image = capture.preview
        note = None
        if full_resolution or image is None or _image_type(image) is None:
            image = path.read_bytes() if artifact["size"] <= MAX_IMAGE_BYTES else capture.preview
            if artifact["size"] > MAX_IMAGE_BYTES:
                note = "The full image is too large to attach. It is saved at the artifact path."
        kind = _image_type(image) if image else None
        meta = {
            "machine": machine,
            "width": capture.width,
            "height": capture.height,
            **(capture.details or {}),
            "attached": "none" if kind is None else "preview" if image is capture.preview else "full",
            "artifact": artifact,
        }
        if note:
            meta["note"] = note
        return meta, image if kind else None, kind

    def screen_text(
        self, machine: str, mode: str, max_elements: int, visible_only: bool, clickable_only: bool
    ) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        if mode == "ocr":
            result = phone.call("ui.ocr")
            rows, extra = page_rows(result, "blocks"), pick(result, ("count", "engine"))
        else:
            result = phone.call(
                "ui.tree",
                {
                    "max_elements": max_elements,
                    "visible_only": visible_only or None,
                    "clickable_only": clickable_only or None,
                },
            )
            rows, extra = page_rows(result, "elements"), pick(result, ("count", "truncated", "foreground_after"))
            if "foreground_after" in extra:
                extra["foreground_after"] = in_front(extra["foreground_after"])
        clean = [clean_element(row) for row in rows]
        kept = fit(clean)
        return {
            "machine": machine,
            "mode": mode,
            **redact(extra),
            "items": kept,
            "omitted_from_reply": len(clean) - len(kept),
        }

    def ui_wait(
        self,
        machine: str,
        text: str | None,
        identifier: str | None,
        role: str,
        match: str,
        gone: bool,
        seconds: float,
    ) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        params = selector(text, identifier, role, match) | {"timeout_ms": round(seconds * 1000)}
        method = "ui.wait_gone" if gone else "ui.wait"
        try:
            result = phone.call(method, params, timeout=seconds + PATIENCE)
        except PhoneError as error:
            if error.code not in ("phone_not_found", "phone_timeout"):
                raise
            result = {}
        reply = {
            "machine": machine,
            "waited_for": "gone" if gone else "shown",
            "happened": result.get("disappeared" if gone else "found") is True,
        }
        if not gone and isinstance(result.get("element"), dict) and result["element"]:
            reply["element"] = clean_element(result["element"])
        return reply | pick(result, ("waited_ms",))

    # MARK: Apps

    def apps_list(self, machine: str, filter: str, limit: int, cursor: str | None) -> dict[str, Any]:
        result = self.machines.phone(machine).call("apps.list", {"filter": filter, "limit": limit, "cursor": cursor})
        fields = ("bundle_id", "name", "version", "type", "state", "pid", "path")
        apps = [pick(app, fields) for app in page_rows(result, "apps") if isinstance(app, dict)]
        return self._page(machine, result, apps=apps)

    def app_info(self, machine: str, bundle_id: str) -> dict[str, Any]:
        return redact(self.machines.phone(machine).call("apps.info", {"bundle_id": bundle_id}))

    def app_foreground(self, machine: str) -> dict[str, Any]:
        return redact(in_front(self.machines.phone(machine).call("apps.foreground")))

    # MARK: Files

    def files_list(self, machine: str, path: str, limit: int, cursor: str | None) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        clean = check_guest_path(path)
        result = phone.call("files.list", {"path": clean, "limit": limit, "cursor": cursor})
        fields = ("name", "path", "type", "size", "perm", "mtime", "resolved_path")
        entries = [pick(e, fields) for e in page_rows(result, "entries") if isinstance(e, dict)]
        return self._page(machine, result, path=clean, entries=entries)

    def files_find(self, machine: str, root: str, pattern: str, limit: int, cursor: str | None) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        clean = check_guest_path(root)
        result = phone.call(
            "files.find", {"root": clean, "pattern": pattern, "limit": limit, "cursor": cursor}, timeout=120
        )
        return self._page(machine, result, root=clean, matches=page_rows(result, "matches"))

    def file_pull(self, machine: str, path: str) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        clean = check_guest_path(path)
        _, artifact = self._pull(phone, clean, MAX_PULL_BYTES, "file_pull")
        return {
            "machine": machine,
            "path": clean,
            "artifact": artifact,
            "note": "The saved file is raw and may contain secrets. Do not print its contents.",
        }

    def file_read(self, machine: str, path: str, offset: int, max_chars: int) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        clean = check_guest_path(path)
        key = (machine, clean)
        with self._texts_lock:
            entry = self._texts.get(key) if offset else None
        if entry is None:
            local, artifact = self._pull(phone, clean, MAX_READ_BYTES, "file_read")
            kind, text = self._to_text(local.read_bytes())
            entry = {"kind": kind, "text": text, "artifact": artifact}
            with self._texts_lock:
                self._texts[key] = entry
                self._texts.move_to_end(key)
                while len(self._texts) > 4:
                    self._texts.popitem(last=False)
        head = {"machine": machine, "path": clean, "kind": entry["kind"], "artifact": entry["artifact"]}
        text = entry["text"]
        if text is None:
            return head | {"content": None, "note": "Binary file. Only its size and hash are shown."}
        end = offset + max_chars
        return head | {
            "content": text[offset:end],
            "offset": offset,
            "total_chars": len(text),
            "next_offset": end if end < len(text) else None,
        }

    @staticmethod
    def _to_text(data: bytes) -> tuple[str, str | None]:
        """Redact the whole file before paging, so a secret split over two pages cannot slip through."""
        kind, value = read_document(data)
        if kind in ("plist", "json"):
            try:
                return kind, json.dumps(redact(_jsonable(value)), ensure_ascii=False, indent=1)
            except (ValueError, RecursionError):
                # Nested too deeply to show as a value.
                kind, value = read_document(data, structured=False)
        return kind, None if value is None else redact_text(value)

    def _pull(self, phone: Phone, path: str, limit: int, tool: str) -> tuple[Path, dict[str, Any]]:
        probe = phone.call("files.read", {"path": path, "binary": True, "limit": 1})
        size = probe.get("total", probe.get("size"))
        if not isinstance(size, int):
            raise PhoneError("bad_reply", "The phone did not report the file's size.")
        if size > limit:
            raise PhoneError(
                "file_too_large",
                f"The file is {size} bytes and this tool's limit is {limit}.",
                hint="Use file_pull to save it on disk." if tool == "file_read" and size <= MAX_PULL_BYTES else None,
            )
        local = self.session.new_file(phone.name, "files", os.path.basename(path))
        # The file can grow after the check, so the saved size counts too.
        if phone.pull(path, local) > limit:
            local.unlink()
            raise PhoneError("file_too_large", "The file grew past the limit while it was copied.")
        return local, self.session.record(local, machine=phone.name, tool=tool, source=path)

    # MARK: Logs

    def logs_capture(
        self,
        machine: str,
        seconds: float,
        process: str | None,
        level: str | None,
        max_lines: int,
        subsystem: str | None,
        category: str | None,
        message_contains: str | None,
    ) -> dict[str, Any]:
        params = {
            "seconds": seconds,
            "process": process,
            "level": level,
            "max_lines": max_lines,
            "subsystem": subsystem,
            "category": category,
            "message_contains": message_contains,
        }
        result = self.machines.phone(machine).call("logs.syslog", params, timeout=seconds + PATIENCE)
        entries = page_rows(result, "entries")
        path = self.session.new_file(machine, "logs", "syslog.jsonl")
        with path.open("w", encoding="utf-8", newline="\n") as stream:
            path.chmod(0o600)
            for entry in entries:
                stream.write(json.dumps(entry, ensure_ascii=False) + "\n")
        artifact = self.session.record(path, machine=machine, tool="logs_capture", source="logs.syslog")
        clean = redact(entries)
        kept = fit(clean)
        return {
            "machine": machine,
            **redact(pick(result, ("seconds", "source", "truncated"))),
            "count": len(entries),
            "entries": kept,
            "omitted_from_reply": len(clean) - len(kept),
            "artifact": artifact,
        }

    def crashes_list(self, machine: str, bundle_id: str | None, limit: int, cursor: str | None) -> dict[str, Any]:
        result = self.machines.phone(machine).call(
            "logs.crashes", {"bundle_id": bundle_id, "limit": limit, "cursor": cursor}
        )
        return self._page(machine, result, crashes=page_rows(result, "crashes"))

    @staticmethod
    def _page(machine: str, result: dict[str, Any], **rows: Any) -> dict[str, Any]:
        # The cursor is opaque and must come back unchanged, so it is not redacted.
        return {"machine": machine, **redact(rows), **pick(result, ("total", "truncated", "next_cursor"))}
