"""What each tool does, without any MCP or connection detail."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from ipaddress import ip_address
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
    ocr,
)
from .documents import read_document
from .driver import PATIENCE
from .errors import PhoneError
from .guest_path import check_guest_path
from .machines import ENV_ALLOWED, ENV_WINDOWS, Machines
from .permissions import ACTION_METHODS, Permissions
from .phone import READ_ONLY_METHODS, Phone
from .picture import Shown
from .redact import MARK, redact, redact_text
from .screen import Screens, clear_errors, lacks_positions, lock_state, no_positions
from .session import Session
from .support import MAC_ONLY, platforms

MAX_REPLY_CHARS = 60_000
MAX_READ_BYTES = 16 << 20
MAX_PULL_BYTES = 512 << 20
_POLL_SECONDS = 1.0

_SELECTOR = ("text", "identifier", "role", "match")
_INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,32}")

# Reads the text in a saved image, or returns None where this computer cannot.
ReadImage = Callable[[Path], list[dict[str, Any]] | None]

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
    "network_info": {"device.network": ((), ("addresses",))},
    "screenshot (for touches)": {
        "device.info": ((), ("lock",)),
        "display.orientation": ((), ("degrees", "fold_angle")),
    },
    "screen_element": {"ui.element_at": (("x", "y"), ("element",))},
    "app_type": {
        "ui.element.attributes": (
            ("identifier", "match"),
            ("identifier", "pid", "enabled", "focused", "role", "value"),
        ),
    },
    "screen_tap": {
        "device.info": ((), ("lock",)),
        "display.orientation": ((), ("degrees", "fold_angle")),
        "input.touch_sequence": (("events", "normalized"), ("finger_down",)),
    },
    "screen_swipe": {
        "device.info": ((), ("lock",)),
        "display.orientation": ((), ("degrees", "fold_angle")),
        "input.touch_sequence": (("events", "normalized"), ("finger_down",)),
    },
    "screen_auto_lock": {
        "display.auto_lock": ((), ("auto_lock_seconds",)),
        "display.auto_lock.set": (("seconds",), ()),
    },
    "screen_text (tree)": {
        "ui.tree": (
            ("max_elements", "visible_only", "clickable_only", "nested", "timeout_ms"),
            ("elements", "count", "truncated", "roots", "status"),
        ),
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
        "ui.tree": (("max_elements", "nested", "timeout_ms"), ("roots", "status", "truncated")),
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


def _nested(phone: Phone) -> tuple[list[dict[str, Any]], bool, dict[str, Any]]:
    """What is in the app in front, from a list without verified positions, and whether that list is complete."""
    result = phone.call("ui.tree", {"nested": True, "max_elements": 2000, "timeout_ms": 10000})
    rows: list[dict[str, Any]] = []
    waiting = [(node, 0) for node in reversed(page_rows(result, "roots"))]
    while waiting:
        node, depth = waiting.pop()
        if not isinstance(node, dict):
            continue
        # The phone's own positions here are not checked by it, so they are left out.
        if row := {k: node[k] for k in ("label", "identifier", "role") if isinstance(node.get(k), str) and node[k]}:
            rows.append(row | {"depth": depth})
        waiting += [(child, depth + 1) for child in reversed(page_rows(node, "children"))]
    if not rows and result.get("status") != "complete":
        raise no_positions("Nothing can be read by name here.")
    return rows, result.get("status") == "complete" and result.get("truncated") is not True, result


def _fits(row: dict[str, Any], text: str | None, identifier: str | None, role: str, match: str) -> bool:
    wanted = (identifier or text or "").casefold()
    names = ("identifier", "label") if identifier else ("label", "identifier")
    texts = [str(row.get(name, "")).casefold() for name in names]
    right_role = role == "element" or str(row.get("role", "")).casefold() == role.casefold()
    return right_role and any(wanted == t if match == "exact" else wanted in t for t in texts)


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
    def __init__(self, machines: Machines, session: Session, *, read_image: ReadImage = ocr.read_image) -> None:
        self.machines = machines
        self.session = session
        self.screens = Screens(session)
        self._read_image = read_image
        self._texts: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._texts_lock = threading.Lock()

    # MARK: Server and machines

    def server_status(self) -> dict[str, Any]:
        library = self.machines.library
        return {
            "server_version": __version__,
            "read_only": self.machines.permissions == Permissions(),
            "platforms": platforms(),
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
            "support": phone.driver.support,
            "vphone_version": version,
            "pinned_version": phone.driver.pinned_version,
            "matches_pinned_version": None if version is None else version == phone.driver.pinned_version,
        }
        platform_limits = MAC_ONLY if machine in self.machines.windows else frozenset()
        status["unsupported_tools"] = sorted(set(phone.driver.lacks) | platform_limits)
        try:
            unwell = phone.ping()
        except PhoneError as error:
            return status | {"reachable": False, "problem": error.to_dict()}
        status["reachable"] = True
        if unwell:
            note = "The phone answers, but its own health check does not finish. The other tools can still work."
            status["health"] = unwell.to_dict() | {"note": note}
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
                {tool for tool, methods in needs.items() if not set(methods) <= live} | set(status["unsupported_tools"])
            )
        try:
            info = phone.call("device.info")
        except PhoneError as error:
            status["device"] = {"problem": error.to_dict()}
        else:
            status["device"] = redact(pick(info, TOOL_METHODS["machine_status"]["device.info"][1]))
        return status

    def network_info(self, machine: str) -> dict[str, Any]:
        """Report IP addresses that the guest currently assigns to interfaces."""
        phone = self.machines.phone(machine)
        addresses = phone.call("device.network").get("addresses")
        if not isinstance(addresses, list):
            raise PhoneError("bad_reply", "The guest did not report a list of network addresses.")
        rows = []
        seen = set()
        for entry in addresses:
            if isinstance(entry, str):
                fields = entry.split(maxsplit=1)
                if len(fields) != 2:
                    continue
                interface, address = fields
            elif isinstance(entry, dict):
                interface, address = entry.get("interface"), entry.get("address")
            else:
                continue
            if not isinstance(interface, str) or not _INTERFACE.fullmatch(interface):
                continue
            if not isinstance(address, str) or len(address) > 80:
                continue
            _, scope_marker, scope = address.partition("%")
            if scope_marker and not _INTERFACE.fullmatch(scope):
                continue
            try:
                ip = ip_address(address)
            except ValueError:
                continue
            key = (interface, str(ip))
            if key not in seen:
                seen.add(key)
                rows.append({"interface": interface, "family": f"IPv{ip.version}", "address": str(ip)})
        return {
            "machine": machine,
            "source": "device.network",
            "addresses": rows[:200],
            "total": len(rows),
            "truncated": len(rows) > 200,
        }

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

    def screenshot(
        self, machine: str, full_resolution: bool, grid: bool = False
    ) -> tuple[dict[str, Any], bytes | None, str | None]:
        meta, shown = self.screens.take(self.machines.phone(machine), full=full_resolution, grid=grid)
        return meta, shown.data if shown else None, shown.kind if shown else None

    def screen_text(
        self, machine: str, mode: str, max_elements: int, visible_only: bool, clickable_only: bool
    ) -> dict[str, Any]:
        phone = self.machines.phone(machine)
        with clear_errors(phone):
            if mode == "ocr":
                return self._recognized(phone)
            params = {
                "max_elements": max_elements,
                "visible_only": visible_only or None,
                "clickable_only": clickable_only or None,
            }
            try:
                result = phone.call("ui.tree", params)
            except PhoneError as error:
                if not lacks_positions(error):
                    raise
                return self._without_positions(phone, max_elements)
        extra = pick(result, ("count", "truncated", "foreground_after"))
        if "foreground_after" in extra:
            extra["foreground_after"] = in_front(extra["foreground_after"])
        return self._screen_rows(machine, mode, extra, page_rows(result, "elements"))

    @staticmethod
    def _screen_rows(machine: str, mode: str, extra: dict[str, Any], rows: list[Any]) -> dict[str, Any]:
        clean = [clean_element(row) for row in rows]
        kept = fit(clean)
        left_out = len(clean) - len(kept)
        return {"machine": machine, "mode": mode, **redact(extra), "items": kept, "omitted_from_reply": left_out}

    def _without_positions(self, phone: Phone, max_elements: int) -> dict[str, Any]:
        try:
            rows, complete, result = _nested(phone)
        except PhoneError as error:
            if error.code == "phone_unavailable":
                raise no_positions("Nothing can be read by name here.") from None
            raise
        note = (
            "This phone gives no verified positions, so these come without. Things outside the visible part are in "
            "the list, too, and the filters were not used. To tap one: mode=ocr or a screenshot, then screen_tap."
        )
        extra = {"count": len(rows), "truncated": not complete or len(rows) > max_elements, "note": note}
        if "foreground_after" in result:
            extra["foreground_after"] = in_front(result["foreground_after"])
        return self._screen_rows(phone.name, "tree", extra, rows[:max_elements])

    def _recognized(self, phone: Phone) -> dict[str, Any]:
        """Text with its place in a new screenshot, read on this computer. Otherwise the phone's own, if it can."""
        meta, shown = self.screens.take(phone)
        rows = self.recognize_capture(meta, shown)
        if rows is None:
            result = phone.call("ui.ocr")
            extra = pick(result, ("count", "engine")) | {"note": "Read by the phone. Its positions fit no screenshot."}
            return self._screen_rows(phone.name, "ocr", extra, page_rows(result, "blocks"))
        names = ("screenshot_id", "not_for_touches", "screen", "artifact")
        note = "x and y are the middle of each text, for screen_tap with this screenshot_id. Small text can be missed."
        extra = pick(meta, names) | {"count": len(rows), "engine": "this computer", "note": note}
        return self._screen_rows(phone.name, "ocr", extra, rows)

    def recognize_capture(self, meta: dict[str, Any], shown: Shown | None) -> list[dict[str, Any]] | None:
        """Host OCR tied to these screenshot pixels."""
        if shown is None:
            return None
        try:
            lines = self._read_image(Path(meta["artifact"]["path"]))
        except PhoneError:
            return None
        if lines is None:
            return None
        return [
            {
                "text": line["text"],
                "x": round((line["x"] + line["width"] / 2) * shown.width),
                "y": round((line["y"] + line["height"] / 2) * shown.height),
                "width": round(line["width"] * shown.width),
                "height": round(line["height"] * shown.height),
            }
            for line in lines
        ]

    def screen_element(self, machine: str, screenshot_id: str, x: float, y: float) -> dict[str, Any]:
        """What the phone's accessibility names at a place in a screenshot."""
        phone = self.machines.phone(machine)
        picture = self.screens.find(phone, screenshot_id, (x, y))
        if not picture.scale:
            raise PhoneError("not_supported", "The phone did not say how its pixels and points fit together.")
        across, down = picture.upright(x, y)
        width, height = picture.full
        point = {"x": across * width / picture.scale, "y": down * height / picture.scale}
        with clear_errors(phone):
            result = phone.call("ui.element_at", point)
        return {
            "machine": machine,
            "element": clean_element(result.get("element")),
            "note": "This is what the phone names there now. Compare it with the screenshot.",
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
        chosen = selector(text, identifier, role, match)
        method = "ui.wait_gone" if gone else "ui.wait"
        started = time.monotonic()
        with clear_errors(phone):
            try:
                result = phone.call(method, chosen | {"timeout_ms": round(seconds * 1000)}, timeout=seconds + PATIENCE)
            except PhoneError as error:
                if lacks_positions(error):
                    until = started + seconds
                    return self._wait_without_positions(phone, text, identifier, role, match, gone, until)
                if error.code not in ("phone_not_found", "phone_timeout"):
                    raise
                result = {}
        reply = {
            "machine": machine,
            "waited_for": "gone" if gone else "shown",
            "happened": result.get("disappeared" if gone else "found") is True,
            "source": "guest_ui",
        }
        if not reply["happened"] and (state := lock_state(phone)) and any(state.values()):
            reply["screen"] = state
        if not gone and isinstance(result.get("element"), dict) and result["element"]:
            reply["element"] = clean_element(result["element"])
        return reply | pick(result, ("waited_ms",))

    @staticmethod
    def _wait_without_positions(
        phone: Phone, text: str | None, identifier: str | None, role: str, match: str, gone: bool, until: float
    ) -> dict[str, Any]:
        if role == "control":
            raise no_positions("It cannot say what can be tapped either.")
        while True:
            try:
                rows, complete, _ = _nested(phone)
            except PhoneError as error:
                if error.code == "phone_unavailable":
                    raise no_positions("Nothing can be read by name here.") from None
                raise
            found = next((row for row in rows if _fits(row, text, identifier, role, match)), None)
            # Missing from a list that was cut short is not gone.
            happened = found is None and complete if gone else found is not None
            if happened or time.monotonic() >= until:
                break
            time.sleep(min(_POLL_SECONDS, max(0.0, until - time.monotonic())))
        note = "The guest tree gives no verified positions. The result describes tree membership."
        reply = {
            "machine": phone.name,
            "waited_for": "gone" if gone else "shown",
            "happened": happened,
            "source": "unpositioned_tree",
            "visibility_verified": False,
            "present_in_tree": True if found else False if complete else None,
            "note": note,
        }
        if gone and found is None and not complete:
            reply["note"] = f"{note} It was not found, but the list was cut short, so that is not certain."
        return reply | ({"element": clean_element(found)} if found and not gone else {})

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
        nothing = (
            "No line arrived. That does not mean that nothing happened: the phone's agent may not be allowed to "
            "listen, and it does not say so. Try once with 20 to 30 seconds and no filter while an app is opened. If "
            "that is empty, too, this phone gives no logs. crashes_list still works."
        )
        return {
            "machine": machine,
            **redact(pick(result, ("seconds", "source", "truncated"))),
            "count": len(entries),
            **({} if entries else {"note": nothing}),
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
