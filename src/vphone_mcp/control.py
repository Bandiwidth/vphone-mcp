"""Tools that change the phone or read its secrets. Each one is off until the user allows it in the settings.

Every tool here follows the same order: permission, machine, arguments, a look at the phone, then the audit log,
and only then the action itself, sent once.
"""

from __future__ import annotations

import json
import posixpath
import re
import secrets
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .audit import AuditLog
from .confirm import LIFETIME, Confirmations
from .driver import PATIENCE
from .errors import PhoneError
from .guest_path import UPLOAD_FOLDER, check_writable_path
from .inbox import Inbox, check_bundle_id, inspect_app
from .keychain import lock_of
from .machines import Machines
from .permissions import CHANGE, CLIPBOARD, DESTROY, KEYCHAIN_LIST, KEYCHAIN_VALUE
from .phone import Phone, outcome_unknown
from .picture import Picture
from .redact import redact
from .screen import Screens, clear_errors
from .session import Session
from .tools import clean_element, fit, page_rows, pick, selector

_PAGE = 200
_MAX_PAGES = 50
_MAX_TYPED = 200
_MAX_CANDIDATES = 5
_MAX_TEXT_BYTES = 65536
_BLOCKED_SCHEMES = frozenset({"file", "javascript", "data"})
# Closing these restarts the phone's whole interface.
_KEEP_RUNNING = frozenset({"com.apple.springboard", "com.apple.backboardd"})
_KEY = re.compile(r"(?:[a-z]{2,10}\+){0,3}[a-z0-9_-]{1,20}")
# Key names that say nothing about typed text. Any other key is logged without its name.
_LOGGED_KEYS = frozenset(
    {"return", "enter", "tab", "escape", "space", "up", "down", "left", "right", "home", "end", "delete", "backspace"}
)
# Explicit guest availability errors keep their original meaning.
_REAL_FAILURES = frozenset({"phone_unavailable", "phone_permission", "phone_busy"})
# The probe asks the phone not to wait. A refusal after this many seconds can mean that it was too slow to look.
_PROMPT = 5.0
# With these, vphoned refused the touches before the first one. Any other refusal can come after the finger was down.
_NOT_TOUCHED = frozenset({"phone_invalid_param", "phone_invalid_request", "phone_bad_request"})
_SENT = "The touch was sent. That does not mean that it did anything: compare the new screenshot."


class Control:
    def __init__(
        self,
        machines: Machines,
        session: Session,
        inbox: Inbox,
        *,
        audit: AuditLog | None = None,
        confirmations: Confirmations | None = None,
    ) -> None:
        self.machines = machines
        self.session = session
        self.inbox = inbox
        self.screens = Screens(session)
        self.audit = audit or AuditLog(session.root / "audit.jsonl", session.id)
        self._confirmations = confirmations or Confirmations()

    def status(self) -> dict[str, Any]:
        return {
            "permissions": self.machines.permissions.summary(),
            "inbox": str(self.inbox.folder),
            "audit_log": str(self.audit.path),
        }

    def _phone(self, machine: str, permission: str) -> Phone:
        self.machines.permissions.require(permission)
        return self.machines.phone(machine)

    # MARK: Touches by screenshot

    def look(self, machine: str) -> tuple[dict[str, Any], bytes | None, str | None]:
        """The new screenshot after an action."""
        meta, shown = self.screens.after(self.machines.phone(machine))
        meta.pop("machine", None)
        return meta, shown.data if shown else None, shown.kind if shown else None

    def screen_tap(
        self,
        machine: str,
        screenshot_id: str,
        x: float,
        y: float,
        gesture: str,
        seconds: float,
        *,
        match_changed_frame: Callable[[Path], bool] | None = None,
    ) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        picture = self.screens.find(phone, screenshot_id, (x, y))
        waits = {
            "tap": [("down", 100), ("up", 0)],
            "double_tap": [("down", 60), ("up", 120), ("down", 60), ("up", 0)],
            "long_press": [("down", round(seconds * 1000)), ("up", 0)],
        }[gesture]
        across, down = picture.panel(x, y)
        events = [{"phase": phase, "x": across, "y": down, "delay_ms": wait} for phase, wait in waits]
        self._touch(
            "screen_tap",
            phone,
            picture,
            screenshot_id,
            events,
            match_changed_frame=match_changed_frame,
            gesture=gesture,
        )
        return {"machine": machine, "gesture": gesture, "x": x, "y": y, "sent": True, "note": _SENT}

    def screen_swipe(
        self,
        machine: str,
        screenshot_id: str,
        from_x: float,
        from_y: float,
        to_x: float,
        to_y: float,
        seconds: float,
        *,
        match_changed_frame: Callable[[Path], bool] | None = None,
    ) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        picture = self.screens.find(phone, screenshot_id, (from_x, from_y), (to_x, to_y))
        # About 60 moves a second, as a real finger gives.
        steps = max(4, min(600, round(seconds * 60)))
        wait = max(1, round(seconds * 1000 / steps))
        events = []
        for i in range(steps + 1):
            share = i / steps
            across, down = picture.panel(from_x + (to_x - from_x) * share, from_y + (to_y - from_y) * share)
            events.append({"phase": "move" if i else "down", "x": across, "y": down, "delay_ms": wait})
        events.append(events[-1] | {"phase": "up", "delay_ms": 0})
        self._touch("screen_swipe", phone, picture, screenshot_id, events, match_changed_frame=match_changed_frame)
        return {"machine": machine, "from": [from_x, from_y], "to": [to_x, to_y], "sent": True, "note": _SENT}

    def _touch(
        self,
        tool: str,
        phone: Phone,
        picture: Picture,
        picture_id: str,
        events: list[dict[str, Any]],
        *,
        match_changed_frame: Callable[[Path], bool] | None,
        **note: Any,
    ) -> None:
        phone.check_action("input.touch_sequence", {"events": events, "normalized": True})
        self.screens.require_same(phone, picture, match_changed_frame=match_changed_frame)
        self.screens.find(phone, picture_id)
        if phone.picture(picture_id, use=True) is None:
            raise PhoneError(
                "stale_screenshot",
                "Something else was done on the phone meanwhile. Nothing was touched.",
                hint="Take a new screenshot.",
            )
        seconds = sum(event["delay_ms"] for event in events) / 1000
        with self.audit.action(tool, "change", phone.name, **note):
            try:
                phone.act("input.touch_sequence", {"events": events, "normalized": True}, timeout=seconds + PATIENCE)
            except PhoneError as error:
                if error.code.startswith("phone_") and error.code not in _NOT_TOUCHED:
                    raise outcome_unknown(f"The phone said: {error.message}", error.code) from None
                raise

    def screen_auto_lock(self, machine: str, seconds: int) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        before = phone.call("display.auto_lock").get("auto_lock_seconds")
        with self.audit.action("screen_auto_lock", "change", machine, seconds=seconds):
            phone.act("display.auto_lock.set", {"seconds": seconds})
        try:
            now = phone.call("display.auto_lock").get("auto_lock_seconds")
        except PhoneError:
            now = None
        reply = {"machine": machine, "asked_for": seconds, "before": before, "now": now, "took_effect": now == seconds}
        if now != seconds:
            reply["note"] = "The phone does not confirm the new value. The user can set it in the phone's window."
        return reply

    # MARK: Screen

    def ui_tap(
        self, machine: str, text: str | None, identifier: str | None, role: str, match: str, index: int | None
    ) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        with clear_errors(phone):
            return self._tap_by_name(phone, text, identifier, role, match, index)

    def _tap_by_name(
        self, phone: Phone, text: str | None, identifier: str | None, role: str, match: str, index: int | None
    ) -> dict[str, Any]:
        machine = phone.name
        chosen = selector(text, identifier, role, match)
        element = self._probe(phone, chosen, index or 0)
        if element is None:
            raise PhoneError(
                "element_not_found",
                "No element on the screen fits." if not index else f"There is no element with index {index}.",
                hint="Look at screen_text. match=contains finds part of a text, role=element finds things that do "
                "not look clickable.",
            )
        if index is None:
            self._require_only_match(phone, chosen, element)
        params = chosen | {"index": index or 0}
        # The label can be a digit of a passcode, so only its kind is logged.
        with self.audit.action("ui_tap", "change", machine, by="identifier" if identifier else "text"):
            result = phone.act("ui.tap_element", params)
        tapped = result.get("element")
        reply = {"machine": machine, "tapped": result.get("tapped") is True, "element": clean_element(tapped)}
        if not _same_element(element, tapped):
            reply["warning"] = "The screen changed: the phone tapped another element than the one found just before."
        return reply

    @staticmethod
    def _probe(phone: Phone, chosen: dict[str, Any], index: int) -> Any:
        """The match with this number by the phone's own rules, or None."""
        started = time.monotonic()
        try:
            result = phone.call("ui.wait", chosen | {"index": index, "timeout_ms": 0})
        except PhoneError as error:
            unclear = error.code.startswith("phone_") and error.code not in _REAL_FAILURES | {"phone_not_found"}
            if unclear and time.monotonic() - started > _PROMPT:
                raise PhoneError(
                    "too_slow",
                    "The phone was too slow to say which elements fit, so nothing was tapped.",
                    hint="Try again when it answers faster. If screen_text shows only one that fits, give index 0.",
                ) from None
            if error.code == "phone_not_found":
                return None
            raise
        if result.get("found") is False:
            return None
        element = result.get("element")
        if result.get("found") is not True or not isinstance(element, dict) or not element:
            raise PhoneError("bad_reply", "The guest did not confirm whether a matching element exists.")
        return element

    def _require_only_match(self, phone: Phone, chosen: dict[str, Any], first: Any) -> None:
        # vphone itself would silently tap the first of several matches.
        found = [first]
        while len(found) < _MAX_CANDIDATES:
            element = self._probe(phone, chosen, len(found))
            if element is None:
                break
            found.append(element)
        if len(found) > 1:
            raise PhoneError(
                "ambiguous_element",
                "Several elements fit, so nothing was tapped.",
                hint="Call again with the index of the one you mean, or with its identifier.",
                details={"candidates": [{"index": i, "element": clean_element(e)} for i, e in enumerate(found)]},
            )

    @staticmethod
    def _require_on_screen(phone: Phone, *points: tuple[float, float]) -> None:
        screen = phone.call("device.screen")
        width, height = screen.get("width"), screen.get("height")
        if not isinstance(width, (int, float)) or not isinstance(height, (int, float)):
            raise PhoneError("bad_reply", "The phone did not report its screen size.")
        for x, y in points:
            if not (0 <= x < width and 0 <= y < height):
                raise PhoneError(
                    "outside_screen",
                    f"({x:g}, {y:g}) is outside the screen, which is {width:g} by {height:g} points.",
                    hint="Use points, not the pixels of a screenshot. screen_text gives positions in points.",
                )

    def ui_tap_point(self, machine: str, x: float, y: float, gesture: str, seconds: float) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        with clear_errors(phone):
            self._require_on_screen(phone, (x, y))
        method = {"tap": "input.tap", "double_tap": "input.double_tap", "long_press": "input.long_press"}[gesture]
        params = {"x": x, "y": y} | ({"seconds": seconds} if gesture == "long_press" else {})
        with clear_errors(phone), self.audit.action("ui_tap_point", "change", machine, gesture=gesture):
            phone.act(method, params, timeout=seconds + PATIENCE)
        return {"machine": machine, "gesture": gesture, "x": x, "y": y, "unit": "points"}

    def ui_swipe(
        self, machine: str, from_x: float, from_y: float, to_x: float, to_y: float, seconds: float
    ) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        start, end = [from_x, from_y], [to_x, to_y]
        with clear_errors(phone):
            self._require_on_screen(phone, (from_x, from_y), (to_x, to_y))
        with clear_errors(phone), self.audit.action("ui_swipe", "change", machine):
            phone.act("input.swipe", {"from": start, "to": end, "seconds": seconds}, timeout=seconds + PATIENCE)
        return {"machine": machine, "from": start, "to": end, "unit": "points"}

    def ui_type(self, machine: str, text: str, method: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        try:
            size = len(text.encode("utf-8"))
        except UnicodeEncodeError:
            size = 0
        if not 1 <= size <= _MAX_TEXT_BYTES:
            raise PhoneError("invalid_text", f"Give 1 to {_MAX_TEXT_BYTES} bytes of valid text.")
        plain = text.isascii() and text.isprintable()
        if method == "auto":
            method = "keys" if plain and len(text) <= _MAX_TYPED else "paste"
        if method == "keys" and not (plain and len(text) <= 2000):
            raise PhoneError(
                "invalid_text", "Keys can type up to 2000 plain ASCII characters. Use paste for this text."
            )
        with self.audit.action("ui_type", "change", machine, method=method):
            if method == "keys":
                phone.act("input.type", {"text": text}, timeout=len(text) * 0.2 + PATIENCE)
            else:
                phone.act("input.paste", {"text": text})
        return {
            "machine": machine,
            "method": method,
            "characters_sent": len(text),
            "entered": "not confirmed",
            "note": "The phone does not say whether a text field took it. Look at the new screenshot.",
        }

    def ui_press(self, machine: str, button: str | None, key: str | None) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        if (button is None) == (key is None):
            raise PhoneError("invalid_key", "Give either a button or a key.")
        if key is not None and not _KEY.fullmatch(key):
            raise PhoneError("invalid_key", "Give a key such as return, tab, escape, a, or cmd+a.")
        kind, name = ("button", button) if key is None else ("key", key)
        logged = name if button or name in _LOGGED_KEYS else "not logged"
        with self.audit.action("ui_press", "change", machine, **{kind: logged}):
            phone.act(f"input.{kind}", {"name": name})
        return {"machine": machine, kind: name}

    def screen_unlock(self, machine: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        with self.audit.action("screen_unlock", "change", machine):
            result = phone.act("screen.unlock", {"timeout_ms": 60000}, timeout=60 + PATIENCE)
        return {"machine": machine, **pick(result, ("locked", "screen_off", "was_locked", "was_screen_off"))}

    # MARK: Apps

    @staticmethod
    def _find_app(phone: Phone, bundle_id: str, filter: str) -> dict[str, Any] | None:
        for app in _all_pages(phone, "apps.list", {"filter": filter}, "apps"):
            if app.get("bundle_id") == bundle_id:
                return app
        return None

    def app_install(self, machine: str, file: str, replace: bool) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        source = self.inbox.file(file)
        app = inspect_app(source)
        target = f"{UPLOAD_FOLDER}/vphone-mcp-{secrets.token_hex(6)}.ipa"
        phone.check_action("apps.install", {"path": target})
        present = self._find_app(phone, app["bundle_id"], "all")
        if present and not self._find_app(phone, app["bundle_id"], "user"):
            raise PhoneError("system_app", "A system app has this bundle ID, so the file was not installed.")
        if present and not replace:
            raise PhoneError(
                "already_installed",
                f"{app['bundle_id']} is already installed.",
                hint="Set replace to install over it. Ask the user first if its data matters.",
                details={"installed_version": redact(present.get("version")), "file_version": redact(app["version"])},
            )
        with self.audit.action(
            "app_install", "change", machine, file=source.name, bundle_id=app["bundle_id"], replace=bool(present)
        ):
            try:
                self._upload(phone, source, target)
                result = phone.act("apps.install", {"path": target}, timeout=600)
            except PhoneError as error:
                error.details = error.details | {
                    "uploaded_file": target,
                    "uploaded_file_note": "It may still be on the phone. file_delete can remove it.",
                }
                raise
        return {
            "machine": machine,
            "file": source.name,
            "app": redact(app),
            **redact(pick(result, ("bundle_id", "upgraded", "registration", "method", "msg"))),
        }

    def app_launch(self, machine: str, bundle_id: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        check_bundle_id(bundle_id)
        with self.audit.action("app_launch", "change", machine, bundle_id=bundle_id):
            result = phone.act("apps.launch", {"bundle_id": bundle_id})
        shown = redact(pick(result, ("pid", "frontmost_verified", "warning")))
        reply = {"machine": machine, "bundle_id": bundle_id, **shown}
        if result.get("frontmost_verified") is not True:
            note = "The phone could not verify that the app is in front. Take a screenshot before you use it."
            reply |= {"frontmost_verified": False, "note": note}
        return reply

    def app_terminate(self, machine: str, bundle_id: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        if check_bundle_id(bundle_id).lower() in _KEEP_RUNNING:
            raise PhoneError("system_app", "Closing this one would restart the phone's interface.")
        with self.audit.action("app_terminate", "change", machine, bundle_id=bundle_id):
            result = phone.act("apps.terminate", {"bundle_id": bundle_id})
        return {"machine": machine, "bundle_id": bundle_id, **pick(result, ("already_stopped", "pids"))}

    def url_open(self, machine: str, url: str, bundle_id: str | None) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        try:
            parts = urlsplit(url)
            host = parts.hostname
        except ValueError:
            parts, host = urlsplit(""), None
        if not parts.scheme or not url.isprintable() or " " in url or parts.scheme in _BLOCKED_SCHEMES:
            raise PhoneError("invalid_url", "Give a full URL. file:, javascript: and data: URLs are not opened.")
        if bundle_id is not None:
            check_bundle_id(bundle_id)
        # Paths, queries, and all of an app's own URL can carry tokens.
        target = {"scheme": parts.scheme, "host": host if parts.scheme in ("http", "https") else None}
        with self.audit.action("url_open", "change", machine, **target, bundle_id=bundle_id):
            result = phone.act("apps.open_url", {"url": url, "bundle_id": bundle_id})
        note = "The phone took the address. Look at the new screenshot to see whether it is open."
        if "tap open" in str(result.get("msg", "")).casefold():
            note = "It is not open yet: the phone asks whether to open it. Someone must tap Open."
        return {"machine": machine, "sent": True, **redact(pick(result, ("bundle_id", "msg"))), "note": note}

    def app_uninstall(self, machine: str, bundle_id: str, token: str | None) -> dict[str, Any]:
        phone = self._phone(machine, DESTROY)
        action = ("app_uninstall", machine, check_bundle_id(bundle_id))
        expected = self.redeem(token, action, bundle_id=bundle_id)
        if bundle_id.lower().startswith("com.apple."):
            raise PhoneError("system_app", "This server does not uninstall Apple's own apps.")
        phone.check_action("apps.uninstall", {"bundle_id": bundle_id})
        app = self._find_app(phone, bundle_id, "user")
        if app is None:
            raise PhoneError("app_not_found", "No app the user installed has this bundle ID.")
        state = pick(app, ("bundle_id", "name", "version", "path"))
        if token is None:
            return self.preview(action, state, "Uninstalls this app and deletes all of its data on the phone.")
        self.require_unchanged(expected, state)
        with self.audit.action("app_uninstall", "destroy", machine, bundle_id=bundle_id):
            result = phone.act("apps.uninstall", {"bundle_id": bundle_id}, timeout=180)
        return {"machine": machine, "bundle_id": bundle_id, **redact(pick(result, ("uninstalled",)))}

    # MARK: Files

    @staticmethod
    def _entry(phone: Phone, path: str) -> dict[str, Any] | None:
        """The folder's own entry for `path`. vphone has no call that asks for one file."""
        folder, name = posixpath.split(path)
        try:
            entries = _all_pages(phone, "files.list", {"path": folder}, "entries")
        except PhoneError as error:
            if error.code != "phone_not_found":
                raise
            raise PhoneError("folder_not_found", f"There is no folder {folder} on the phone.") from None
        return next((entry for entry in entries if entry.get("name") == name), None)

    def _stat(self, phone: Phone, path: str) -> dict[str, Any] | None:
        """The entry for `path`, after checking where its folder really is, since a link could lead anywhere."""
        folder = posixpath.dirname(path)
        parent = self._entry(phone, folder)
        if parent is None:
            raise PhoneError("folder_not_found", f"There is no folder {folder} on the phone.")
        real = parent.get("resolved_path")
        if not isinstance(real, str):
            raise PhoneError("unsafe_path", f"The phone does not say where {folder} really is, so it was not used.")
        check_writable_path(posixpath.join(real, posixpath.basename(path)), own_uploads=True)
        return self._entry(phone, path)

    def _require_free(self, phone: Phone, path: str) -> None:
        if self._stat(phone, path) is not None:
            raise PhoneError(
                "already_exists",
                f"{path} already exists. This server does not overwrite files.",
                hint="Choose another name.",
            )

    def _require_file(self, phone: Phone, path: str) -> dict[str, Any]:
        entry = self._stat(phone, path)
        if entry is None:
            raise PhoneError("file_not_found", f"There is no {path} on the phone.")
        if entry.get("type") != "file":
            raise PhoneError("not_a_file", f"{path} is not an ordinary file.")
        return entry

    @staticmethod
    def _upload(phone: Phone, source: Path, target: str) -> int:
        size = source.stat().st_size
        if phone.push(source, target) != size:
            raise PhoneError("upload_incomplete", "The phone reports another size than the file has.")
        return size

    def file_upload(self, machine: str, file: str, path: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        target = check_writable_path(path)
        source = self.inbox.file(file)
        self._require_free(phone, target)
        with self.audit.action("file_upload", "change", machine, file=source.name, path=target):
            size = self._upload(phone, source, target)
        return {"machine": machine, "file": source.name, "path": target, "size": size}

    def folder_create(self, machine: str, path: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        target = check_writable_path(path)
        self._require_free(phone, target)
        with self.audit.action("folder_create", "change", machine, path=target):
            phone.act("files.mkdir", {"path": target})
        return {"machine": machine, "path": target}

    def file_move(self, machine: str, source: str, destination: str) -> dict[str, Any]:
        return self._transfer("file_move", "files.rename", machine, source, destination)

    def file_copy(self, machine: str, source: str, destination: str) -> dict[str, Any]:
        return self._transfer("file_copy", "files.copy", machine, source, destination)

    def _transfer(self, tool: str, method: str, machine: str, source: str, destination: str) -> dict[str, Any]:
        phone = self._phone(machine, CHANGE)
        start, end = check_writable_path(source), check_writable_path(destination)
        # Files only: moving a folder such as Library away would break the phone.
        self._require_file(phone, start)
        self._require_free(phone, end)
        with self.audit.action(tool, "change", machine, source=start, destination=end):
            phone.act(method, {"from": start, "to": end}, timeout=300)
        return {"machine": machine, "from": start, "to": end}

    def file_delete(self, machine: str, path: str, token: str | None) -> dict[str, Any]:
        phone = self._phone(machine, DESTROY)
        target = check_writable_path(path, own_uploads=True)
        action = ("file_delete", machine, target)
        expected = self.redeem(token, action, path=target)
        phone.check_action("files.remove", {"path": target})
        entry = self._stat(phone, target)
        if entry is None:
            raise PhoneError("file_not_found", f"There is no {target} on the phone.")
        if entry.get("type") not in ("file", "dir"):
            raise PhoneError("not_a_file", f"{target} is a link or something else that is not a plain file or folder.")
        if entry.get("type") == "dir" and phone.call("files.list", {"path": target, "limit": 1}).get("entries"):
            raise PhoneError("folder_not_empty", "Only empty folders can be deleted. Delete its files first.")
        state = {"path": target, **pick(entry, ("type", "size", "mtime"))}
        if token is None:
            return self.preview(action, state, "Deletes this from the phone. It cannot be undone.")
        self.require_unchanged(expected, state)
        with self.audit.action("file_delete", "destroy", machine, path=target):
            result = phone.act("files.remove", {"path": target})
        return {"machine": machine, "path": target, "removed": result.get("removed") is True}

    # MARK: Confirmation

    def redeem(self, token: str | None, action: tuple[str, str, str], **target: Any) -> Any:
        if token is None:
            return None
        try:
            return self._confirmations.redeem(token, action)
        except PhoneError as error:
            self.audit.refused(action[0], "destroy", action[1], error.code, **target)
            raise

    def preview(self, action: tuple[str, ...], state: dict[str, Any], effect: str) -> dict[str, Any]:
        return {
            "done": False,
            "machine": action[1],
            "effect": effect,
            "target": redact(state),
            "confirmation_token": self._confirmations.issue(action, state),
            "expires_in_seconds": LIFETIME,
            "next": "Show this to the user and ask. Only after their yes, call again with the token.",
        }

    @staticmethod
    def require_unchanged(expected: Any, state: dict[str, Any]) -> None:
        if expected != state:
            raise PhoneError(
                "target_changed",
                "The target is not what the preview showed any more. Nothing was changed.",
                hint="Call again without a token for a new preview.",
            )

    # MARK: Secrets

    def clipboard_read(self, machine: str) -> dict[str, Any]:
        phone = self._phone(machine, CLIPBOARD)
        with self.audit.action("clipboard_read", "secret", machine):
            result = phone.act("clipboard.get")
        text = result.get("text")
        reply = {"machine": machine, **redact(pick(result, ("has_text", "has_image", "types", "items")))}
        if isinstance(text, str) and text:
            reply |= self._save_secret(machine, "clipboard.txt", "clipboard_read", text)
        return reply

    def keychain_list(self, machine: str, kind: str | None, offset: int, limit: int) -> dict[str, Any]:
        phone = self._phone(machine, KEYCHAIN_LIST)
        with self.audit.action("keychain_list", "secret", machine, item_class=kind):
            result = phone.act("keychain.list", {"class": kind}, timeout=120)
        rows = [row for row in page_rows(result, "items") if isinstance(row, dict)]
        fields = ("class", "account", "service", "server", "accessGroup", "valueEncoding")
        shown = fit([redact(pick(row, fields) | {"lock": lock_of(row)}) for row in rows[offset : offset + limit]])
        end = offset + len(shown)
        return {
            "machine": machine,
            "items": shown,
            "total": len(rows),
            "next_offset": end if shown and end < len(rows) else None,
        }

    def keychain_value(
        self, machine: str, kind: str, account: str | None, service: str | None, server: str | None, group: str | None
    ) -> dict[str, Any]:
        phone = self._phone(machine, KEYCHAIN_VALUE)
        if not (account or service or server):
            raise PhoneError("invalid_item", "Name the item by its account, service or server.")
        params = {"class": kind, "account": account, "service": service, "server": server, "group": group}
        with self.audit.action("keychain_value", "secret", machine, item_class=kind):
            result = phone.act("keychain.get", {k: v for k, v in params.items() if v})
        value = result.get("value")
        if not isinstance(value, str):
            raise PhoneError("bad_reply", "The phone did not return a value.")
        if not value:
            return {"machine": machine, "found": True, "note": "The phone returned an empty value."}
        return {"machine": machine, "found": True} | self._save_secret(machine, "value.txt", "keychain_value", value)

    def _save_secret(self, machine: str, name: str, tool: str, value: str) -> dict[str, Any]:
        try:
            path = self.session.new_file(machine, "secrets", name)
            with path.open("x", encoding="utf-8", errors="surrogatepass", newline="") as stream:
                path.chmod(0o600)
                stream.write(value)
            artifact = self.session.record(path, machine=machine, tool=tool, source="secret", secret=True)
        except OSError as error:
            raise PhoneError("save_failed", f"Cannot save to the session folder: {error.strerror}") from None
        return {"artifact": artifact, "note": "The value is only in this file, for the user. Do not open or print it."}


def _all_pages(phone: Phone, method: str, params: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        result = phone.call(method, params | {"limit": _PAGE, "cursor": cursor})
        rows += [row for row in page_rows(result, key) if isinstance(row, dict)]
        cursor = result.get("next_cursor")
        if not cursor:
            if result.get("truncated"):
                break
            return rows
    raise PhoneError("list_too_long", "The phone's list is too long to check completely, so nothing was done.")


def _same_element(before: Any, after: Any) -> bool:
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    return all(json.dumps(before.get(k)) == json.dumps(after.get(k)) for k in ("label", "identifier", "role"))
