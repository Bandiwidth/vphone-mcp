"""App-scoped observations, single-step actions and local journey evidence."""

from __future__ import annotations

import hashlib
import json
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .control import Control
from .errors import PhoneError
from .inbox import check_bundle_id
from .permissions import CHANGE
from .phone import Phone
from .picture import Picture, ScreenClock, Shown, changed_pixels, prepare
from .redact import redact
from .screen import Screens, foreground_identity
from .session import Session
from .tools import Tools

Row = dict[str, Any]
_TEXT_ROLES = {"textfield", "textview", "textarea", "searchfield", "axtextfield", "axtextarea"}


@dataclass(frozen=True)
class Observation:
    id: str
    bundle_id: str
    screen_id: str
    labels: dict[str, set[str]]
    comparable_sources: set[str]
    artifact: str
    clock: ScreenClock | None


class Navigation:
    def __init__(self, tools: Tools, control: Control) -> None:
        self.tools = tools
        self.control = control
        self.session = tools.session
        self._latest: dict[str, Observation] = {}

    def observe(self, machine: str, bundle_id: str) -> tuple[Row, Shown | None]:
        check_bundle_id(bundle_id)
        phone = self.tools.machines.phone(machine)
        self._latest.pop(machine, None)
        foreground = foreground_identity(phone)
        if not foreground or foreground[0] != bundle_id:
            return {"bundle_id": bundle_id, "status": "blocked", "reason": "foreground_unverified"}, None
        meta, shown = self.tools.screens.take(phone, bundle_id=bundle_id)
        screen_id = meta.get("screenshot_id")
        if not screen_id:
            return {"bundle_id": bundle_id, "status": "blocked", "reason": meta.get("not_for_touches")}, None
        picture = Screens.find(phone, screen_id)
        items: list[Row] = []
        try:
            tree = self.tools.screen_text(machine, "tree", 100, True, False)
        except PhoneError:
            tree = {}
        if "note" not in tree:
            items = [item for item in tree.get("items", []) if isinstance(item, dict)]
        lines = self.tools.recognize_capture(meta, shown)
        if foreground_identity(phone) != picture.foreground:
            phone.picture(screen_id, use=True)
            return {"bundle_id": bundle_id, "status": "context_changed"}, None
        visible_text: dict[str, set[str]] = {}
        for rows, key, source in ((lines or [], "text", "host_ocr"), (items, "label", "accessibility")):
            for item in rows:
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    visible_text.setdefault(value.casefold().strip(), set()).add(source)
        comparable_sources = {"host_ocr"} if lines is not None else set()
        if "items" in tree and "note" not in tree and not (tree.get("truncated") or tree.get("omitted_from_reply")):
            comparable_sources.add("accessibility")
        landmarks = [
            (row.get("role"), row.get("identifier"), row.get("label"))
            for row in items
            if any(row.get(field) for field in ("identifier", "label"))
        ]
        signature = json.dumps(landmarks or sorted(visible_text) or picture.frame_digest, ensure_ascii=False)
        state = hashlib.sha256(f"{bundle_id}:{picture.degrees}:{signature}".encode()).hexdigest()[:20]
        self._latest[machine] = Observation(
            screen_id,
            bundle_id,
            state,
            visible_text,
            comparable_sources,
            meta["artifact"]["path"],
            ScreenClock.find(lines or [], picture),
        )
        return {
            "bundle_id": bundle_id,
            "status": "observed",
            "observation_id": screen_id,
            "screen_id": state,
            "screenshot": meta,
            "accessibility": items,
            "ocr": redact(lines or []),
            "sources": {"accessibility": bool(items), "host_ocr": lines is not None},
        }, shown

    def step(
        self,
        machine: str,
        bundle_id: str,
        observation_id: str,
        x: float,
        y: float,
        destination: tuple[float, float] | None,
        expected_text: str | None,
        wait_seconds: float = 0,
    ) -> tuple[Row, Shown | None]:
        self.tools.machines.permissions.require(CHANGE)
        phone = self.tools.machines.phone(machine)
        before = self._latest.get(machine)
        if before is None or before.id != observation_id or before.bundle_id != bundle_id:
            raise PhoneError("stale_observation", "Observe this app on this phone before acting.")
        picture = Screens.find(phone, observation_id)
        marker = expected_text.strip().casefold() if expected_text is not None else None
        if marker == "" or marker in before.labels:
            raise PhoneError("invalid_expectation", "Give a new visible label that should appear after this action.")

        # Reserve the evidence location before any input. An uncertain action is never retried here.
        entry = self.session.new_file(machine, "navigation", "step.json")
        result = {
            "bundle_id": bundle_id,
            "action": "swipe" if destination is not None else "tap",
            "before": before.screen_id,
            "before_image": before.artifact,
        }
        result["attempt"] = entry.name
        entry.write_text(json.dumps(result | {"outcome": "pending"}), encoding="utf-8")
        self.session.record(entry, machine=machine, tool="app_step", source="navigation_step")
        started = time.monotonic()
        after, image = None, None

        def match_frame(path: Path) -> bool:
            return self._match_frame(before, picture, path, (x, y), destination)

        try:
            if destination is None:
                self.control.screen_tap(machine, observation_id, x, y, "tap", 1, match_changed_frame=match_frame)
            else:
                self.control.screen_swipe(
                    machine, observation_id, x, y, *destination, 0.4, match_changed_frame=match_frame
                )
        except PhoneError as error:
            result["outcome"] = "unknown" if error.code == "outcome_unknown" else "blocked"
            result["reason"] = error.code
            phone.picture(observation_id, use=True)
            self._latest.pop(machine, None)
        else:
            try:
                after, image, evidence_source = self._observe_after(machine, bundle_id, before, marker, wait_seconds)
            except (OSError, PhoneError):
                result["outcome"] = "unknown"
                result["reason"] = "observation_failed"
            else:
                current = self._latest.get(machine)
                if current is None:
                    result["outcome"] = "context_unverified"
                else:
                    result |= {"after": current.screen_id, "after_image": current.artifact}
                    if evidence_source is not None:
                        result |= {"outcome": "verified", "marker_source": evidence_source}
                    elif marker is None and before.screen_id != current.screen_id:
                        result["outcome"] = "observed_transition"
                    else:
                        result["outcome"] = "sent_unverified"

        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        try:
            entry = self.session.new_file(machine, "navigation", "result.json")
            entry.write_text(json.dumps(result), encoding="utf-8")
            artifact = self.session.record(entry, machine=machine, tool="app_step", source="navigation_step")
        except (OSError, PhoneError):
            result["evidence_error"] = "The step evidence could not be saved."
        else:
            result["artifact"] = artifact
        if after:
            result["observation"] = after
        return result, image

    def _match_frame(
        self,
        observation: Observation,
        picture: Picture,
        fresh: Path,
        start: tuple[float, float],
        end: tuple[float, float] | None,
    ) -> bool:
        if picture.frame_digest is None or not picture.foreground or picture.foreground[1] is None:
            return False
        try:
            changed = changed_pixels(Path(observation.artifact), fresh, picture.frame_digest)
        except (OSError, ValueError, SyntaxError):
            return False
        if changed is None:
            return True
        clock = observation.clock
        if clock is None or not clock.covers(changed):
            return False

        # Any gesture whose bounds cross the status clock still needs an exact frame.
        other_x, other_y = end if end is not None else start
        left, top, right, bottom = clock.bounds
        sx, sy = picture.full[0] / picture.width, picture.full[1] / picture.height
        if (
            min(start[0], other_x) * sx <= right
            and max(start[0], other_x) * sx >= left
            and min(start[1], other_y) * sy <= bottom
            and max(start[1], other_y) * sy >= top
        ):
            return False
        shown = prepare(fresh)
        rows = self.tools.recognize_capture({"artifact": {"path": str(fresh)}}, shown)
        next_clock = ScreenClock.find(rows or [], picture)
        return bool(next_clock and next_clock.covers(changed) and next_clock.follows(clock))

    def enter_text(
        self,
        machine: str,
        bundle_id: str,
        observation_id: str,
        identifier: str,
        text: str,
        expected_value: str,
        wait_seconds: float,
    ) -> Row:
        """Send text only after confirming a focused field in the observed app."""
        self.tools.machines.permissions.require(CHANGE)
        phone = self.tools.machines.phone(machine)
        before = self._latest.get(machine)
        if before is None or before.id != observation_id or before.bundle_id != bundle_id:
            raise PhoneError("stale_observation", "Observe this app on this phone before entering text.")
        picture = Screens.find(phone, observation_id)
        if not identifier.strip() or not text or any(unicodedata.category(ch) == "Cc" for ch in text):
            raise PhoneError("invalid_text", "Use an exact field identifier and a single line of text.")
        if picture.foreground is None or picture.foreground[1] is None:
            raise PhoneError("foreground_unverified", "The app's foreground process ID is unavailable.")
        # Typing uses the focused field as its target. The keyboard or caret can change the pixels.
        self.tools.screens.require_same(phone, picture, match_frame=False)
        pid = picture.foreground[1]
        current = self._field_value(phone, pid, identifier)
        if current == expected_value:
            raise PhoneError("invalid_expectation", "The field already contains the expected value.")
        if foreground_identity(phone) != picture.foreground:
            raise PhoneError("screen_changed", "The app changed before text could be sent.")
        if phone.picture(observation_id, use=True) is None:
            raise PhoneError("stale_observation", "The observation changed before text could be sent.")
        self._latest.pop(machine, None)
        try:
            self.control.ui_type(machine, text, "auto")
        except PhoneError as error:
            return {"outcome": "unknown", "reason": error.code}

        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                if foreground_identity(phone) != picture.foreground:
                    return {"outcome": "context_unverified"}
                current = self._field_value(phone, pid, identifier)
                if current == expected_value and foreground_identity(phone) == picture.foreground:
                    return {"outcome": "verified", "evidence": "accessibility_value"}
            except PhoneError as error:
                return {"outcome": "sent_unverified", "reason": error.code}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"outcome": "sent_unverified"}
            time.sleep(min(0.25, remaining))

    @staticmethod
    def _field_value(phone: Phone, pid: int, identifier: str) -> str:
        try:
            field = phone.call("ui.element.attributes", {"identifier": identifier, "match": "exact"})
        except PhoneError as error:
            raise PhoneError(error.code, "The guest could not verify the requested text field.") from None
        role = "".join(ch for ch in str(field.get("role", "")).casefold() if ch.isalpha())
        if (
            type(field.get("pid")) is not int
            or field["pid"] != pid
            or field.get("identifier") != identifier
            or field.get("enabled") is not True
            or field.get("focused") is not True
            or role not in _TEXT_ROLES
            or not isinstance(field.get("value"), str)
        ):
            raise PhoneError("field_unverified", "The requested non-secure text field is not verified as focused.")
        return field["value"]

    def _observe_after(
        self, machine: str, bundle_id: str, before: Observation, marker: str | None, wait_seconds: float
    ) -> tuple[Row, Shown | None, str | None]:
        deadline = time.monotonic() + wait_seconds
        time.sleep(Screens.SETTLE)
        while True:
            after, image = self.observe(machine, bundle_id)
            current = self._latest.get(machine)
            if marker is None or current is None:
                return after, image, None
            sources = before.comparable_sources & current.labels.get(marker, set())
            if sources:
                source = "accessibility" if "accessibility" in sources else "host_ocr"
                return after, image, source
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return after, image, None
            time.sleep(min(0.5, remaining))

    def report(self, machine: str, bundle_id: str, session_id: str | None, limit: int) -> Row:
        self.tools.machines.require_allowed(machine)
        check_bundle_id(bundle_id)
        session = Session.open(self.session.root, session_id) if session_id else self.session
        attempts: dict[str, Row] = {}
        unreadable = 0
        for artifact in session.artifacts(machine):
            if artifact["source"] != "navigation_step":
                continue
            try:
                row = json.loads(session.locate(artifact).read_text(encoding="utf-8"))
            except (OSError, ValueError, PhoneError):
                unreadable += 1
                continue
            if isinstance(row, dict) and row.get("bundle_id") == bundle_id and isinstance(row.get("attempt"), str):
                attempts[row["attempt"]] = row
        rows = list(attempts.values())
        verified = [row for row in rows if row.get("outcome") == "verified"]
        screens = {row[key] for row in rows for key in ("before", "after") if isinstance(row.get(key), str)}
        return {
            "session": session.id,
            "machine": machine,
            "bundle_id": bundle_id,
            "observed_screens": sorted(screens),
            "verified_steps": len(verified),
            "unverified_steps": len(rows) - len(verified),
            "observed_transitions": sum(row.get("outcome") == "observed_transition" for row in rows),
            "unreadable_records": unreadable,
            "omitted_steps": max(0, len(rows) - limit),
            "steps": rows[-limit:],
        }
