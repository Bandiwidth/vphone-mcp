"""Screenshots that a touch can refer to, and clear words for what stops a phone's screen from being used.

A picture is upright. The touch panel is not turned with it, so a picture counts for touches only when the phone
says how far its interface is turned, and says the same again right before the touch.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .errors import PhoneError
from .phone import Phone
from .picture import MAX_SIDE, Picture, Shown, prepare, size_of
from .session import Session

# How long a screenshot stays good for a touch.
FRESH_SECONDS = 120.0

# Words of vphoned 2.20.0 and 3.4.6. It gives them no code of their own. A real phone answered with each of them.
_NO_POSITIONS = ("cannot bind accessibility coordinates", "active point geometry is unavailable")
_NO_OCR = "system text recognition is unavailable"
_TAKE_NEW = "Take a new screenshot, and use a position in that one."


def lacks_positions(error: PhoneError) -> bool:
    return error.code == "phone_unavailable" and any(text in error.message.casefold() for text in _NO_POSITIONS)


def no_positions(more: str = "") -> PhoneError:
    return PhoneError(
        "no_positions",
        f"This phone gives no verified positions on its screen. {more}".strip(),
        hint="Take a screenshot, or read the text with screen_text and mode=ocr, then use screen_tap or "
        "screen_swipe with a position in that picture.",
    )


def lock_state(phone: Phone) -> dict[str, bool] | None:
    """Whether the phone is locked and dark, or None if it does not say both."""
    try:
        lock = phone.call("device.info").get("lock")
    except PhoneError:
        return None
    if not isinstance(lock, dict) or not all(isinstance(lock.get(k), bool) for k in ("locked", "screen_off")):
        return None
    return {k: lock[k] for k in ("locked", "screen_off")}


def _asleep(state: dict[str, bool], message: str) -> PhoneError:
    code, what = ("screen_off", "The screen is off.") if state["screen_off"] else ("screen_locked", "It is locked.")
    return PhoneError(
        code,
        f"{what} {message}".strip(),
        hint="screen_unlock wakes and unlocks it. A new phone turns itself off after about a minute. "
        "screen_auto_lock can change that.",
    )


@contextmanager
def clear_errors(phone: Phone) -> Iterator[None]:
    """Name the real reason when a phone refuses something about its screen."""
    try:
        yield
    except PhoneError as error:
        # An action that may have happened stays exactly that.
        if not error.code.startswith("phone_") and error.code not in ("no_positions", "element_not_found"):
            raise
        if _NO_OCR in error.message.casefold():
            raise PhoneError(
                "not_supported",
                "Neither this phone nor this computer can recognize text in a picture.",
                hint="Take a screenshot and read it yourself.",
            ) from None
        state = lock_state(phone)
        if state and any(state.values()):
            raise _asleep(state, error.message) from None
        if lacks_positions(error):
            raise no_positions("Nothing was touched.") from None
        raise


class Screens:
    # What the phone gets to react to an action before its new screenshot.
    SETTLE = 1.0

    def __init__(self, session: Session) -> None:
        self._session = session

    def take(self, phone: Phone, *, full: bool = False, grid: bool = False) -> tuple[dict[str, Any], Shown | None]:
        """Save a new screenshot, and return what is known about it with the image for the model."""
        changes = phone.changes
        before = self._turned(phone)
        path = self._session.new_file(phone.name, "screenshots", f"screen{phone.driver.image_suffix}")
        capture = phone.screenshot(path)
        artifact = self._session.record(path, machine=phone.name, tool="screenshot", source="screen")
        shown, size = prepare(path, full=full, grid=grid), size_of(path)
        details = capture.details or {}
        original = {"width": capture.width, "height": capture.height, **details}
        meta: dict[str, Any] = {"machine": phone.name}
        state = lock_state(phone)
        reason = self._unfit(before, self._turned(phone), size, shown, state)
        if not reason and shown and size and isinstance(before, int):
            scale = details.get("coordinate_scale", details.get("point_scale"))
            usable = type(scale) in (int, float) and scale > 0
            picture = Picture(shown.width, shown.height, size, before, scale if usable else None)
            if phone.remember(picture, changes):
                meta |= {"screenshot_id": picture.id, "good_for_seconds": round(FRESH_SECONDS)}
            else:
                reason = "Something else was done on the phone meanwhile. Take a new one."
        if reason:
            phone.remember(None, changes)
            meta["not_for_touches"] = reason
        if shown:
            meta |= {"width": shown.width, "height": shown.height}
        meta["attached"] = "none" if shown is None else "changed copy" if shown.changed else "original"
        if state:
            meta["screen"] = state
        return meta | {"original": original, "artifact": artifact}, shown

    @staticmethod
    def _turned(phone: Phone) -> int | str:
        """How far the interface is turned, or why that is not known."""
        try:
            answer = phone.call("display.orientation")
        except PhoneError:
            return "The phone does not say how its screen is turned."
        if answer.get("fold_angle") is not None:
            return "Touches by screenshot do not work on a phone that folds."
        degrees = answer.get("degrees")
        if type(degrees) is not int or degrees not in (0, 90, 180, 270):
            return "The phone does not say how its screen is turned."
        return degrees

    @staticmethod
    def _unfit(
        before: int | str,
        after: int | str,
        size: tuple[int, int] | None,
        shown: Shown | None,
        state: dict[str, bool] | None,
    ) -> str | None:
        if state and state["screen_off"]:
            return "The screen is off. screen_unlock wakes it."
        if state and state["locked"]:
            return "The phone is locked. screen_unlock unlocks it."
        if shown is None or size is None:
            return "The image cannot be read."
        for turned in (before, after):
            if isinstance(turned, str):
                return turned
        if before != after or (size[0] > size[1]) != (before in (90, 270)):
            return "The screen was turning. Take a new one."
        if max(shown.width, shown.height) > MAX_SIDE:
            return "It is so large that it may be made smaller on its way. Take one without full_resolution."
        return None

    @staticmethod
    def find(phone: Phone, picture_id: str, *points: tuple[float, float]) -> Picture:
        picture = phone.picture(picture_id)
        if picture is None:
            raise PhoneError(
                "stale_screenshot",
                "This is not the newest screenshot of this phone, or something was done since. Nothing was touched.",
                hint=_TAKE_NEW,
            )
        if time.monotonic() - picture.taken > FRESH_SECONDS:
            raise PhoneError("stale_screenshot", "This screenshot is too old. Nothing was touched.", hint=_TAKE_NEW)
        for x, y in points:
            if not picture.holds(x, y):
                raise PhoneError(
                    "outside_screenshot",
                    f"({x:g}, {y:g}) is outside the screenshot, which is {picture.width} by {picture.height} pixels.",
                    hint="Use pixels of the attached image, with its width and height from the same answer.",
                )
        return picture

    def require_same(self, phone: Phone, picture: Picture) -> None:
        """Refuse a touch when the screen is not as it was in the picture."""
        path = self._session.new_file(phone.name, "screenshots", f"check{phone.driver.image_suffix}")
        try:
            phone.screenshot(path)
            size = size_of(path)
        finally:
            path.unlink(missing_ok=True)
        if self._turned(phone) != picture.degrees or size != picture.full:
            raise PhoneError(
                "screen_changed",
                "The screen's direction or size is not the one of this screenshot any more. Nothing was touched.",
                hint=_TAKE_NEW,
            )
        state = lock_state(phone)
        if state is None:
            raise PhoneError(
                "screen_unknown", "The phone does not say whether its screen is on and unlocked. Nothing was touched."
            )
        if any(state.values()):
            raise _asleep(state, "Nothing was touched.")

    def after(self, phone: Phone) -> tuple[dict[str, Any], Shown | None]:
        """A new screenshot after an action. It never fails, because the action itself is already done."""
        try:
            time.sleep(self.SETTLE)
            return self.take(phone)
        except (PhoneError, OSError) as error:
            problem = error.to_dict() if isinstance(error, PhoneError) else {"message": "It could not be saved."}
            return {"problem": problem, "note": "The action was sent, but the new screenshot failed."}, None
