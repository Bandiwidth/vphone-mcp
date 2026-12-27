"""Driving a phone by its screenshots, and what the tools say when a phone cannot do something with its screen.

The refusals are the words a real vphone-windows phone answered with on 26 December 2026.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

from vphone_mcp import ocr
from vphone_mcp.control import Control
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import FakeGuest, GuestRefusal
from vphone_mcp.permissions import Permissions
from vphone_mcp.picture import MAX_SIDE, Picture, prepare
from vphone_mcp.screen import FRESH_SECONDS
from vphone_mcp.system import System
from vphone_mcp.tools import Tools

on_windows = pytest.mark.parametrize("platform", ["windows"], indirect=True)
NO_SCENE = "Cannot bind accessibility coordinates to a unique foreground scene"
NO_GEOMETRY = "Active point geometry is unavailable: a unique oriented default-main display is required"
NO_OCR = "System text recognition is unavailable on this device."


@pytest.fixture
def permissions() -> Permissions:
    return Permissions(change=True)


def refuse(message: str, code: str = "unavailable"):
    def answer(_):
        raise GuestRefusal(code, message)

    return answer


@pytest.fixture
def blind(guest: FakeGuest) -> FakeGuest:
    """A phone that gives no positions, as the real one did."""
    guest.overrides |= {name: refuse(NO_SCENE) for name in ("ui.wait", "ui.wait_gone", "ui.tap_element")}
    guest.overrides["ui.tree"] = lambda p: guest._ui_tree(p) if p.get("nested") else refuse(NO_SCENE)(p)
    guest.overrides["device.screen"] = refuse(NO_GEOMETRY)
    guest.overrides["ui.ocr"] = refuse(NO_OCR)
    return guest


def fails(code: str, action, *args) -> PhoneError:
    with pytest.raises(PhoneError) as caught:
        action(*args)
    assert caught.value.code == code, caught.value.message
    return caught.value


def take(tools: Tools) -> dict:
    return tools.screenshot("alpha", False)[0]


def tap(control: Control, shot: dict, x: float = 100, y: float = 200, gesture: str = "tap"):
    return control.screen_tap("alpha", shot["screenshot_id"], x, y, gesture, 1)


# MARK: Positions


@pytest.mark.parametrize(
    ("degrees", "expected"), [(0, (0.2, 0.3)), (90, (0.3, 0.8)), (180, (0.8, 0.7)), (270, (0.7, 0.2))]
)
def test_a_place_on_the_panel(degrees: int, expected: tuple[float, float]):
    """The same numbers as in vphone's own tests of its orientation."""
    picture = Picture(1000, 1000, (1000, 1000), degrees)
    assert picture.panel(199.5, 299.5) == pytest.approx(expected)


@pytest.mark.parametrize("degrees", [0, 90, 180, 270])
def test_every_corner_is_on_the_panel(degrees: int):
    picture = Picture(7, 5, (7, 5), degrees)
    for x, y in ((0, 0), (6.999, 0), (0, 4.999), (6.999, 4.999)):
        assert picture.holds(x, y) and all(0 <= value <= 1 for value in picture.panel(x, y))
    assert not picture.holds(7, 0) and not picture.holds(0, 5) and not picture.holds(-0.1, 0)


@pytest.mark.parametrize("turned", [0, 90, 180, 270])
def test_a_tap_lands_where_the_picture_shows_it(tools: Tools, control: Control, blind: FakeGuest, turned: int):
    blind.turned = turned
    shot = take(tools)
    assert (shot["width"] > shot["height"]) == (turned in (90, 270))
    result = tap(control, shot)
    assert result["sent"] is True and "does not mean" in result["note"]
    (touch,) = blind.touches
    expected = Picture(shot["width"], shot["height"], (1, 1), turned).panel(100, 200)
    assert touch["normalized"] is True
    assert [(e["phase"], e["x"], e["y"], e["delay_ms"]) for e in touch["events"]] == [
        ("down", *expected, 100),
        ("up", *expected, 0),
    ]


def test_gestures(tools: Tools, control: Control, guest: FakeGuest):
    tap(control, take(tools), gesture="double_tap")
    tap(control, take(tools), gesture="long_press")
    control.screen_swipe("alpha", take(tools)["screenshot_id"], 100, 1000, 100, 200, 0.5)
    double, long, swipe = (touch["events"] for touch in guest.touches)
    assert [e["phase"] for e in double] == ["down", "up", "down", "up"]
    assert [e["delay_ms"] for e in long] == [1000, 0]
    assert [e["phase"] for e in swipe] == ["down", *["move"] * (len(swipe) - 2), "up"]
    heights = [e["y"] for e in swipe]
    assert heights == sorted(heights, reverse=True) and heights[-1] == heights[-2] < heights[0]
    assert 450 <= sum(e["delay_ms"] for e in swipe) <= 600


# MARK: When a touch is refused


def test_each_screenshot_is_good_for_one_touch(tools: Tools, control: Control, guest: FakeGuest):
    shot = take(tools)
    tap(control, shot)
    fails("stale_screenshot", tap, control, shot)
    first, second = take(tools), take(tools)
    fails("stale_screenshot", tap, control, first)
    control.ui_press("alpha", "home", None)
    fails("stale_screenshot", tap, control, second)
    fails("stale_screenshot", tap, control, {"screenshot_id": "nope"})
    assert len(guest.touches) == 1


def test_an_old_screenshot_is_refused(tools: Tools, control: Control, guest: FakeGuest, monkeypatch):
    shot = take(tools)
    taken = control.machines.phone("alpha").picture(shot["screenshot_id"]).taken
    monkeypatch.setattr("vphone_mcp.screen.time.monotonic", lambda: taken + FRESH_SECONDS + 1)
    assert "too old" in fails("stale_screenshot", tap, control, shot).message
    assert guest.touches == []


def resize(guest: FakeGuest) -> None:
    from vphone_mcp.fake.guest import make_png
    from vphone_mcp.fake.http_guest import make_jpeg

    if hasattr(guest, "connections"):
        import base64

        answer = guest._screen_screenshot({})
        data = base64.b64encode(make_jpeg(100, 200)).decode()
        guest.overrides["screen.screenshot"] = lambda _: answer | {"data": data, "width": 800, "height": 1600}
        return
    original = guest._screenshot

    def smaller(request):
        reply = original(request)
        Path(request["path"]).write_bytes(make_png(80, 160, []))
        return reply

    guest._screenshot = smaller


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda g: g.screen.update(screen_off=True, locked=True), "screen_off"),
        (lambda g: g.screen.update(locked=True), "screen_locked"),
        (lambda g: g.screen.update(locked=None), "screen_unknown"),
        (lambda g: setattr(g, "turned", 180), "screen_changed"),
        (lambda g: setattr(g, "turned", None), "screen_changed"),
        (resize, "screen_changed"),
    ],
    ids=["dark", "locked", "unknown", "turned", "turned to unknown", "resized"],
)
def test_a_screen_that_changed_is_not_touched(tools: Tools, control: Control, guest: FakeGuest, change, code: str):
    shot = take(tools)
    change(guest)
    assert "Nothing was touched" in fails(code, tap, control, shot).message
    assert guest.touches == [] and not control.audit.path.exists()
    # The picture taken for the check is not kept.
    folder = Path(shot["artifact"]["path"]).parent
    assert [path.name for path in folder.iterdir() if "check" in path.name] == []


@pytest.mark.parametrize(
    ("change", "words"),
    [
        (lambda g: g.screen.update(screen_off=True), "screen is off"),
        (lambda g: g.screen.update(locked=True), "locked"),
        (lambda g: setattr(g, "turned", None), "does not say how"),
        (lambda g: setattr(g, "turned", 45), "does not say how"),
        (lambda g: g.overrides.update({"display.orientation": refuse("no")}), "does not say how"),
        (lambda g: g.overrides.update({"display.orientation": lambda _: {"degrees": 0, "fold_angle": 90.0}}), "folds"),
    ],
)
def test_a_picture_that_cannot_be_used_says_why(tools: Tools, guest: FakeGuest, change, words: str):
    change(guest)
    meta, image, _ = tools.screenshot("alpha", False)
    assert image and "screenshot_id" not in meta and words in meta["not_for_touches"]


def test_a_screen_that_turns_while_it_is_captured(tools: Tools, guest: FakeGuest):
    answers = iter([0, 180])
    guest.overrides["display.orientation"] = lambda _: {"degrees": next(answers)}
    assert "turning" in take(tools)["not_for_touches"]


@pytest.mark.parametrize("point", [(700, 10), (10, 1500), (5000, 5000)])
def test_places_outside_the_picture(tools: Tools, control: Control, guest: FakeGuest, point):
    error = fails("outside_screenshot", tap, control, take(tools), *point)
    assert "pixels" in error.message and guest.touches == []


def test_a_touch_that_broke_off_is_uncertain(tools: Tools, control: Control, guest: FakeGuest):
    """vphoned gives this answer also when the finger was already down."""
    guest.overrides["input.touch_sequence"] = refuse("HID event injection is unavailable on this device.")
    shot = take(tools)
    error = fails("outcome_unknown", tap, control, shot)
    assert error.details["cause"] == "phone_unavailable" and "injection" in error.message
    fails("stale_screenshot", tap, control, shot)
    guest.overrides["input.touch_sequence"] = refuse("events are not valid", "invalid_param")
    fails("phone_invalid_param", tap, control, take(tools))


# MARK: The picture itself


def test_large_pictures_are_made_smaller(tmp_path: Path):
    path = tmp_path / "a.png"
    Image.new("RGB", (3000, 1000)).save(path)
    before = path.read_bytes()
    shown = prepare(path)
    assert shown and (shown.width, shown.height, shown.changed) == (MAX_SIDE, 500, True)
    assert Image.open(io.BytesIO(shown.data)).size == (MAX_SIDE, 500)
    assert path.read_bytes() == before
    small = tmp_path / "b.png"
    Image.new("RGB", (300, 200)).save(small)
    unchanged = prepare(small)
    assert unchanged and unchanged.data == small.read_bytes() and unchanged.kind == "png"


def test_grid(tools: Tools):
    plain = tools.screenshot("alpha", False)[1]
    meta, lined, _ = tools.screenshot("alpha", False, True)
    first, second = (Image.open(io.BytesIO(data)).convert("RGB") for data in (plain, lined))
    assert first.size == second.size == (meta["width"], meta["height"]) and "screenshot_id" in meta
    assert first.getpixel((350, 1150)) == pytest.approx(second.getpixel((350, 1150)), abs=12)
    assert second.getpixel((300, 1150))[0] > first.getpixel((300, 1150))[0] + 40


@pytest.mark.parametrize("data", [b"", b"not an image", b"\x89PNG\r\n\x1a\n" + b"\0" * 50, b"GIF89a" + b"\0" * 50])
def test_what_is_no_picture(tmp_path: Path, data: bytes):
    path = tmp_path / "x.png"
    path.write_bytes(data)
    assert prepare(path) is None and prepare(path, grid=True) is None


# MARK: A phone without positions


def test_names_are_read_without_positions(tools: Tools, blind: FakeGuest):
    answer = tools.screen_text("alpha", "tree", 100, True, False)
    assert "New note" in [row.get("label") for row in answer["items"]]
    assert "screen_tap" in answer["note"]
    assert not {"x", "y", "frame"} & {key for row in answer["items"] for key in row}


def test_waiting_without_positions(tools: Tools, blind: FakeGuest):
    def wait(text: str, gone: bool = False, role: str = "element", match: str = "exact") -> dict:
        return tools.ui_wait("alpha", text, None, role, match, gone, 0)

    assert wait("new NOTE")["element"]["label"] == "New note"
    assert wait("note", match="contains")["happened"] and not wait("note")["happened"]
    assert wait("New note", role="button")["happened"] and not wait("New note", role="header")["happened"]
    assert not wait("New note", gone=True)["happened"] and wait("Other", gone=True)["happened"]
    fails("no_positions", tools.ui_wait, "alpha", "New note", None, "control", "exact", False, 0)

    whole = blind._ui_tree({"nested": True})
    for part in ({"truncated": True}, {"status": "partial"}):
        blind.overrides["ui.tree"] = lambda p, part=part: whole | part if p.get("nested") else refuse(NO_SCENE)(p)
        answer = wait("Other", gone=True)
        assert not answer["happened"] and "not certain" in answer["note"]


def test_taps_by_name_or_point_are_refused(tools: Tools, control: Control, blind: FakeGuest):
    calls = {
        "name": lambda: control.ui_tap("alpha", "New note", None, "control", "exact", None),
        "point": lambda: control.ui_tap_point("alpha", 10, 10, "tap", 1),
        "swipe": lambda: control.ui_swipe("alpha", 10, 10, 20, 20, 0.3),
    }
    for call in calls.values():
        error = fails("no_positions", call)
        assert "Nothing was touched" in error.message and "screen_tap" in error.hint
    assert blind.touches == []
    blind.overrides["ui.tree"] = refuse(NO_SCENE)
    fails("no_positions", tools.screen_text, "alpha", "tree", 100, True, False)


def test_a_dark_screen_is_named_as_the_reason(tools: Tools, control: Control, blind: FakeGuest):
    blind.screen |= {"locked": True, "screen_off": True}
    for call in (
        lambda: control.ui_tap("alpha", "New note", None, "control", "exact", None),
        lambda: control.ui_tap_point("alpha", 10, 10, "tap", 1),
        lambda: (
            tools.screen_text("alpha", "tree", 100, True, False)
            if blind.overrides.update({"ui.tree": refuse(NO_SCENE)}) is None
            else None
        ),
    ):
        error = fails("screen_off", call)
        assert "screen_unlock" in error.hint and "about a minute" in error.hint


def test_a_missing_element_on_a_dark_screen(tools: Tools, control: Control, guest: FakeGuest):
    guest.screen["screen_off"] = True
    fails("screen_off", control.ui_tap, "alpha", "Nothing", None, "control", "exact", None)
    assert tools.ui_wait("alpha", "Nothing", None, "element", "exact", False, 0)["screen"]["screen_off"]


def test_an_uncertain_action_stays_uncertain_on_a_dark_screen(control: Control, guest: FakeGuest):
    guest.screen["screen_off"] = True
    guest.method_faults["input.tap"] = "drop"
    fails("outcome_unknown", control.ui_tap_point, "alpha", 10, 10, "tap", 1)


# MARK: Text in a picture


def test_no_text_recognition_anywhere(tools: Tools, blind: FakeGuest):
    error = fails("not_supported", tools.screen_text, "alpha", "ocr", 100, True, False)
    assert "Neither this phone nor this computer" in error.message


def test_text_found_on_this_computer_can_be_tapped(tools: Tools, control: Control, blind: FakeGuest):
    line = {"text": "Sign in password=hunter2", "x": 0.4, "y": 0.5, "width": 0.2, "height": 0.02}
    tools._read_image = lambda path: [line] if path.is_file() else None
    answer = tools.screen_text("alpha", "ocr", 100, True, False)
    answer_width = control.machines.phone("alpha").picture(answer["screenshot_id"]).width
    (row,) = answer["items"]
    assert "hunter2" not in json.dumps(answer) and row["text"].startswith("Sign in")
    assert (row["x"], row["y"]) == (round(answer_width / 2), 765)
    tap(control, answer, row["x"], row["y"])
    assert blind.touches[0]["events"][0]["x"] == pytest.approx(0.5, abs=0.01)
    assert blind.touches[0]["events"][0]["y"] == pytest.approx(0.51, abs=0.01)


def test_the_phone_reads_when_this_computer_fails(tools: Tools, guest: FakeGuest):
    def broken(_):
        raise PhoneError("ocr_failed", "x")

    tools._read_image = broken
    assert tools.screen_text("alpha", "ocr", 100, True, False)["items"][0]["text"] == "Demo Notes"


class OtherSystem(System):
    def __init__(self, platform: str, code: int = 0, output: str = "") -> None:
        super().__init__()
        self.platform, self.answer, self.argv = platform, (code, output, ""), []

    def runs(self, platform: str) -> bool:
        return platform == self.platform

    def capture(self, argv, timeout):
        self.argv = list(argv)
        return self.answer


@pytest.mark.parametrize("platform_name", ["win32", "darwin"])
def test_what_this_computer_answers(platform_name: str):
    good = {"text": "A", "x": 0.1, "y": 0.1, "width": 0.1, "height": 0.1}
    bad = [good | {"x": 7}, good | {"x": "1"}, good | {"y": True}, good | {"text": 1}, "x", {}]
    system = OtherSystem(platform_name, 0, json.dumps({"lines": [good, *bad]}))
    assert ocr.read_image(Path("a b.png"), system) == [good]
    assert system.argv[-1] == "a b.png" and Path(system.argv[-2]).is_file()
    for code, output in ((1, "{}"), (0, "x"), (0, "[]"), (0, "{}"), (0, '{"error": "recognition failed"}')):
        fails("ocr_failed", ocr.read_image, Path("a"), OtherSystem(platform_name, code, output))
    assert ocr.read_image(Path("a"), OtherSystem(platform_name, 0, '{"error": "no language"}')) is None


def test_other_computers_read_no_text():
    assert ocr.read_image(Path("a"), OtherSystem("linux")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="uses what Windows has built in")
def test_windows_reads_text(tmp_path: Path):
    path = tmp_path / "text with space.png"
    image = Image.new("RGB", (860, 1864), "white")
    ImageDraw.Draw(image).text((200, 900), "Hello Settings", fill="black", font=ImageFont.load_default(size=48))
    image.save(path)
    lines = ocr.read_image(path)
    if lines is None:
        pytest.skip("no language for text recognition is installed")
    (line,) = lines
    assert line["text"] == "Hello Settings"
    assert line["x"] == pytest.approx(200 / 860, abs=0.02) and line["y"] == pytest.approx(910 / 1864, abs=0.02)


def test_what_is_at_a_place(tools: Tools, guest: FakeGuest):
    shot = take(tools)
    # "New note" is at 350, 80 of 393 by 852 points.
    x, y = 350 / 393 * shot["width"], 80 / 852 * shot["height"]
    assert tools.screen_element("alpha", shot["screenshot_id"], x, y)["element"]["label"] == "New note"
    # Looking does not use the picture up.
    assert "password" not in json.dumps(tools.screen_element("alpha", shot["screenshot_id"], 340, 520))
    fails("stale_screenshot", tools.screen_element, "alpha", "nope", 1, 1)


# MARK: What the other tools say


@on_windows
@pytest.mark.parametrize("fault", ["health_timed_out", "health_busy"])
def test_a_slow_health_check_is_not_an_unreachable_phone(tools: Tools, control: Control, guest: FakeGuest, fault: str):
    guest.method_faults["ping"] = fault
    status = tools.machine_status("alpha")
    assert status["reachable"] is True and "problem" not in status
    assert status["health"]["code"].startswith("phone_health_check_")
    assert status["device"]["ios_version"] == "27.0.1"
    control.file_upload("alpha", "note.txt", "/var/tmp/note.txt")
    guest.method_faults["ping"] = "drop"
    assert tools.machine_status("alpha")["reachable"] is False


def test_typing_does_not_claim_that_a_field_took_it(control: Control):
    answer = control.ui_type("alpha", "hunter2", "keys")
    assert answer["entered"] == "not confirmed" and "hunter2" not in json.dumps(answer)


def test_an_address_is_not_claimed_to_be_open(control: Control, guest: FakeGuest):
    answer = control.url_open("alpha", "https://example.com", "com.apple.mobilesafari")
    assert "opened" not in answer and "new screenshot" in answer["note"]
    guest.overrides["apps.open_url"] = lambda p: {"url": p["url"], "msg": "You must tap Open on the phone"}
    assert "not open yet" in control.url_open("alpha", "demo://x", None)["note"]


def test_an_empty_log_says_what_it_means(tools: Tools, guest: FakeGuest):
    empty = {"entries": [], "count": 0, "source": "unified_log", "seconds": 3, "truncated": False}
    guest.overrides["logs.syslog"] = lambda _: empty
    answer = tools.logs_capture("alpha", 3, None, None, 100, None, None, None)
    assert answer["count"] == 0 and "does not mean" in answer["note"]
    del guest.overrides["logs.syslog"]
    assert "note" not in tools.logs_capture("alpha", 3, None, None, 100, None, None, None)


def test_auto_lock(control: Control, guest: FakeGuest):
    answer = control.screen_auto_lock("alpha", 0)
    assert (answer["before"], answer["now"], answer["took_effect"]) == (60, 0, True)
    guest.overrides["display.auto_lock.set"] = lambda _: {}
    assert control.screen_auto_lock("alpha", 300)["took_effect"] is False


def test_the_new_screenshot_can_fail_after_an_action(control: Control, guest: FakeGuest, platform: str):
    meta, image, kind = control.look("alpha")
    assert image and kind and "screenshot_id" in meta
    guest.method_faults["screenshot" if platform == "mac" else "screen.screenshot"] = "garbage"
    meta, image, kind = control.look("alpha")
    assert image is None and "was sent" in meta["note"]
