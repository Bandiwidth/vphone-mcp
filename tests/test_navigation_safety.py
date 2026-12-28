"""Standalone fake-only review checks. A failed test indicates the gap still exists."""

from pathlib import Path

import pytest
from PIL import Image

from vphone_mcp.control import Control
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import FakeGuest, GuestRefusal
from vphone_mcp.fake.http_guest import FAKE_ECID, FakeHttpGuest
from vphone_mcp.http_driver import VphonedHttpDriver
from vphone_mcp.inbox import Inbox
from vphone_mcp.journeys import Journeys, JourneyStep
from vphone_mcp.machines import Machines, WindowsPhone
from vphone_mcp.navigation import Navigation
from vphone_mcp.permissions import Permissions
from vphone_mcp.screen import Screens
from vphone_mcp.session import Session
from vphone_mcp.socket_driver import VphoneSocketDriver
from vphone_mcp.tools import Tools


@pytest.fixture(params=["mac", "windows"])
def setup(request, tmp_path: Path):
    windows = request.param == "windows"
    guest = FakeHttpGuest() if windows else FakeGuest()
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / "ecid").write_text(f"{FAKE_ECID:#x}", encoding="ascii")
    (folder / "vphone.sock").touch()
    machines = Machines(
        tmp_path,
        () if windows else ("demo",),
        {"demo": WindowsPhone(folder, 4456)} if windows else {},
        permissions=Permissions(change=True),
        driver_factory=lambda f: VphoneSocketDriver(f / "vphone.sock", connect=guest.connect),
        windows_driver_factory=lambda w: VphonedHttpDriver(
            w.folder, w.port, identify=lambda _: "fake", connect=guest.connect
        ),
        windows_running=tmp_path / "running",
    )
    session = Session(tmp_path / "sessions")
    return (
        guest,
        Tools(machines, session, read_image=lambda _: None),
        Control(machines, session, Inbox(tmp_path)),
    )


def test_no_touch_after_external_app_switch(setup):
    guest, tools, control = setup
    shot = tools.screenshot("demo", False)[0]
    assert tools.app_foreground("demo")["bundle_id"] == "com.example.demonotes"
    guest.foreground = "com.apple.mobilesafari"
    assert tools.app_foreground("demo")["bundle_id"] == guest.foreground
    try:
        control.screen_tap("demo", shot["screenshot_id"], 100, 200, "tap", 1)
    except PhoneError:
        pass
    assert not guest.touches, "Sent a tap to a different foreground app"


def test_offscreen_node_is_not_visible_proof(setup):
    guest, tools, _ = setup

    def unavailable(_):
        raise GuestRefusal(
            "unavailable",
            "Cannot bind accessibility coordinates to a unique foreground scene",
        )

    guest.overrides["ui.wait"] = unavailable
    assert any(e["label"] == "Hidden" and not e["visible"] for e in guest.elements)
    result = tools.ui_wait("demo", "Hidden", None, "element", "exact", False, 0)
    assert result["happened"] is not True or result.get("visibility_verified") is False, result


def test_second_match_unknown_is_not_unique(setup):
    guest, _, control = setup
    guest.elements.append(guest.elements[1] | {"y": 400})

    def probe(params):
        if params.get("index") == 1:
            raise GuestRefusal("internal", "Could not search for another match")
        return guest._ui_wait(params)

    guest.overrides["ui.wait"] = probe
    try:
        control.ui_tap("demo", "New note", None, "control", "exact", None)
    except PhoneError:
        pass
    assert not guest.touches, "Tapped despite inconclusive duplicate check"


def test_current_screen_receives_one_tap(setup):
    guest, tools, control = setup
    shot = tools.screenshot("demo", False)[0]
    control.screen_tap("demo", shot["screenshot_id"], 100, 200, "tap", 1)
    with pytest.raises(PhoneError) as error:
        control.screen_tap("demo", shot["screenshot_id"], 100, 200, "tap", 1)
    assert error.value.code == "stale_screenshot"
    assert len(guest.touches) == 1


def test_platform_limits_are_visible(setup):
    guest, tools, _ = setup
    status = tools.machine_status("demo")
    assert status["reachable"] and "unsupported_tools" in status
    missing = set(status["unsupported_tools"])
    platform_limits = {
        "snapshots_list",
        "snapshot_create",
        "snapshot_revert",
        "snapshot_delete",
        "machine_delete",
    }
    if isinstance(guest, FakeHttpGuest):
        assert platform_limits <= missing, f"Unreported Windows limits: {sorted(platform_limits - missing)}"
    else:
        assert not platform_limits & missing


def test_app_step_verifies_a_new_visible_screen(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    navigation = Navigation(tools, control)
    app = "com.example.demonotes"
    root, _ = navigation.observe("demo", app)
    before = list(guest.elements)
    editor = [before[0] | {"label": "Editor"}]

    def control_notes(params):
        guest.elements = before if guest.elements == editor else editor
        return guest._input_touch_sequence(params)

    guest.overrides["input.touch_sequence"] = control_notes
    args = ("demo", app)
    opened, _ = navigation.step(*args, root["observation_id"], 100, 200, None, "Editor")
    assert opened["outcome"] == "verified"
    closed, _ = navigation.step(*args, opened["observation"]["observation_id"], 100, 200, None, "Demo Notes")
    assert closed["outcome"] == "verified"
    assert closed["after"] == opened["before"] != opened["after"]
    assert len(guest.touches) == 2
    report = navigation.report(*args, tools.session.id, 10)
    assert (report["verified_steps"], report["unverified_steps"], len(report["observed_screens"])) == (2, 0, 2)
    with pytest.raises(PhoneError) as error:
        navigation.step(*args, root["observation_id"], 100, 200, None, "Editor")
    assert error.value.code == "stale_observation"
    assert len(guest.touches) == 2
    explored, _ = navigation.step(*args, closed["observation"]["observation_id"], 100, 200, None, None)
    assert explored["outcome"] == "observed_transition"
    assert navigation.report(*args, None, 10)["observed_transitions"] == 1


def test_app_step_reports_foreground_change(setup):
    guest, tools, control = setup
    navigation = Navigation(tools, control)
    app = "com.example.demonotes"
    shot, _ = navigation.observe("demo", app)
    guest.foreground = "com.apple.mobilesafari"
    result, image = navigation.step("demo", app, shot["observation_id"], 100, 200, None, "Editor")
    assert result["outcome"] == "blocked" and result["reason"] == "screen_changed"
    assert not guest.touches and image is None
    observed, image = navigation.observe("demo", app)
    assert observed["reason"] == "foreground_unverified" and image is None


def test_app_step_refuses_already_visible_marker(setup):
    guest, tools, control = setup
    navigation = Navigation(tools, control)
    app = "com.example.demonotes"
    shot, _ = navigation.observe("demo", app)
    with pytest.raises(PhoneError) as error:
        navigation.step("demo", app, shot["observation_id"], 100, 200, None, "DEMO NOTES")
    assert error.value.code == "invalid_expectation" and not guest.touches


def test_app_step_rejects_changed_pixels_in_the_same_app(setup, monkeypatch):
    guest, tools, control = setup
    navigation = Navigation(tools, control)
    app = "com.example.demonotes"
    shot, _ = navigation.observe("demo", app)
    driver = tools.machines.phone("demo").driver
    screenshot = driver.screenshot

    def changed(path):
        capture = screenshot(path)
        with Image.open(path) as original:
            image = original.convert("RGB")
        image.paste((255, 255, 255), (10, 20, 300, 100))
        image.save(path)
        return capture

    monkeypatch.setattr(driver, "screenshot", changed)
    result, _ = navigation.step("demo", app, shot["observation_id"], 100, 200, None, "Editor")
    assert result["outcome"] == "blocked" and result["reason"] == "screen_changed"
    assert not guest.touches


@pytest.mark.parametrize(
    ("scenario", "outcome"),
    [
        ("clock_only", "verified"),
        ("touch_clock", "blocked"),
        ("unchanged_ocr", "blocked"),
        ("late_overlay", "blocked"),
    ],
)
def test_app_step_rechecks_a_verified_clock_only_change(setup, monkeypatch, scenario, outcome):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    navigation = Navigation(tools, control)
    machine, app = "demo", "com.example.demonotes"
    driver = tools.machines.phone(machine).driver
    screenshot = driver.screenshot
    captures = 0

    def render(path):
        nonlocal captures
        captures += 1
        capture = screenshot(path)
        with Image.open(path) as original:
            width, height = original.size
        image = Image.new("RGB", (width, height), "white")
        if captures >= 2:
            image.paste("black", (144, 56, 160, 72))
        if captures >= 3 and scenario == "late_overlay":
            image.paste("black", (150, 300, 400, 500))
        image.save(path)
        return capture

    def recognize(path):
        with Image.open(path) as image:
            changed = image.getpixel((150, 64))[0] < 50
        label = "4 : 34" if changed and scenario != "unchanged_ocr" else "4:33"
        return [{"text": label, "x": 0.105, "y": 0.019, "width": 0.075, "height": 0.016}]

    def open_editor(params):
        guest.elements = [guest.elements[0] | {"label": "Editor"}]
        return guest._input_touch_sequence(params)

    monkeypatch.setattr(driver, "screenshot", render)
    monkeypatch.setattr(tools, "_read_image", recognize)
    guest.overrides["input.touch_sequence"] = open_editor
    observed, _ = navigation.observe(machine, app)
    x, y = (90, 38) if scenario == "touch_clock" else (100, 260)
    result, _ = navigation.step(machine, app, observed["observation_id"], x, y, None, "Editor")
    assert result["outcome"] == outcome
    assert len(guest.touches) == (1 if outcome == "verified" else 0)
    if outcome == "blocked":
        assert result["reason"] == "screen_changed"


@pytest.mark.parametrize("previously_observable", [True, False])
def test_polling_for_delayed_marker_sends_one_touch(setup, monkeypatch, previously_observable):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    navigation = Navigation(tools, control)
    app = "com.example.demonotes"
    checks = 0

    def tree(params):
        nonlocal checks
        if guest.touches:
            checks += 1
            if checks > 1:
                guest.elements = [guest.elements[0] | {"label": "Arrived"}]
        elif not previously_observable:
            raise GuestRefusal("unavailable", "The accessibility tree is unavailable")
        return guest._ui_tree(params)

    guest.overrides["ui.tree"] = tree
    shot, _ = navigation.observe("demo", app)
    result, _ = navigation.step("demo", app, shot["observation_id"], 100, 200, None, "Arrived", 2)
    assert checks >= 2 and len(guest.touches) == 1
    assert result["outcome"] == ("verified" if previously_observable else "sent_unverified")


def route_fixture(guest):
    root = guest.elements.copy()
    editor = [
        root[0] | {"label": "Editor"},
        root[1] | {"label": "Back"},
    ]

    def walk(params):
        guest.elements = root if guest.elements == editor else editor
        return guest._input_touch_sequence(params)

    guest.overrides["input.touch_sequence"] = walk
    return [
        JourneyStep(source_text="Demo Notes", target_label="New note", expected_text="Editor"),
        JourneyStep(source_text="Editor", target_label="Back", expected_text="Demo Notes"),
    ]


def test_journey_checkpoints_survive_restart_and_replay(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    journeys = Journeys(Navigation(tools, control))
    run = journeys.start("demo", "com.example.demonotes", route_fixture(guest))
    run_id = run["run_id"]
    first = journeys.advance("demo", run_id, 0)
    assert first["state"] == "ready" and first["verified_steps"] == 1

    new_session = Session(tools.session.root)
    fresh_tools = Tools(tools.machines, new_session, read_image=lambda _: None)
    fresh_control = Control(tools.machines, new_session, control.inbox)
    restarted = Journeys(Navigation(fresh_tools, fresh_control))
    assert restarted.status("demo", run_id)["next_index"] == 1
    with pytest.raises(PhoneError) as stale:
        restarted.advance("demo", run_id, 0)
    assert stale.value.code == "stale_journey_cursor" and len(guest.touches) == 1
    assert restarted.advance("demo", run_id, 1)["state"] == "complete"

    replay = restarted.replay("demo", run_id)
    replay_id = replay["run_id"]
    assert replay["next_index"] == 0
    assert restarted.advance("demo", replay_id, 0)["state"] == "ready"
    pending = restarted.compare("demo", replay_id)
    assert pending["verified_in_both"] == 1 and pending["first_unmatched_checkpoint"] == 1
    assert restarted.advance("demo", replay_id, 1)["state"] == "complete"
    matched = restarted.compare("demo", replay_id)
    assert matched["verified_in_both"] == 2
    assert matched["first_unmatched_checkpoint"] is None and matched["screen_differences"] == []


def test_journey_checks_landed_action_without_resending(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    steps = route_fixture(guest)[:1]
    walk = guest.overrides["input.touch_sequence"]

    def uncertain(params):
        walk(params)
        raise GuestRefusal("timeout", "Input acknowledgement was lost.")

    guest.overrides["input.touch_sequence"] = uncertain
    journeys = Journeys(Navigation(tools, control))
    run_id = journeys.start("demo", "com.example.demonotes", steps)["run_id"]
    assert journeys.advance("demo", run_id, 0)["state"] == "needs_review"
    assert journeys.advance("demo", run_id, 0)["state"] == "needs_review"
    assert len(guest.touches) == 1
    after = journeys.resume("demo", run_id, 0)
    assert after["state"] == "complete"
    assert after["checkpoints"][0]["recovery"] == "destination_observed"
    assert len(guest.touches) == 1


def test_journey_pauses_for_ambiguous_target(setup):
    guest, tools, control = setup
    journeys = Journeys(Navigation(tools, control))
    steps = route_fixture(guest)
    guest.elements.append(guest.elements[1] | {"y": 220})
    run_id = journeys.start("demo", "com.example.demonotes", steps)["run_id"]
    blocked = journeys.advance("demo", run_id, 0)
    assert blocked["state"] == "blocked" and blocked["reason"] == "ambiguous_target"
    assert blocked["next_index"] == 0
    assert not guest.touches


def test_journey_swipe_can_use_screen_marker_without_coordinates(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    route_fixture(guest)
    journeys = Journeys(Navigation(tools, control))
    step = JourneyStep(source_text="Demo Notes", expected_text="Editor", scroll="down")
    run_id = journeys.start("demo", "com.example.demonotes", [step])["run_id"]
    assert journeys.advance("demo", run_id, 0)["state"] == "complete"
    touch = guest.touches[0]["events"]
    assert touch[0]["y"] > touch[-1]["y"]


def test_journey_can_tap_ocr_label_when_native_coordinates_are_unavailable(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    steps = route_fixture(guest)[:1]

    def exact_ocr(_):
        return [
            {"text": e["label"], "x": 0.3, "y": 0.2, "width": 0.2, "height": 0.1}
            for e in guest.elements
            if e.get("visible")
        ]

    def no_positions(_):
        raise GuestRefusal("unavailable", "Cannot bind accessibility coordinates to a unique foreground scene")

    guest.overrides["ui.tree"] = no_positions
    tools._read_image = exact_ocr
    journeys = Journeys(Navigation(tools, control))
    run_id = journeys.start("demo", "com.example.demonotes", steps)["run_id"]
    assert journeys.advance("demo", run_id, 0)["state"] == "complete"
    touch = guest.touches[0]["events"][0]
    assert touch["x"] == pytest.approx(0.4, abs=0.01)
    assert touch["y"] == pytest.approx(0.25, abs=0.01)


def test_app_scoped_text_checks_focus_and_readback_without_returning_value(setup, monkeypatch):
    guest, tools, control = setup
    navigation = Navigation(tools, control)
    guest.elements.append(
        guest.elements[1]
        | {
            "role": "TextField",
            "identifier": "note.body",
            "value": "",
            "focused": False,
        }
    )
    field = guest.elements[-1]
    observation, _ = navigation.observe("demo", "com.example.demonotes")
    args = ("demo", "com.example.demonotes", observation["observation_id"], "note.body", "draft text", "draft text", 0)
    with pytest.raises(PhoneError) as blocked:
        navigation.enter_text(*args)
    assert blocked.value.code == "field_unverified"
    assert not guest.typed
    field["focused"] = True
    driver = tools.machines.phone("demo").driver
    original_screenshot = driver.screenshot

    def caret_changed(path):
        capture = original_screenshot(path)
        with Image.open(path) as original:
            changed = original.convert("RGB")
        changed.paste((255, 255, 255), (10, 20, 16, 32))
        changed.save(path)
        return capture

    monkeypatch.setattr(driver, "screenshot", caret_changed)

    def type_text(params):
        field["value"] += params["text"]
        return guest._input_type(params)

    guest.overrides["input.type"] = type_text
    result = navigation.enter_text(*args)
    assert result == {"outcome": "verified", "evidence": "accessibility_value"}
    assert guest.typed == "draft text"
    assert "draft text" not in control.audit.path.read_text(encoding="utf-8")
    with pytest.raises(PhoneError) as stale:
        navigation.enter_text(*args)
    assert stale.value.code == "stale_observation"
    assert guest.typed == "draft text"


def test_journey_pauses_after_the_app_build_changes(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    journeys = Journeys(Navigation(tools, control))
    bundle_id = "com.example.demonotes"
    run_id = journeys.start("demo", bundle_id, route_fixture(guest))["run_id"]
    first = journeys.advance("demo", run_id, 0)
    assert first["app_build"]["version"]
    guest._app(bundle_id)["version"] = "99.0"
    blocked = journeys.advance("demo", run_id, 1)
    assert blocked["reason"] == "app_build_changed" and blocked["state"] == "blocked"
    assert len(guest.touches) == 1


def test_journey_walk_obeys_limit_and_rejects_duplicate_batch(setup, monkeypatch):
    guest, tools, control = setup
    monkeypatch.setattr(Screens, "SETTLE", 0)
    journeys = Journeys(Navigation(tools, control))
    run_id = journeys.start("demo", "com.example.demonotes", route_fixture(guest))["run_id"]
    batch = journeys.walk("demo", run_id, 0, 1)
    assert batch["advanced"] == 1 and batch["next_index"] == 1 and batch["state"] == "ready"
    with pytest.raises(PhoneError) as stale:
        journeys.walk("demo", run_id, 0, 2)
    assert stale.value.code == "stale_journey_cursor" and len(guest.touches) == 1
    finished = journeys.walk("demo", run_id, 1, 3)
    assert finished["state"] == "complete" and finished["advanced"] == 1
    assert len(guest.touches) == 2
