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
