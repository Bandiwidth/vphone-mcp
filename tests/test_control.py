"""Everything that changes the phone or reads a secret: what is refused, what is sent, and what is written down."""

from __future__ import annotations

import json
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from vphone_mcp.confirm import LIFETIME, Confirmations
from vphone_mcp.control import Control
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_DATA, FakeGuest, make_ipa
from vphone_mcp.inbox import Inbox, inspect_app
from vphone_mcp.machines import Config
from vphone_mcp.permissions import SECRETS, Permissions
from vphone_mcp.session import Session
from vphone_mcp.tools import Tools

ALL = Permissions(True, True, frozenset(SECRETS))
NOTES = "com.example.demonotes"
WELCOME = f"{DEMO_DATA}/Documents/welcome.txt"


def shot(control: Control, machine: str) -> str:
    """The ID of a new screenshot, or any ID where the tool must refuse before it looks at it."""
    try:
        control.machines.permissions.require("change")
        return control.screens.take(control.machines.phone(machine))[0]["screenshot_id"]
    except PhoneError:
        return "0123abcd"


CHANGES: dict[str, Callable[[Control, str], object]] = {
    "screen_tap": lambda c, m: c.screen_tap(m, shot(c, m), 123.25, 456.75, "tap", 1),
    "screen_swipe": lambda c, m: c.screen_swipe(m, shot(c, m), 123.25, 456.75, 20, 20, 0.3),
    "screen_auto_lock": lambda c, m: c.screen_auto_lock(m, 0),
    "ui_tap": lambda c, m: c.ui_tap(m, "New note", None, "control", "exact", None),
    "ui_tap_point": lambda c, m: c.ui_tap_point(m, 10, 10, "tap", 1),
    "ui_double_tap": lambda c, m: c.ui_tap_point(m, 10, 10, "double_tap", 1),
    "ui_long_press": lambda c, m: c.ui_tap_point(m, 10, 10, "long_press", 1),
    "ui_swipe": lambda c, m: c.ui_swipe(m, 10, 10, 20, 20, 0.3),
    "ui_type": lambda c, m: c.ui_type(m, "hunter2", "keys"),
    "ui_paste": lambda c, m: c.ui_type(m, "hunter2", "paste"),
    "ui_button": lambda c, m: c.ui_press(m, "home", None),
    "ui_key": lambda c, m: c.ui_press(m, None, "return"),
    "screen_unlock": lambda c, m: c.screen_unlock(m),
    "app_install": lambda c, m: c.app_install(m, "hello.ipa", False),
    "app_launch": lambda c, m: c.app_launch(m, NOTES),
    "app_terminate": lambda c, m: c.app_terminate(m, NOTES),
    "url_open": lambda c, m: c.url_open(m, "https://example.com/a?token=hunter2", None),
    "file_upload": lambda c, m: c.file_upload(m, "note.txt", "/var/tmp/note.txt"),
    "folder_create": lambda c, m: c.folder_create(m, "/var/tmp/new"),
    "file_move": lambda c, m: c.file_move(m, WELCOME, "/var/tmp/moved.txt"),
    "file_copy": lambda c, m: c.file_copy(m, WELCOME, "/var/tmp/copied.txt"),
}
DELETIONS: dict[str, Callable[[Control, str, str | None], dict]] = {
    "file_delete": lambda c, m, token: c.file_delete(m, WELCOME, token),
    "app_uninstall": lambda c, m, token: c.app_uninstall(m, NOTES, token),
}
SECRET_READS: dict[str, Callable[[Control, str], object]] = {
    "clipboard": lambda c, m: c.clipboard_read(m),
    "keychain-list": lambda c, m: c.keychain_list(m, None, 0, 50),
    "keychain-value": lambda c, m: c.keychain_value(m, "genp", "demo@example.com", None, None, None),
}
METHODS = {
    "screen_tap": "input.touch_sequence",
    "screen_swipe": "input.touch_sequence",
    "screen_auto_lock": "display.auto_lock.set",
    "ui_tap": "ui.tap_element",
    "ui_tap_point": "input.tap",
    "ui_double_tap": "input.double_tap",
    "ui_long_press": "input.long_press",
    "ui_swipe": "input.swipe",
    "ui_type": "input.type",
    "ui_paste": "input.paste",
    "ui_button": "input.button",
    "ui_key": "input.key",
    "screen_unlock": "screen.unlock",
    "app_install": "apps.install",
    "app_launch": "apps.launch",
    "app_terminate": "apps.terminate",
    "url_open": "apps.open_url",
    "folder_create": "files.mkdir",
    "file_move": "files.rename",
    "file_copy": "files.copy",
    "file_upload": "push",
    "file_delete": "files.remove",
    "app_uninstall": "apps.uninstall",
}
ACTIONS = set(METHODS.values())


@pytest.fixture
def permissions(request: pytest.FixtureRequest) -> Permissions:
    return getattr(request, "param", ALL)


def with_permissions(*values: Permissions):
    return pytest.mark.parametrize("permissions", values, indirect=True)


def fails(code: str, action, *args) -> PhoneError:
    with pytest.raises(PhoneError) as caught:
        action(*args)
    assert caught.value.code == code, caught.value.message
    return caught.value


def sent(guest: FakeGuest) -> list[str]:
    """The actions that reached the phone, without the reads before them."""
    names = [request.get("method", request["t"]) for request in guest.requests]
    return [name for name in names if name in ACTIONS]


def entries(control: Control) -> list[dict]:
    return [json.loads(line) for line in control.audit.path.read_text(encoding="utf-8").splitlines()]


# MARK: Permissions


@with_permissions(Permissions(), Permissions(destroy=True, secrets=frozenset(SECRETS)))
@pytest.mark.parametrize("name", CHANGES)
def test_changes_are_off_until_allowed(control: Control, guest: FakeGuest, name: str):
    error = fails("disabled", CHANGES[name], control, "alpha")
    assert "VPHONE_MCP_ALLOW_CHANGES" in error.hint
    assert guest.requests == [] and not control.audit.path.exists()


@with_permissions(Permissions(), Permissions(change=True, secrets=frozenset(SECRETS)))
@pytest.mark.parametrize("name", DELETIONS)
@pytest.mark.parametrize("token", [None, "guess"])
def test_deleting_is_off_until_allowed(control: Control, guest: FakeGuest, name: str, token: str | None):
    error = fails("disabled", DELETIONS[name], control, "alpha", token)
    assert "VPHONE_MCP_ALLOW_DESTRUCTIVE" in error.hint
    assert guest.requests == []


@with_permissions(Permissions(change=True, destroy=True), *(Permissions(secrets=frozenset({s})) for s in SECRETS))
@pytest.mark.parametrize("name", SECRET_READS)
def test_each_secret_is_allowed_by_itself(control: Control, guest: FakeGuest, permissions: Permissions, name: str):
    if name in permissions.secrets:
        SECRET_READS[name](control, "alpha")
        return
    assert name in fails("disabled", SECRET_READS[name], control, "alpha").hint
    assert guest.requests == []


@with_permissions(Permissions())
@pytest.mark.parametrize("method", ["input.tap", "files.remove", "apps.uninstall", "clipboard.get", "keychain.get"])
def test_the_phone_layer_refuses_too(control: Control, guest: FakeGuest, method: str):
    phone = control.machines.phone("alpha")
    fails("disabled", phone.act, method)
    fails("disabled", phone.push, Path("x"), "/x")
    assert guest.requests == []


@pytest.mark.parametrize("method", ["processes.spawn", "system.reboot", "files.write", "script.eval", "nope"])
def test_other_methods_are_never_sent(control: Control, guest: FakeGuest, method: str):
    fails("refused", control.machines.phone("alpha").act, method)
    assert guest.requests == []


@pytest.mark.parametrize("name", ["secret-phone", "missing", "../alpha", ""])
def test_machines_outside_the_allowlist_are_refused(control: Control, guest: FakeGuest, name: str):
    for call in (*CHANGES.values(), *SECRET_READS.values()):
        fails("machine_not_allowed", call, control, name)
    for delete in DELETIONS.values():
        fails("machine_not_allowed", delete, control, name, None)
    assert guest.requests == [] and not control.audit.path.exists()


def test_permissions_come_only_from_the_environment():
    assert Config.from_env({}).permissions == Permissions()
    config = Config.from_env(
        {
            "VPHONE_MCP_ALLOW_CHANGES": "ON",
            "VPHONE_MCP_ALLOW_DESTRUCTIVE": "off",
            "VPHONE_MCP_ALLOW_SECRETS": "clipboard, keychain-value",
        }
    )
    assert config.permissions == Permissions(True, False, frozenset({"clipboard", "keychain-value"}))
    with pytest.raises(AttributeError):
        config.permissions.change = False


# MARK: Sending


@pytest.mark.parametrize("name", CHANGES)
def test_changes_work(control: Control, guest: FakeGuest, name: str):
    CHANGES[name](control, "alpha")
    assert sent(guest)[-1] == METHODS[name]
    assert [entry["outcome"] for entry in entries(control) if entry["event"] == "result"] == ["done"]


@pytest.mark.parametrize("fault", ["drop", "drop_mid_reply", "garbage"])
@pytest.mark.parametrize("name", CHANGES)
def test_a_change_is_never_repeated(control: Control, guest: FakeGuest, name: str, fault: str):
    guest.method_faults[METHODS[name]] = fault
    error = fails("outcome_unknown", CHANGES[name], control, "alpha")
    assert not error.retryable and "may or may not" in error.message
    assert sent(guest).count(METHODS[name]) == 1
    assert entries(control)[-1]["outcome"] == "outcome_unknown"


@pytest.mark.parametrize("name", DELETIONS)
def test_a_deletion_is_never_repeated(control: Control, guest: FakeGuest, name: str):
    token = DELETIONS[name](control, "alpha", None)["confirmation_token"]
    guest.method_faults[METHODS[name]] = "drop"
    fails("outcome_unknown", DELETIONS[name], control, "alpha", token)
    assert sent(guest) == [METHODS[name]]
    fails("confirmation_invalid", DELETIONS[name], control, "alpha", token)


@pytest.mark.parametrize("name", [n for n in CHANGES if METHODS[n] != "push"])
def test_a_missing_method_is_not_supported(control: Control, guest: FakeGuest, name: str):
    del guest.catalog[METHODS[name]]
    assert fails("not_supported", CHANGES[name], control, "alpha").details["missing"] == METHODS[name]
    assert sent(guest) == []


@pytest.mark.parametrize("name", DELETIONS)
def test_a_deletion_that_is_not_supported_gives_no_token(control: Control, guest: FakeGuest, name: str):
    del guest.catalog[METHODS[name]]
    fails("not_supported", DELETIONS[name], control, "alpha", None)


def test_nothing_is_sent_blind_when_the_method_list_cannot_be_read(control: Control, guest: FakeGuest):
    guest.method_faults["methods.list"] = "drop"
    fails("connection_dropped", control.screen_unlock, "alpha")
    assert sent(guest) == []


def test_a_change_that_now_asks_for_force_is_refused(control: Control, guest: FakeGuest):
    guest.overrides["methods.list"] = lambda _: {
        "methods": [{"name": "screen.unlock", "force": "always", "params": [{"name": "timeout_ms"}]}]
    }
    fails("refused", control.screen_unlock, "alpha")
    assert sent(guest) == []


def test_force_is_sent_only_for_uninstall(control: Control, guest: FakeGuest):
    for delete in DELETIONS.values():
        delete(control, "alpha", delete(control, "alpha", None)["confirmation_token"])
    forced = [r["method"] for r in guest.requests if "force" in r.get("params", {})]
    assert forced == ["apps.uninstall"]


# MARK: Confirmation


@pytest.mark.parametrize("name", DELETIONS)
def test_preview_first_then_once(control: Control, guest: FakeGuest, name: str):
    preview = DELETIONS[name](control, "alpha", None)
    assert preview["done"] is False and "user" in preview["next"]
    assert sent(guest) == [] and not control.audit.path.exists()

    DELETIONS[name](control, "alpha", preview["confirmation_token"])
    assert sent(guest) == [METHODS[name]]
    fails("confirmation_invalid", DELETIONS[name], control, "alpha", preview["confirmation_token"])
    assert sent(guest) == [METHODS[name]]
    assert WELCOME not in guest.files or name != "file_delete"
    assert name != "app_uninstall" or NOTES not in [app["bundle_id"] for app in guest.apps]


@pytest.mark.parametrize("name", DELETIONS)
@pytest.mark.parametrize("token", ["", "wrong", "x" * 100, "\ud800"])
def test_wrong_tokens_are_refused(control: Control, guest: FakeGuest, name: str, token: str):
    DELETIONS[name](control, "alpha", None)
    before = len(guest.requests)
    fails("confirmation_invalid", DELETIONS[name], control, "alpha", token)
    assert len(guest.requests) == before
    refused = entries(control)[-1]
    assert (refused["event"], refused["outcome"], refused["tool"]) == ("refused", "confirmation_invalid", name)
    assert "token" not in json.dumps(refused)


def test_a_token_fits_only_its_own_target(control: Control, guest: FakeGuest):
    other = f"{DEMO_DATA}/Documents/config.json"
    for wrong in (
        lambda token: control.file_delete("alpha", other, token),
        lambda token: control.app_uninstall("alpha", NOTES, token),
    ):
        token = control.file_delete("alpha", WELCOME, None)["confirmation_token"]
        fails("confirmation_invalid", wrong, token)
        # Used up by the attempt, so it does not work for the right target either.
        fails("confirmation_invalid", control.file_delete, "alpha", WELCOME, token)
    assert sent(guest) == []


def test_a_token_fits_only_its_own_machine():
    confirmations = Confirmations()
    token = confirmations.issue(("file_delete", "alpha", "/x"), 1)
    fails("confirmation_invalid", confirmations.redeem, token, ("file_delete", "beta", "/x"))


def test_tokens_expire():
    now = [0.0]
    confirmations = Confirmations(clock=lambda: now[0])
    action = ("file_delete", "alpha", "/x")
    first, second = confirmations.issue(action, "state"), confirmations.issue(action, "state")
    now[0] = LIFETIME
    assert confirmations.redeem(first, action) == "state"
    now[0] = LIFETIME + 1
    fails("confirmation_invalid", confirmations.redeem, second, action)


def test_only_the_newest_tokens_are_kept():
    confirmations = Confirmations()
    action = ("file_delete", "alpha", "/x")
    tokens = [confirmations.issue(action, None) for _ in range(40)]
    fails("confirmation_invalid", confirmations.redeem, tokens[0], action)
    confirmations.redeem(tokens[-1], action)


def test_a_changed_target_needs_a_new_preview(control: Control, guest: FakeGuest):
    token = control.file_delete("alpha", WELCOME, None)["confirmation_token"]
    guest.files[WELCOME] += b"more"
    fails("target_changed", control.file_delete, "alpha", WELCOME, token)

    token = control.app_uninstall("alpha", NOTES, None)["confirmation_token"]
    next(app for app in guest.apps if app["bundle_id"] == NOTES)["version"] = "9"
    fails("target_changed", control.app_uninstall, "alpha", NOTES, token)
    assert sent(guest) == []


def test_only_empty_folders_and_the_users_apps_can_go(control: Control, guest: FakeGuest):
    fails("folder_not_empty", control.file_delete, "alpha", f"{DEMO_DATA}/Documents", None)
    fails("system_app", control.app_uninstall, "alpha", "com.apple.mobilesafari", None)
    fails("app_not_found", control.app_uninstall, "alpha", "com.example.other", None)
    guest.apps[0]["bundle_id"] = "com.example.system"
    fails("app_not_found", control.app_uninstall, "alpha", "com.example.system", None)
    fails("file_not_found", control.file_delete, "alpha", "/var/tmp/none", None)

    guest.folders.add("/private/var/tmp/empty")
    token = control.file_delete("alpha", "/var/tmp/empty", None)["confirmation_token"]
    assert control.file_delete("alpha", "/var/tmp/empty", token)["removed"]
    assert guest.requests[-1]["params"] == {"path": "/private/var/tmp/empty"}


# MARK: Screen


def add_element(guest: FakeGuest, **fields) -> None:
    guest.elements.append({"role": "button", "clickable": True, "visible": True, "x": 1.0, "y": 1.0} | fields)


def test_several_matches_are_listed_and_not_tapped(control: Control, guest: FakeGuest):
    add_element(guest, label="new note", identifier="second", value="password=hunter2")
    error = fails("ambiguous_element", control.ui_tap, "alpha", "New note", None, "control", "exact", None)
    assert [c["index"] for c in error.details["candidates"]] == [0, 1]
    assert "hunter2" not in error.to_json()
    assert guest.touches == [] and not control.audit.path.exists()

    assert control.ui_tap("alpha", "New note", None, "control", "exact", 1)["element"]["identifier"] == "second"
    assert control.ui_tap("alpha", None, "second", "control", "exact", None)["tapped"]
    fails("element_not_found", control.ui_tap, "alpha", "New note", None, "control", "exact", 2)
    assert [touch["x"] for touch in guest.touches] == [1.0, 1.0]


@pytest.mark.parametrize("answer", ["not_found", None])
def test_an_explicitly_missing_second_match_allows_a_tap(control: Control, guest: FakeGuest, answer: str | None):
    def wait(params):
        if params["index"] == 0:
            return FakeGuest._ui_wait(guest, params)
        if answer is None:
            return {"found": False, "disappeared": False, "element": {}, "waited_ms": 0}
        return guest._app("missing") if answer == "not_found" else refuse(answer)

    guest.overrides["ui.wait"] = wait
    assert control.ui_tap("alpha", "New note", None, "control", "exact", None)["tapped"]


def refuse(code: str):
    from vphone_mcp.fake.guest import GuestRefusal

    raise GuestRefusal(code, "no")


@pytest.mark.parametrize("first", [True, False], ids=["first match", "second match"])
def test_a_slow_phone_cannot_hide_a_second_match(control: Control, guest: FakeGuest, monkeypatch, first: bool):
    clock = [0.0]
    monkeypatch.setattr("vphone_mcp.control.time.monotonic", lambda: clock[0])

    def wait(params):
        if params["index"] == 0 and not first:
            return FakeGuest._ui_wait(guest, params)
        clock[0] += 12
        return refuse("timeout")

    guest.overrides["ui.wait"] = wait
    error = fails("too_slow", control.ui_tap, "alpha", "New note", None, "control", "exact", None)
    assert "nothing was tapped" in error.message and guest.touches == []

    def unavailable(_):
        clock[0] += 12
        return refuse("unavailable")

    guest.overrides["ui.wait"] = unavailable
    fails("phone_unavailable", control.ui_tap, "alpha", "New note", None, "control", "exact", None)


@pytest.mark.parametrize("name", CHANGES)
def test_an_action_the_phone_gave_up_on_is_uncertain_and_sent_once(control: Control, guest: FakeGuest, name: str):
    method = METHODS[name]
    if method == "push":
        pytest.skip("no method of the phone")
    guest.overrides[method] = lambda _: refuse("timeout")
    error = fails("outcome_unknown", CHANGES[name], control, "alpha")
    assert "not repeated" in error.message and error.details["cause"] == "phone_timeout"
    assert [r.get("method") for r in guest.requests].count(method) == 1


def test_an_unverified_app_in_front_is_not_given_as_a_fact(tools: Tools, control: Control, guest: FakeGuest):
    assert tools.app_foreground("alpha")["bundle_id"] == NOTES
    guest.starting = True
    answer = tools.app_foreground("alpha")
    assert set(answer) == {"verified", "unverified_answer", "warning"} and answer["verified"] is False
    assert answer["unverified_answer"]["source"] == "unavailable" and "screenshot" in answer["warning"]

    guest.overrides["apps.foreground"] = lambda _: {"bundle_id": NOTES, "verified": "yes"}
    assert tools.app_foreground("alpha")["verified"] is False
    guest.overrides["ui.tree"] = lambda _: {"elements": [], "count": 0, "foreground_after": {"verified": False}}
    assert "warning" in tools.screen_text("alpha", "tree", 5, False, False)["foreground_after"]
    guest.overrides["apps.launch"] = lambda _: {"pid": 5}
    launched = control.app_launch("alpha", NOTES)
    assert launched["frontmost_verified"] is False and "screenshot" in launched["note"]


@pytest.mark.parametrize("name", CHANGES)
def test_device_actions_can_run_without_verified_foreground(control: Control, guest: FakeGuest, name: str):
    guest.starting = True
    CHANGES[name](control, "alpha")
    if name not in {"screen_tap", "screen_swipe"}:
        assert "apps.foreground" not in [r.get("method") for r in guest.requests]


def test_a_real_failure_while_looking_stops_the_tap(control: Control, guest: FakeGuest):
    guest.overrides["ui.wait"] = lambda p: FakeGuest._ui_wait(guest, p) if p["index"] == 0 else refuse("unavailable")
    fails("phone_unavailable", control.ui_tap, "alpha", "New note", None, "control", "exact", None)
    assert guest.touches == []


@pytest.mark.parametrize(
    ("text", "identifier", "role", "match", "code"),
    [
        ("Nothing", None, "control", "exact", "element_not_found"),
        ("new", None, "control", "exact", "element_not_found"),
        ("Demo Notes", None, "control", "exact", "element_not_found"),
        ("Hidden", None, "control", "exact", "element_not_found"),
        (None, None, "control", "exact", "invalid_selector"),
        ("a", "b", "control", "exact", "invalid_selector"),
        ("  ", None, "control", "exact", "invalid_selector"),
        ("New note", None, " ", "exact", "invalid_selector"),
    ],
)
def test_no_tap_without_a_match(control: Control, guest: FakeGuest, text, identifier, role, match, code: str):
    fails(code, control.ui_tap, "alpha", text, identifier, role, match, None)
    assert guest.touches == []


def test_the_answer_says_when_another_element_was_tapped(control: Control, guest: FakeGuest):
    guest.overrides["ui.tap_element"] = lambda _: {"tapped": True, "element": {"label": "Buy", "role": "button"}}
    assert "another element" in control.ui_tap("alpha", "New note", None, "control", "exact", None)["warning"]


@pytest.mark.parametrize(("x", "y"), [(393, 10), (10, 852), (1179, 2556), (-1, 5), (float("nan"), 5)])
def test_points_outside_the_screen_are_refused(control: Control, guest: FakeGuest, x: float, y: float):
    error = fails("outside_screen", control.ui_tap_point, "alpha", x, y, "tap", 1)
    assert "393 by 852 points" in error.message and "not the pixels" in error.hint
    fails("outside_screen", control.ui_swipe, "alpha", 5, 5, x, y, 1)
    assert guest.touches == []


def test_only_point_based_requests_are_sent(control: Control, guest: FakeGuest):
    control.ui_tap_point("alpha", 392.5, 851, "tap", 1)
    control.ui_swipe("alpha", 1, 2, 3, 4, 1)
    assert guest.touches == [{"x": 392.5, "y": 851}, {"from": [1, 2], "to": [3, 4], "seconds": 1}]
    assert {request["t"] for request in guest.requests} <= {"rpc", "ping"}


@pytest.mark.parametrize(
    ("text", "method", "used"),
    [
        ("plain text!", "auto", "input.type"),
        ("a" * 201, "auto", "input.paste"),
        ("Grüße", "auto", "input.paste"),
        ("two\nlines", "auto", "input.paste"),
        ("plain", "paste", "input.paste"),
    ],
)
def test_text_is_typed_or_pasted(control: Control, guest: FakeGuest, text: str, method: str, used: str):
    control.ui_type("alpha", text, method)
    assert (guest.typed, sent(guest)) == (text, [used])


@pytest.mark.parametrize(
    ("text", "method"), [("", "auto"), ("é", "keys"), ("a" * 2001, "keys"), ("é" * 40000, "auto"), ("\ud800", "auto")]
)
def test_text_that_cannot_be_typed(control: Control, guest: FakeGuest, text: str, method: str):
    fails("invalid_text", control.ui_type, "alpha", text, method)
    assert guest.requests == []


@pytest.mark.parametrize(("button", "key"), [(None, None), ("home", "a"), (None, "A b"), (None, "cmd+"), (None, "")])
def test_bad_keys_are_refused(control: Control, guest: FakeGuest, button, key):
    fails("invalid_key", control.ui_press, "alpha", button, key)
    assert guest.requests == []


def test_waiting(tools: Tools, guest: FakeGuest):
    assert tools.ui_wait("alpha", "New note", None, "element", "exact", False, 0)["happened"]
    assert not tools.ui_wait("alpha", "Nothing", None, "element", "exact", False, 0)["happened"]
    assert tools.ui_wait("alpha", "Nothing", None, "element", "exact", True, 0)["happened"]
    password = tools.ui_wait("alpha", "Password", None, "element", "exact", False, 0)
    assert "not-a-real" not in json.dumps(password)
    guest.overrides["ui.wait"] = lambda _: refuse("unavailable")
    fails("phone_unavailable", tools.ui_wait, "alpha", "x", None, "element", "exact", False, 0)


# MARK: Apps


def test_install_uses_a_fresh_file_and_leaves_none(control: Control, guest: FakeGuest):
    before = set(guest.files)
    assert control.app_install("alpha", "hello.ipa", False)["bundle_id"] == "com.example.hello"
    assert set(guest.files) == before
    path = next(r["path"] for r in guest.requests if r["t"] == "push")
    assert path.startswith("/private/var/root/Library/Caches/vphone-mcp-")


def test_installing_over_an_app_must_be_asked_for(control: Control, guest: FakeGuest):
    control.app_install("alpha", "hello.ipa", False)
    fails("already_installed", control.app_install, "alpha", "hello.ipa", False)
    assert sent(guest).count("apps.install") == 1
    assert control.app_install("alpha", "hello.ipa", True)["upgraded"] is True


def test_a_failed_upload_names_what_may_be_left(control: Control, guest: FakeGuest):
    guest.method_faults["push"] = "drop"
    left = fails("outcome_unknown", control.app_install, "alpha", "hello.ipa", False).details["uploaded_file"]
    assert "apps.install" not in sent(guest)
    guest.method_faults.clear()
    guest.files[left] = b"part"
    token = control.file_delete("alpha", left, None)["confirmation_token"]
    assert control.file_delete("alpha", left, token)["removed"]


def test_apps_that_are_not_installed(control: Control, guest: FakeGuest, inbox: Inbox, tmp_path: Path):
    (inbox.folder / "apple.ipa").write_bytes(make_ipa("com.apple.mobilesafari"))
    (inbox.folder / "system.ipa").write_bytes(make_ipa("com.example.system"))
    (inbox.folder / "broken.ipa").write_bytes(b"PK not a zip")
    (inbox.folder / "odd.ipa").write_bytes(make_ipa("bad id/.."))
    with zipfile.ZipFile(inbox.folder / "empty.ipa", "w") as archive:
        archive.writestr("readme.txt", "x")
    guest.apps[0]["bundle_id"] = "com.example.system"
    fails("system_app", control.app_install, "alpha", "apple.ipa", True)
    fails("system_app", control.app_install, "alpha", "system.ipa", True)
    for name in ("broken.ipa", "odd.ipa", "empty.ipa", "note.txt"):
        fails("not_an_app", control.app_install, "alpha", name, True)
    assert sent(guest) == []


def test_app_details_come_from_the_file(inbox: Inbox):
    app = {"bundle_id": "com.example.hello", "name": "Hello", "version": "1.0"}
    assert inspect_app(inbox.file("hello.ipa")) == app


@pytest.mark.parametrize("bundle_id", ["", "a b", "../x", "a/b", "x" * 256])
def test_bad_bundle_ids_are_refused(control: Control, guest: FakeGuest, bundle_id: str):
    fails("invalid_bundle_id", control.app_launch, "alpha", bundle_id)
    fails("invalid_bundle_id", control.app_terminate, "alpha", bundle_id)
    fails("invalid_bundle_id", control.app_uninstall, "alpha", bundle_id, None)
    assert guest.requests == []


def test_the_home_screen_is_not_closed(control: Control, guest: FakeGuest):
    fails("system_app", control.app_terminate, "alpha", "com.apple.SpringBoard")
    assert guest.requests == []


@pytest.mark.parametrize(
    "url",
    ["example.com", "file:///etc/passwd", "JavaScript:alert(1)", "data:text/html,x", "http://[", "a b://c", "x:\n"],
)
def test_urls_that_are_not_opened(control: Control, guest: FakeGuest, url: str):
    fails("invalid_url", control.url_open, "alpha", url, None)
    assert guest.requests == []


def test_no_lasting_approval_is_stored(control: Control, guest: FakeGuest):
    control.url_open("alpha", "demo://x", NOTES)
    control.app_launch("alpha", NOTES)
    assert all("approve" not in request.get("params", {}) for request in guest.requests)


# MARK: Files


@pytest.mark.parametrize(
    "path",
    ["/etc/hosts", "/System/x", "/var/root/x", "/private/var", "/var/mobile", "/var/mobile/", "/var/mobileX/a", "/tmp"]
    + ["/private/var/root/Library/Caches/other.ipa", "/var/containers/Bundle/x"],
)
def test_other_places_are_not_written(control: Control, guest: FakeGuest, path: str):
    for call in (
        lambda: control.file_upload("alpha", "note.txt", path),
        lambda: control.folder_create("alpha", path),
        lambda: control.file_move("alpha", path, "/var/tmp/x"),
        lambda: control.file_move("alpha", WELCOME, path),
        lambda: control.file_copy("alpha", path, "/var/tmp/x"),
        lambda: control.file_copy("alpha", WELCOME, path),
        lambda: control.file_delete("alpha", path, None),
    ):
        fails("path_not_writable", call)
    assert guest.requests == []


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("/var/mobile/../root/x", "invalid_path"),
        ("/var/mobile/Library/Keychains/x", "path_denied"),
        ("x", "invalid_path"),
    ],
)
def test_bad_and_secret_paths_are_not_written(control: Control, guest: FakeGuest, path: str, code: str):
    fails(code, control.file_upload, "alpha", "note.txt", path)
    fails(code, control.file_copy, "alpha", path, "/var/tmp/x")
    fails(code, control.file_delete, "alpha", path, None)
    assert guest.requests == []


def test_links_out_of_the_allowed_folders_are_not_followed(control: Control, guest: FakeGuest):
    guest.links["/private/var/tmp/out"] = "/private/etc"
    guest.files["/private/var/tmp/out/hosts"] = b"x"
    for call in (
        lambda: control.file_delete("alpha", "/var/tmp/out/hosts", None),
        lambda: control.file_upload("alpha", "note.txt", "/var/tmp/out/new"),
        lambda: control.file_copy("alpha", "/var/tmp/out/hosts", "/var/tmp/x"),
        lambda: control.folder_create("alpha", "/var/tmp/out/new"),
    ):
        fails("path_not_writable", call)
    fails("not_a_file", control.file_delete, "alpha", "/var/tmp/out", None)

    guest.links["/private/var/tmp/out"] = "/private/var/mobile/Library/Keychains"
    fails("path_denied", control.file_copy, "alpha", "/var/tmp/out/hosts", "/var/tmp/x")
    guest.links["/private/var/tmp/out"] = "/private/var/mobile/Documents"
    assert control.file_copy("alpha", "/var/tmp/out/hosts", "/var/tmp/x")["to"] == "/private/var/tmp/x"


def test_nothing_is_overwritten(control: Control, guest: FakeGuest):
    guest.files["/private/var/tmp/there"] = b"old"
    for call in (
        lambda: control.file_upload("alpha", "note.txt", "/var/tmp/there"),
        lambda: control.file_upload("alpha", "note.txt", f"{DEMO_DATA}/Documents"),
        lambda: control.file_move("alpha", WELCOME, "/var/tmp/there"),
        lambda: control.file_copy("alpha", WELCOME, "/var/tmp/there"),
        lambda: control.folder_create("alpha", "/var/tmp/there"),
    ):
        fails("already_exists", call)
    fails("folder_not_found", control.file_upload, "alpha", "note.txt", "/var/tmp/none/x")
    fails("not_a_file", control.file_move, "alpha", f"{DEMO_DATA}/Documents", "/var/tmp/x")
    fails("file_not_found", control.file_copy, "alpha", "/var/tmp/none", "/var/tmp/x")
    assert sent(guest) == [] and guest.files["/private/var/tmp/there"] == b"old"


def test_an_existing_file_is_found_on_a_later_page(control: Control, guest: FakeGuest):
    guest.files |= {f"/private/var/tmp/{i:04d}": b"" for i in range(450)}
    fails("already_exists", control.file_upload, "alpha", "note.txt", "/var/tmp/0449")


def test_a_list_too_long_to_check_stops_the_action(control: Control, guest: FakeGuest):
    guest.overrides["files.list"] = lambda _: {"entries": [], "path": "x", "truncated": True, "next_cursor": "c1"}
    fails("list_too_long", control.file_upload, "alpha", "note.txt", "/var/tmp/x")
    assert sent(guest) == []


def test_upload_arrives_whole(control: Control, guest: FakeGuest, inbox: Inbox):
    data = bytes(range(256)) * 12_000
    (inbox.folder / "big é.bin").write_bytes(data)
    assert control.file_upload("alpha", "big é.bin", "/var/tmp/big é&x=?.bin")["size"] == len(data)
    assert guest.files["/private/var/tmp/big é&x=?.bin"] == data


@pytest.mark.parametrize(
    "name", ["", "..", "../outside.txt", "a/../../outside.txt", "/etc/passwd", "C:/x", "\\\\h\\s", "x:y"]
)
def test_files_outside_the_inbox_are_refused(control: Control, guest: FakeGuest, tmp_path: Path, name: str):
    (tmp_path / "outside.txt").write_text("private")
    fails("invalid_file", control.file_upload, "alpha", name, "/var/tmp/x")
    fails("invalid_file", control.app_install, "alpha", name, False)
    fails("file_not_in_inbox", control.file_upload, "alpha", "missing.txt", "/var/tmp/x")
    fails(
        "invalid_file" if name == "" else "file_not_in_inbox", control.file_upload, "alpha", name and ".", "/var/tmp/x"
    )
    assert guest.requests == []


def test_links_out_of_the_inbox_are_refused(control: Control, guest: FakeGuest, inbox: Inbox, tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.txt").write_text("private")
    if sys.platform == "win32":
        import _winapi

        # Unlike a symbolic link, every user may create a junction.
        _winapi.CreateJunction(str(outside), str(inbox.folder / "link"))
    else:
        (inbox.folder / "link").symlink_to(outside, target_is_directory=True)
    assert (inbox.folder / "link" / "private.txt").is_file()
    fails("file_not_in_inbox", control.file_upload, "alpha", "link/private.txt", "/var/tmp/x")
    assert guest.requests == []


# MARK: Audit log


def test_attempt_is_logged_before_sending(control: Control, guest: FakeGuest):
    seen = []
    guest.overrides["screen.unlock"] = lambda _: seen.extend(entries(control)) or {"locked": False}
    control.screen_unlock("alpha")
    assert [entry["event"] for entry in seen] == ["attempt"]
    attempt, result = entries(control)
    assert attempt["id"] == result["id"] and attempt["session"] == control.session.id
    assert (result["event"], result["outcome"], result["machine"]) == ("result", "done", "alpha")
    assert (result["tool"], result["tier"]) == ("screen_unlock", "change")


def test_nothing_is_sent_without_an_audit_log(control: Control, guest: FakeGuest):
    token = control.file_delete("alpha", WELCOME, None)["confirmation_token"]
    control.audit.path.mkdir(parents=True)
    for call in (*CHANGES.values(), *SECRET_READS.values()):
        fails("audit_failed", call, control, "alpha")
    fails("audit_failed", control.file_delete, "alpha", WELCOME, token)
    names = [request.get("method", request["t"]) for request in guest.requests]
    assert sent(guest) == [] and not {"clipboard.get", "keychain.list", "keychain.get"} & set(names)


def test_the_audit_log_holds_no_secrets(control: Control, guest: FakeGuest):
    add_element(guest, label="7", x=123.25, y=456.75)
    add_element(guest, label="hunter2")
    control.ui_tap("alpha", "7", None, "control", "exact", None)
    control.ui_tap("alpha", "hunter2", None, "control", "exact", None)
    control.ui_tap_point("alpha", 123.25, 456.75, "tap", 1)
    control.ui_type("alpha", "hunter2", "keys")
    control.ui_type("alpha", "hunter2 ü", "paste")
    control.ui_press("alpha", None, "z")
    control.ui_press("alpha", None, "return")
    control.url_open("alpha", "https://hunter2:hunter2@example.com/hunter2?token=hunter2#hunter2", None)
    control.url_open("alpha", "demo://hunter2/hunter2", None)
    control.clipboard_read("alpha")
    control.keychain_list("alpha", None, 0, 50)
    control.keychain_value("alpha", "genp", "demo@example.com", "DemoNotes", None, None)
    guest.overrides["input.type"] = lambda _: refuse_with("cannot type hunter2")
    fails("phone_operation_failed", control.ui_type, "alpha", "hunter2", "keys")

    text = control.audit.path.read_text(encoding="utf-8")
    for secret in ("hunter2", "123.25", "456.75", "not-a-real", "demo@example.com", '"z"', '"7"', "characters"):
        assert secret not in text, secret
    assert '"host": "example.com"' in text and '"scheme": "demo"' in text and '"key": "return"' in text
    assert {entry["tier"] for entry in entries(control)} == {"change", "secret"}


def refuse_with(message: str):
    from vphone_mcp.fake.guest import GuestRefusal

    raise GuestRefusal("operation_failed", message)


def test_the_audit_log_continues_over_sessions(control: Control, tmp_path: Path, inbox: Inbox):
    control.screen_unlock("alpha")
    later = Control(control.machines, Session(tmp_path / "sessions"), inbox)
    later.screen_unlock("alpha")
    assert later.audit.path == control.audit.path
    assert {entry["session"] for entry in entries(later)} == {control.session.id, later.session.id}


# MARK: Secrets


def test_secret_values_go_only_to_a_file(control: Control, guest: FakeGuest):
    results = {
        guest.clipboard: control.clipboard_read("alpha"),
        "not-a-real-keychain-secret": control.keychain_value("alpha", "genp", "demo@example.com", None, None, None),
    }
    for value, result in results.items():
        assert value not in json.dumps(result) and set(result["artifact"]) == {"path"}
        path = Path(result["artifact"]["path"])
        assert path.read_text(encoding="utf-8") == value
        assert path.parent == (control.session.folder / "alpha" / "secrets").resolve()
    index = (control.session.folder / "artifacts.jsonl").read_text(encoding="utf-8")
    # A hash or a length would help to guess a short secret.
    assert "sha256" not in index and "size" not in index and "not-a-real" not in index


def test_keychain_list_shows_names_without_values(control: Control, guest: FakeGuest):
    guest.keychain |= {("inet", f"user{i}", "s"): "not-a-real" for i in range(3)}
    page = control.keychain_list("alpha", None, 0, 3)
    assert (len(page["items"]), page["total"], page["next_offset"]) == (3, 4, 3)
    assert page["items"][0]["account"] == "demo@example.com"
    assert control.keychain_list("alpha", None, 3, 3)["next_offset"] is None
    assert control.keychain_list("alpha", "genp", 0, 3)["total"] == 1
    assert "not-a-real" not in json.dumps(page)

    # A value the phone should not send is dropped too.
    row = {"class": "genp", "account": "a", "data": "hunter2", "value": "hunter2"}
    guest.overrides["keychain.list"] = lambda _: {"count": 1, "diag": [], "items": [row]}
    assert "hunter2" not in json.dumps(control.keychain_list("alpha", None, 0, 3))


def test_empty_and_unnamed_secrets(control: Control, guest: FakeGuest):
    guest.clipboard = ""
    assert "artifact" not in control.clipboard_read("alpha")
    guest.overrides["keychain.get"] = lambda _: {"ok": True, "value": ""}
    assert "artifact" not in control.keychain_value("alpha", "genp", "a", None, None, None)
    before = len(guest.requests)
    fails("invalid_item", control.keychain_value, "alpha", "genp", None, "", None, "group")
    assert len(guest.requests) == before
