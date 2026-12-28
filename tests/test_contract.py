"""What this server relies on must exist in the published method list of both pinned versions."""

from __future__ import annotations

import hashlib
from importlib.resources import files

import pytest

from vphone_mcp import PINNED_VPHONE_VERSION, PINNED_WINDOWS_VPHONED_VERSION, catalog
from vphone_mcp.appaudit.service import Audits
from vphone_mcp.fake.guest import FakeGuest, GuestRefusal, make_ipa
from vphone_mcp.fake.http_guest import FakeHttpGuest
from vphone_mcp.http_driver import VphonedHttpDriver
from vphone_mcp.permissions import ACTION_METHODS, CHANGE, DESTROY, FORCED_CHANGES, SECRETS, Permissions
from vphone_mcp.phone import READ_ONLY_METHODS
from vphone_mcp.socket_driver import VphoneSocketDriver
from vphone_mcp.tools import TOOL_METHODS

DRIVERS = [VphoneSocketDriver, VphonedHttpDriver]
# Only a traffic capture sends these, for the certificate it made itself.
FORCED = {"security.ca_install", "security.ca_remove"}
VERSIONS = [driver.pinned_version for driver in DRIVERS]

PEM = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n"

USES = [
    (tool, method, params, results)
    for tool, methods in TOOL_METHODS.items()
    for method, (params, results) in methods.items()
]


@pytest.mark.parametrize(
    ("version", "digest", "count"),
    [
        ("3.4.6", "5067cdba4633ffd0d173ce462ddff51d3d15182e2a9cbc3cd3e2838b271f5c41", 222),
        ("2.20.0", "9e1fc59e06cb990eea301c75ed04be713f105c4440b66143d6623889b6ffbbc4", 212),
    ],
)
def test_pinned_catalogs_are_the_published_ones(version: str, digest: str, count: int):
    data = (files("vphone_mcp") / "data" / f"methods-{version}.tsv").read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    assert len(catalog.pinned(version)) == count


def test_drivers_use_the_pinned_versions():
    assert VERSIONS == [PINNED_VPHONE_VERSION, PINNED_WINDOWS_VPHONED_VERSION] == ["3.4.6", "2.20.0"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", sorted(READ_ONLY_METHODS))
def test_every_allowed_method_is_read_only(version: str, name: str):
    method = catalog.pinned(version)[name]
    assert method.force == "never"
    assert not method.is_mutating


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("tool", "name", "params", "results"), USES)
def test_params_and_results_match(
    version: str, tool: str, name: str, params: tuple[str, ...], results: tuple[str, ...]
):
    method = catalog.pinned(version)[name]
    assert [p for p in params if method.param(p) is None] == []
    assert [p.name for p in method.params if p.required and p.name not in params] == []
    assert [r for r in results if method.result(r) is None] == []


def test_methods_the_drivers_use_themselves_are_read_only():
    for driver in DRIVERS:
        for methods in driver.tool_methods.values():
            for name, (params, results) in methods.items():
                method = catalog.pinned(driver.pinned_version)[name]
                assert method.force == "never" and not method.is_mutating
                assert all(method.param(p) for p in params) and all(method.result(r) for r in results)


def test_every_allowed_method_is_used_and_declared():
    assert {name for _, name, _, _ in USES} == READ_ONLY_METHODS | set(ACTION_METHODS)
    assert not READ_ONLY_METHODS & set(ACTION_METHODS)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("name", "permission"), ACTION_METHODS.items())
def test_every_action_has_the_right_permission(version: str, name: str, permission: str):
    method = catalog.pinned(version)[name]
    assert method.is_mutating == (permission in (CHANGE, DESTROY))
    # A change that vphone asks to force must not pass as an ordinary one, unless it is named as such.
    assert method.force == ("always" if name in FORCED | {"apps.uninstall"} else "never")


def test_forced_changes_are_only_the_two_known_ones():
    assert FORCED_CHANGES == FORCED


def test_no_method_of_a_forbidden_kind_is_used():
    used = READ_ONLY_METHODS | set(ACTION_METHODS)
    kinds = ("processes.", "script.", "system.", "apfs.", "services.", "developer_mode.", "bootstrap.", "settings.")
    assert [name for name in used if name.startswith(kinds)] == []


@pytest.fixture
def permissions() -> Permissions:
    return Permissions(True, True, frozenset(SECRETS))


def no_positions():
    raise GuestRefusal("unavailable", "Cannot bind accessibility coordinates to a unique foreground scene")


def test_tools_send_only_declared_params(tools, control, guest: FakeGuest):
    """Runs every tool, so a param missing from TOOL_METHODS cannot hide."""
    path = next(p for p in guest.files if p.endswith("welcome.txt"))
    tools.machine_status("alpha")
    tools.network_info("alpha")
    tools.screen_text("alpha", "tree", 10, True, True)
    tools.screen_text("alpha", "ocr", 10, True, True)
    for touch in (
        lambda shot: tools.screen_element("alpha", shot, 10, 10),
        lambda shot: control.screen_tap("alpha", shot, 10, 10, "tap", 1),
        lambda shot: control.screen_swipe("alpha", shot, 10, 10, 10, 90, 0.2),
    ):
        touch(tools.screenshot("alpha", False)[0]["screenshot_id"])
    control.screen_auto_lock("alpha", 0)
    guest.overrides["ui.tree"] = lambda p: guest._ui_tree(p) if p.get("nested") else no_positions()
    tools.screen_text("alpha", "tree", 10, True, True)
    del guest.overrides["ui.tree"]
    tools.apps_list("alpha", "all", 1, "c1")
    tools.app_info("alpha", "com.example.demonotes")
    tools.app_foreground("alpha")
    guest.elements[1]["identifier"] = "new-note"
    tools.machines.phone("alpha").call("ui.element.attributes", {"identifier": "new-note", "match": "exact"})
    tools.files_list("alpha", "/var/mobile", 1, "c0")
    tools.files_find("alpha", "/var/mobile", "txt", 1, "c0")
    tools.file_read("alpha", path, 0, 100)
    tools.file_pull("alpha", path)
    tools.logs_capture("alpha", 1, "DemoNotes", "all", 5, "s", "c", "x")
    tools.crashes_list("alpha", "x", 1, "c0")
    tools.method_search("", "alpha", 5)
    Audits(tools).app_collect("alpha", "com.example.demonotes")
    for gone in (True, False):
        tools.ui_wait("alpha", "New note", None, "control", "exact", gone, 0)
    control.ui_tap("alpha", "New note", None, "control", "exact", None)
    for gesture in ("tap", "double_tap", "long_press"):
        control.ui_tap_point("alpha", 1, 1, gesture, 1)
    control.ui_swipe("alpha", 1, 1, 2, 2, 1)
    control.ui_type("alpha", "a", "keys")
    control.ui_type("alpha", "a", "paste")
    control.ui_press("alpha", "home", None)
    control.ui_press("alpha", None, "tab")
    control.screen_unlock("alpha")
    control.app_install("alpha", "hello.ipa", False)
    control.app_launch("alpha", "com.example.hello")
    control.app_terminate("alpha", "com.example.hello")
    control.url_open("alpha", "https://example.com", "com.example.hello")
    token = control.app_uninstall("alpha", "com.example.hello", None)["confirmation_token"]
    control.app_uninstall("alpha", "com.example.hello", token)
    control.folder_create("alpha", "/var/tmp/new")
    control.file_upload("alpha", "note.txt", "/var/tmp/new/a")
    control.file_copy("alpha", "/var/tmp/new/a", "/var/tmp/new/b")
    control.file_move("alpha", "/var/tmp/new/b", "/var/tmp/new/c")
    token = control.file_delete("alpha", "/var/tmp/new/c", None)["confirmation_token"]
    control.file_delete("alpha", "/var/tmp/new/c", token)
    control.clipboard_read("alpha")
    control.keychain_list("alpha", "genp", 0, 5)
    control.keychain_value("alpha", "genp", "demo@example.com", "DemoNotes", None, None)
    phone = tools.machines.phone("alpha")
    sha256 = phone.act("security.ca_install", {"pem": PEM})["sha256"]
    assert phone.call("security.ca_list")["anchors"][0]["sha256"] == sha256
    phone.act("security.ca_remove", {"sha256": sha256})

    declared: dict[str, set[str]] = {}
    for _, name, params, _ in USES:
        declared.setdefault(name, set()).update(params)
    # The driver for vphone-windows takes its screenshots with a method of the phone.
    sent = [r for r in guest.requests if r["t"] == "rpc" and r["method"] != "screen.screenshot"]
    assert {r["method"] for r in sent} == READ_ONLY_METHODS | set(ACTION_METHODS)
    for request in sent:
        extra = {"force"} if request["method"] in FORCED | {"apps.uninstall"} else set()
        assert set(request["params"]) <= declared[request["method"]] | extra, request["method"]


@pytest.mark.parametrize("guest", [FakeGuest(), FakeHttpGuest()], ids=VERSIONS)
def test_fake_answers_have_the_published_fields(guest: FakeGuest):
    extra = {"screen.screenshot"} if isinstance(guest, FakeHttpGuest) else set()
    params = {
        "apps.info": {"bundle_id": "com.example.demonotes"},
        "files.list": {"path": "/private/var"},
        "files.find": {"root": "/private/var", "pattern": "a"},
        "files.read": {"path": next(iter(guest.files)), "limit": 1},
        "files.copy": {"from": next(iter(guest.files)), "to": "/a"},
        "files.rename": {"from": "/a", "to": "/b"},
        "files.remove": {"path": "/b"},
        "files.mkdir": {"path": "/c"},
        "apps.install": {"path": "/hello.ipa"},
        "apps.launch": {"bundle_id": "com.example.demonotes"},
        "apps.terminate": {"bundle_id": "com.example.demonotes"},
        "apps.open_url": {"url": "https://example.com"},
        "apps.uninstall": {"bundle_id": "com.example.hello", "force": True},
        "input.button": {"name": "home"},
        "input.key": {"name": "tab"},
        "input.type": {"text": "a"},
        "input.paste": {"text": "a"},
        "input.swipe": {"from": [1, 1], "to": [2, 2]},
        "display.auto_lock.set": {"seconds": 0},
        "input.touch_sequence": {"events": [{"phase": "down", "x": 0, "y": 0, "delay_ms": 0}], "normalized": True},
        "ui.element_at": {"x": 1, "y": 1},
        "ui.element.attributes": {"text": "New note"},
        "keychain.get": {"account": "demo@example.com"},
        "security.ca_install": {"pem": PEM, "force": True},
        "security.ca_remove": {"sha256": hashlib.sha256(b"\0\1\2").hexdigest(), "force": True},
    }
    params |= {name: {"text": "New note"} for name in ("ui.wait", "ui.wait_gone", "ui.tap_element")}
    params |= {name: {"x": 1, "y": 1} for name in ("input.tap", "input.double_tap", "input.long_press")}
    guest.files["/hello.ipa"] = make_ipa()
    order = [*sorted(READ_ONLY_METHODS | extra), "files.copy", *(n for n in ACTION_METHODS if n != "files.copy")]
    for name in order:
        method = catalog.pinned(guest.version)[name]
        reply = guest.call(name, params.get(name, {}))
        unknown = [key for key in reply if method.result(key) is None]
        assert unknown == [], name
