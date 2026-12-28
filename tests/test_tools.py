from __future__ import annotations

import json
from pathlib import Path

import pytest

from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_CRASH, DEMO_DATA, FakeGuest
from vphone_mcp.support import MAC_ONLY
from vphone_mcp.tools import MAX_READ_BYTES, MAX_REPLY_CHARS, Tools

on_mac = pytest.mark.parametrize("platform", ["mac"], indirect=True)
on_windows = pytest.mark.parametrize("platform", ["windows"], indirect=True)


def test_machine_status(tools: Tools, library: Path, platform: str):
    (library / "alpha" / "launchpad.json").write_text('{"bundle": "3.4.6"}', encoding="utf-8")
    status = tools.machine_status("alpha")
    assert status["reachable"] is True
    # vphone-windows records no version, so only the method list tells.
    assert status["matches_pinned_version"] is (True if platform == "mac" else None)
    assert status["pinned_version"] == ("3.4.6" if platform == "mac" else "2.20.0")
    assert status["methods"] == {
        "count": 222 if platform == "mac" else 212,
        "missing_compared_with_pinned": [],
        "new_compared_with_pinned": [],
    }
    assert status["unsupported_tools"] == ([] if platform == "mac" else sorted(MAC_ONLY))
    assert ("beta, untested on a real Mac" in status["support"]) == (platform == "mac")
    assert "health" not in status
    assert status["device"]["ios_version"] == "27.0.1"
    assert "udid" not in status["device"]


@on_windows
def test_windows_screenshot_is_named_when_unsupported(tools: Tools, guest: FakeGuest):
    del guest.catalog["ui.ocr"], guest.catalog["screen.screenshot"]
    assert tools.machine_status("alpha")["unsupported_tools"] == sorted(MAC_ONLY | {"screen_text (ocr)", "screenshot"})


@on_mac
def test_machine_status_names_unsupported_tools(tools: Tools, guest: FakeGuest):
    del guest.catalog["ui.ocr"], guest.catalog["device.info"]
    status = tools.machine_status("alpha")
    assert status["unsupported_tools"] == [
        "machine_status",
        "screen_swipe",
        "screen_tap",
        "screen_text (ocr)",
        "screenshot (for touches)",
    ]
    assert status["device"]["problem"]["code"] == "not_supported"
    assert status["methods"]["missing_compared_with_pinned"] == ["device.info", "ui.ocr"]


@on_mac
def test_machine_status_of_an_unreachable_phone(tools: Tools, guest: FakeGuest):
    guest.faults.append("paused")
    status = tools.machine_status("alpha")
    assert status["reachable"] is False
    assert "paused" in status["problem"]["message"]


@pytest.mark.parametrize("content", ["", "[]", '{"bundle": 3}', '{"bundle": "../../x"}', "{"])
def test_odd_launchpad_file_is_ignored(tools: Tools, library: Path, content: str):
    (library / "alpha" / "launchpad.json").write_text(content, encoding="utf-8")
    assert tools.machines.bundle_version("alpha") is None


@on_windows
def test_machine_status_of_the_wrong_phone(tools: Tools, guest: FakeGuest):
    guest.udid = "0000FE01-0000000000000BAD"
    status = tools.machine_status("alpha")
    assert (status["reachable"], status["problem"]["code"]) == (False, "wrong_phone")
    assert "device" not in status


def test_network_info_filters_invalid_and_undocumented_fields(tools: Tools, guest: FakeGuest):
    guest.overrides["device.network"] = lambda _: {
        "addresses": [
            {"interface": "en0", "address": "192.0.2.2", "other": "irrelevant"},
            "en0 192.0.2.2",
            "en0 FE80:0:0::1%en0",
            {"interface": "en2", "address": "hostname.example"},
            {"interface": "en3", "address": "fe80::1%bad scope"},
            {"interface": "bad\ninterface", "address": "192.0.2.3"},
            "not-an-interface-and-address",
            None,
        ],
    }
    assert tools.network_info("alpha") == {
        "machine": "alpha",
        "source": "device.network",
        "addresses": [
            {"interface": "en0", "address": "192.0.2.2", "family": "IPv4"},
            {"interface": "en0", "address": "fe80::1%en0", "family": "IPv6"},
        ],
        "total": 2,
        "truncated": False,
    }


def test_network_info_requires_an_address_list(tools: Tools, guest: FakeGuest):
    guest.overrides["device.network"] = lambda _: {"addresses": None}
    with pytest.raises(PhoneError) as error:
        tools.network_info("alpha")
    assert error.value.code == "bad_reply"


@on_windows
def test_windows_screenshot(tools: Tools):
    meta, image, kind = tools.screenshot("alpha", False)
    path = Path(meta["artifact"]["path"])
    assert (kind, meta["attached"], path.suffix) == ("jpeg", "changed copy", ".jpg")
    assert meta["original"]["lossless"] is False and image != path.read_bytes()


@on_mac
def test_screenshot(tools: Tools):
    meta, preview, kind = tools.screenshot("alpha", False)
    saved = Path(meta["artifact"]["path"]).read_bytes()
    assert (meta["original"]["width"], meta["original"]["height"]) == (1179, 2556)
    assert (meta["width"], meta["height"], meta["attached"], kind) == (692, 1500, "changed copy", "jpeg")
    assert preview and preview != saved
    meta, full, _ = tools.screenshot("alpha", True)
    assert meta["attached"] == "original" and "screenshot_id" not in meta
    assert full == Path(meta["artifact"]["path"]).read_bytes()


@on_mac
def test_screenshot_that_was_not_saved(tools: Tools, guest: FakeGuest):
    guest.method_faults["screenshot"] = b'{"ok": true, "result": {}}\n'
    with pytest.raises(PhoneError, match="did not save"):
        tools.screenshot("alpha", False)


def test_screen_text(tools: Tools):
    shown = tools.screen_text("alpha", "tree", 100, True, False)["items"]
    assert [e["label"] for e in shown] == ["Demo Notes", "New note", "Password"]
    assert tools.screen_text("alpha", "ocr", 100, True, False)["items"][0]["text"] == "Demo Notes"


def test_large_screen_is_cut_and_says_so(tools: Tools, guest: FakeGuest):
    guest.overrides["ui.tree"] = lambda _: {"count": 2000, "elements": [{"label": "x" * 200}] * 2000}
    result = tools.screen_text("alpha", "tree", 2000, True, False)
    assert len(json.dumps(result)) < MAX_REPLY_CHARS * 1.2
    assert result["omitted_from_reply"] == 2000 - len(result["items"]) > 0


def test_apps_are_paged(tools: Tools):
    first = tools.apps_list("alpha", "all", 2, None)
    second = tools.apps_list("alpha", "all", 2, first["next_cursor"])
    assert (len(first["apps"]), len(second["apps"]), second["truncated"]) == (2, 1, False)
    assert [a["name"] for a in tools.apps_list("alpha", "user", 50, None)["apps"]] == ["Demo Notes"]


def test_app_details(tools: Tools):
    assert tools.app_info("alpha", "com.example.demonotes")["data_path"] == DEMO_DATA
    with pytest.raises(PhoneError) as caught:
        tools.app_info("alpha", "com.example.nope")
    assert caught.value.code == "phone_not_found"


def test_files(tools: Tools):
    names = [e["name"] for e in tools.files_list("alpha", DEMO_DATA, 50, None)["entries"]]
    assert names == ["Documents", "Library"]
    found = tools.files_find("alpha", "/var/mobile", "WELCOME", 50, None)["matches"]
    assert found == [f"{DEMO_DATA}/Documents/welcome.txt"]
    assert tools.file_read("alpha", found[0], 0, 7)["content"] == "Welcome"


def test_file_kinds(tools: Tools, guest: FakeGuest):
    preferences = tools.file_read("alpha", f"{DEMO_DATA}/Library/Preferences/com.example.demonotes.plist", 0, 5000)
    assert preferences["kind"] == "plist"
    assert json.loads(preferences["content"])["launchCount"] == 7
    database = tools.file_read("alpha", f"{DEMO_DATA}/Library/notes.sqlite", 0, 5000)
    assert (database["kind"], database["content"]) == ("binary", None)
    guest.files["/broken.plist"] = b"bplist00" + b"\0" * 40
    guest.files["/bad.xml"] = b"<plist version='1.0'><dict><key>a</key></plist>"
    guest.files["/empty"] = b""
    assert tools.file_read("alpha", "/broken.plist", 0, 10)["kind"] == "binary"
    assert tools.file_read("alpha", "/bad.xml", 0, 10)["kind"] == "text"
    assert tools.file_read("alpha", "/empty", 0, 10)["content"] == ""


def test_large_file_is_refused_before_it_is_copied(tools: Tools, guest: FakeGuest):
    guest.files["/big"] = bytes(MAX_READ_BYTES + 1)
    with pytest.raises(PhoneError) as caught:
        tools.file_read("alpha", "/big", 0, 10)
    assert (caught.value.code, "file_pull" in caught.value.hint) == ("file_too_large", True)
    assert "pull" not in {r["t"] for r in guest.requests}


def test_file_that_grows_while_copied_is_removed(tools: Tools, guest: FakeGuest):
    guest.files["/grows"] = bytes(MAX_READ_BYTES + 1)
    guest.overrides["files.read"] = lambda _: {"size": 5, "total": 5}
    with pytest.raises(PhoneError, match="grew"):
        tools.file_read("alpha", "/grows", 0, 10)
    assert list((tools.session.folder / "alpha" / "files").iterdir()) == []


def test_logs_and_crashes(tools: Tools):
    logs = tools.logs_capture("alpha", 1, "DemoNotes", None, 100, None, None, None)
    raw = Path(logs["artifact"]["path"]).read_text(encoding="utf-8").splitlines()
    assert (logs["count"], len(raw), logs["omitted_from_reply"]) == (2, 2, 0)
    crash = tools.crashes_list("alpha", None, 50, None)["crashes"][0]["path"]
    assert crash == DEMO_CRASH
    assert "EXC_BAD_ACCESS" in tools.file_read("alpha", crash, 0, 5000)["content"]


def test_method_search(tools: Tools, guest: FakeGuest):
    del guest.catalog["ui.ocr"]
    reference = tools.method_search("ui ocr", None, 10)
    assert [m["name"] for m in reference["methods"]] == ["ui.ocr"]
    assert tools.method_search("ui.ocr", "alpha", 10)["total"] == 0
    row = tools.method_search("apps.uninstall", "alpha", 10)["methods"][0]
    assert (row["changes_state"], row["used_by_this_server"]) == (True, False)
