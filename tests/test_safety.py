from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_DATA, FakeGuest
from vphone_mcp.guest_path import check_guest_path
from vphone_mcp.machines import Config, Machines
from vphone_mcp.redact import MARK, redact, redact_text
from vphone_mcp.session import Session
from vphone_mcp.tools import Tools


def code_of(action, *args) -> str:
    with pytest.raises(PhoneError) as caught:
        action(*args)
    return caught.value.code


# MARK: Allowlist


@pytest.mark.parametrize(
    "name", ["secret-phone", "missing", "ALPHA", "alpha ", "../alpha", "alpha/../secret-phone", ""]
)
def test_machines_outside_the_allowlist_are_refused(tools: Tools, guest: FakeGuest, name: str):
    calls = [
        (tools.machine_status, name),
        (tools.screenshot, name, False),
        (tools.screen_text, name, "tree", 10, True, False),
        (tools.apps_list, name, "all", 10, None),
        (tools.app_info, name, "x"),
        (tools.app_foreground, name),
        (tools.files_list, name, "/", 10, None),
        (tools.files_find, name, "/", "x", 10, None),
        (tools.file_read, name, "/x", 0, 10),
        (tools.file_pull, name, "/x"),
        (tools.logs_capture, name, 1, None, None, 10, None, None, None),
        (tools.crashes_list, name, None, 10, None),
        (tools.method_search, "", name, 10),
    ]
    assert {code_of(*call) for call in calls} == {"machine_not_allowed"}
    assert guest.requests == []
    assert not tools.session.folder.exists()


def test_empty_allowlist_allows_nothing(library: Path):
    machines = Machines(library, Config.from_env({}).allowed)
    assert code_of(machines.phone, "alpha") == "machine_not_allowed"
    assert machines.listing() == {"machines": [], "hidden_machines": 2}


def test_listing_does_not_name_hidden_machines(tools: Tools):
    listing = tools.machines_list()
    assert [m["name"] for m in listing["machines"]] == ["alpha"]
    assert listing["hidden_machines"] == 1
    assert "secret-phone" not in json.dumps(listing)


@pytest.mark.parametrize("value", ["*", "a,*", "../x", "a/b", ".hidden", "a b"])
def test_bad_allowlist_stops_the_server(value: str):
    with pytest.raises(ValueError, match="not a machine name"):
        Config.from_env({"VPHONE_MCP_ALLOWED_MACHINES": value})


def test_config_paths(tmp_path: Path):
    config = Config.from_env({"VPHONE_LIBRARY_ROOT": str(tmp_path), "VPHONE_MCP_ALLOWED_MACHINES": "a, b,a"})
    assert (config.library, config.allowed) == (tmp_path, ("a", "b"))
    with pytest.raises(ValueError, match="absolute"):
        Config.from_env({"VPHONE_MCP_ARTIFACTS": "relative"})
    with pytest.raises(ValueError, match="VPHONE_MCP_INBOX"):
        Config.from_env({"VPHONE_MCP_INBOX": "relative"})


def test_linked_machine_is_refused(library: Path, tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (library / "linked").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this user may not create links")
    assert code_of(Machines(library, ("linked",)).phone, "linked") == "unsafe_machine"


# MARK: Paths on the phone


@pytest.mark.parametrize(
    "path",
    [
        "/var/Keychains/keychain-2.db",
        "/private/var/Keychains",
        "//var//keychains/x",
        "/private/var/keybags/systembag.kb",
        "/var/mobile/copy/keychain-2-debug.db",
        "/var/./Keychains/x",
    ],
)
def test_secret_stores_are_denied(tools: Tools, guest: FakeGuest, path: str):
    for call in (tools.file_read, "alpha", path, 0, 10), (tools.file_pull, "alpha", path):
        assert code_of(*call) == "path_denied"
    assert code_of(tools.files_list, "alpha", path, 10, None) == "path_denied"
    assert guest.requests == []


@pytest.mark.parametrize("path", ["relative", "", "/a/../b", "/a\0b", "/a\nb", "/" + "a" * 1024])
def test_bad_paths_are_refused(path: str):
    assert code_of(check_guest_path, path) == "invalid_path"


def test_paths_have_one_spelling():
    assert check_guest_path("/var/mobile/") == check_guest_path("//private/var/./mobile") == "/private/var/mobile"
    assert check_guest_path("/various") == "/various"


# MARK: Redaction


@pytest.mark.parametrize(
    "text",
    [
        "password=hunter2secret",
        "refreshToken: hunter2secret",
        '{"apiKey": "hunter2secret two"}',
        r"{\"client_secret\":\"hunter2secret\"}",
        "Authorization: Token hunter2secret",
        "Cookie: a=1; sid=hunter2secret",
        "Bearer hunter2secret",
        "postgres://user:hunter2secret@host/db",
        "eyJhbGciOiJIUzI1NiJ9.eyJodW50ZXIyc2VjcmV0.sig",
        "-----BEGIN RSA PRIVATE KEY-----\nhunter2secret\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nhunter2secret (cut off",
        "<key>authToken</key>\n<string>hunter2secret</string>",
    ],
)
def test_secrets_are_hidden(text: str):
    clean = redact_text(text)
    assert MARK in clean
    assert "hunter2secret" not in clean and "eyJodW50" not in clean
    assert redact_text(clean) == clean


@pytest.mark.parametrize("text", ["author: Jane", "/private/var/mobile", "com.apple.Preferences", "3 tokens left"])
def test_ordinary_text_is_kept(text: str):
    assert redact_text(text) == text


def test_values_under_telling_names_are_hidden():
    clean = redact({"userPassword": ["a"], "sessionToken": 12, "hasPasscode": True, "note": "ok"})
    assert clean == {"userPassword": MARK, "sessionToken": MARK, "hasPasscode": True, "note": "ok"}


def test_phone_errors_are_redacted():
    assert "hunter2" not in PhoneError("x", "cannot open password=hunter2").to_json()


def test_secret_across_a_page_break_is_hidden(tools: Tools, guest: FakeGuest):
    guest.files["/long.txt"] = b"x" * 95 + b"\npassword=hunter2secret end"
    text, offset = "", 0
    while offset is not None:
        page = tools.file_read("alpha", "/long.txt", offset, 10)
        text += page["content"]
        offset = page["next_offset"]
    assert text == "x" * 95 + f"\npassword={MARK} end"


def test_every_text_tool_redacts(tools: Tools):
    data = DEMO_DATA
    seen = json.dumps(
        [
            tools.file_read("alpha", f"{data}/Library/Preferences/com.example.demonotes.plist", 0, 5000),
            tools.file_read("alpha", f"{data}/Documents/config.json", 0, 5000),
            tools.logs_capture("alpha", 1, None, None, 100, None, None, None),
            tools.screen_text("alpha", "tree", 100, True, False),
        ]
    )
    for secret in ("not-a-real", "not.a.real"):
        assert secret not in seen
    assert seen.count(MARK) >= 5


# MARK: Session folder


def test_files_stay_in_the_session_folder(tools: Tools, guest: FakeGuest):
    guest.files["/var/x/..\\..\\evil:name?.txt"] = b"one"
    guest.files["/private" + "/var/x/..\\..\\evil:name?.txt"] = b"two"
    result = tools.file_pull("alpha", "/var/x/..\\..\\evil:name?.txt")
    saved = Path(result["artifact"]["path"])
    assert saved.parent == (tools.session.folder / "alpha" / "files").resolve()
    assert saved.read_bytes() == b"two"
    assert all(Path(r["local"]).is_relative_to(tools.session.folder.resolve()) for r in guest.requests if "local" in r)


@pytest.mark.parametrize("name", ["", "..", "/etc/passwd", "a" * 500, ".hidden", "CON", "x\n"])
def test_file_names_are_made_safe(tmp_path: Path, name: str):
    session = Session(tmp_path / "s")
    path = session.new_file("m", "files", name)
    path.write_bytes(b"x")
    assert path.parent == (session.folder / "m" / "files").resolve()
    assert session.new_file("m", "files", name) != path


def test_session_index(tools: Tools):
    result = tools.file_pull("alpha", f"{DEMO_DATA}/Documents/welcome.txt")
    header = json.loads((tools.session.folder / "session.json").read_text(encoding="utf-8"))
    assert header["format"] == "vphone-mcp-session/1"
    row = json.loads((tools.session.folder / "artifacts.jsonl").read_text(encoding="utf-8"))
    assert row["sha256"] == result["artifact"]["sha256"]
    assert row["source"] == f"{DEMO_DATA}/Documents/welcome.txt"
    assert (tools.session.folder / row["file"]).is_file()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_session_is_private(tools: Tools):
    saved = Path(tools.file_pull("alpha", f"{DEMO_DATA}/Documents/welcome.txt")["artifact"]["path"])
    assert os.stat(saved).st_mode & 0o077 == 0
    assert os.stat(tools.session.folder).st_mode & 0o077 == 0
