"""Programs, signing profiles, cookie files, packed settings, shared folders and keychain lock classes."""

from __future__ import annotations

import base64
import json
import plistlib
import random
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vphone_mcp.appaudit import collect, package, program, stored
from vphone_mcp.appaudit.service import Audits
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_BUNDLE, DEMO_DATA, DEMO_SHARED, FakeGuest
from vphone_mcp.fake.program import make_cookies, make_profile, make_program
from vphone_mcp.permissions import Permissions
from vphone_mcp.tools import Tools

APP = "com.example.demonotes"
GROUP = f"DEMO.{APP}"
PROGRAM = f"{DEMO_BUNDLE}/DemoNotes"


@pytest.fixture
def audits(tools: Tools) -> Audits:
    return Audits(tools)


def saved(folder: Path, data: bytes) -> Path:
    path = folder / "program"
    path.write_bytes(data)
    return path


def app_of(guest: FakeGuest) -> dict:
    return next(app for app in guest.apps if app["bundle_id"] == APP)


def lock_row(protection: str, group: str = GROUP) -> dict:
    return {"class": "genp", "accessGroup": group, "protection": protection, "source": "database"}


# MARK: Programs


@pytest.mark.parametrize("fat", [False, True])
def test_a_readable_program(tmp_path: Path, fat: bool):
    texts = [
        "http://old.example.com/ping",
        "http://www.w3.org/2000/svg",
        "/Applications/Cydia.app",
        "/Users/someone/Demo/Sync.swift",
        "FridaGadget",
        "setInspectable:",
        "https://staging.example.com/v1",
        "AKIAIOSFODNN7EXAMPLE",
    ]
    names = ["_CC_MD5", "_ptrace", "_OBJC_CLASS_$_UIWebView", "___stack_chk_fail"]
    path = saved(tmp_path, make_program(texts, names, ["@rpath/XCTest.framework/XCTest"], fat=fat))
    facts, hits = program.check(path)
    assert (facts["state"], facts["architecture"], facts["minimum_ios"]) == ("readable", "arm64", "14.0")
    assert facts["position_independent"] and facts["stack_check"] and facts["calls_of_interest"] == ["ptrace"]
    assert facts["jailbreak_marks"] == ["/Applications/Cydia.app"] and facts["analysis_tool_marks"] == ["FridaGadget"]
    rules = {rule for rule, _, _ in hits}
    assert rules >= {
        "APP-PLAIN-HTTP-ADDRESS",
        "APP-JAILBREAK-CHECK",
        "APP-BUILD-PATH",
        "APP-TEST-SERVER",
        "WEB-INSPECTABLE",
        "WEB-OLD-VIEW",
        "CRYPTO-OLD-HASH",
    }
    assert "AKIAIOSFODNN7EXAMPLE" not in str(hits) and "someone" not in str(hits) and "w3.org" not in str(hits)
    assert [rule for rule, _, _ in package.check_loaded(facts["libraries_loaded"])] == ["APP-TEST-TOOL"]
    # The place in a hit is the place in the file.
    place = next(place for rule, place, _ in hits if rule == "APP-PLAIN-HTTP-ADDRESS")
    assert path.read_bytes()[int(place.rsplit(" ", 1)[1], 16) :].startswith(b"http://old.example.com")


def test_an_encrypted_program_says_so(tmp_path: Path):
    path = saved(tmp_path, make_program(["/Applications/Cydia.app"], ["_CC_MD5"], encrypted=True))
    facts, hits = program.check(path)
    assert facts["state"] == "encrypted" and facts["jailbreak_marks"] == []
    # The table of names is outside of the encrypted part.
    assert [rule for rule, _, _ in hits] == ["CRYPTO-OLD-HASH"]
    assert program.search(path, "a", 0, 10) == (True, [], False)


def test_damaged_programs_only_give_an_error(tmp_path: Path):
    good = make_program(["Some text here"] * 20, ["_ptrace"], fat=True)
    chance = random.Random(1)  # noqa: S311
    wrong = [b"", b"x" * 31, b"x" * 5000, good[:40], good[:4200], struct.pack(">II", 0xCAFEBABE, 0xFFFFFFFF) * 9]
    for _ in range(400):
        data = bytearray(good)
        for _ in range(chance.randrange(1, 6)):
            start = chance.choice((0, 4096))
            data[start + chance.randrange(600)] = chance.choice((0, 1, 0x7F, 0xFF))
        wrong.append(bytes(data))
    started = time.monotonic()
    for data in wrong:
        try:
            program.check(saved(tmp_path, data))
        except PhoneError as error:
            assert error.code == "damaged"
    assert time.monotonic() - started < 30


def test_search_never_shows_or_confirms_a_secret(tmp_path: Path):
    hidden = "q8Zk3LwP0sVb7NxT2mRf9JcY5hGd1AeU"
    key = ["-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0B", "-----END PRIVATE KEY-----"]
    texts = ["password=hunter2secret", hidden, *key, "Hello there", "Hello again"]
    path = saved(tmp_path, make_program(texts))
    for guess in ("hunter2", hidden[:8], "MIIEvQ"):
        assert program.search(path, guess, 0, 10)[1] == [], guess
    assert "hunter2" not in str(program.search(path, "", 0, 100))
    _, rows, more = program.search(path, "HELLO", 0, 1)
    assert [row["text"] for row in rows] == ["Hello there"] and more
    assert [row["text"] for row in program.search(path, "hello", 1, 1)[1]] == ["Hello again"]


def test_program_from_the_phone_to_the_search(audits: Audits, guest: FakeGuest):
    assert audits.app_collect("alpha", APP)["app"]["program_path"] == PROGRAM
    asked = len(guest.requests)
    result = audits.app_audit("alpha", APP, None)
    assert result["program"]["state"] == "readable" and "not-a-real" not in json.dumps(result)
    assert any("only its text" in text for text in result["not_checked"])
    found = audits.program_search("alpha", APP, "demo notes", 0, 10, None)
    assert found["texts"][0]["text"] == "Hello from Demo Notes" and "encrypted" not in found
    assert "not-a-real-password" not in json.dumps(audits.program_search("alpha", APP, "password", 0, 10, None))
    assert len(guest.requests) == asked


def test_encrypted_program_is_reported_as_not_checked(audits: Audits, guest: FakeGuest):
    guest.files[PROGRAM] = make_program(["Hello from Demo Notes"], encrypted=True)
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    assert result["program"]["state"] == "encrypted"
    assert any("it is encrypted" in text for text in result["not_checked"])
    found = audits.program_search("alpha", APP, "hello", 0, 10, None)
    assert found["texts"] == [] and "no result means nothing" in found["encrypted"]
    written = audits.report_write("alpha", APP, None, None, False, None, None)["files"]
    assert "encrypted" in Path(written["markdown"]["path"]).read_text(encoding="utf-8")


def test_large_or_linked_program_is_not_taken(audits: Audits, guest: FakeGuest, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(collect, "MAX_PROGRAM_BYTES", 100)
    skipped = audits.app_collect("alpha", APP)["skipped"]
    assert [row["path"] for row in skipped] == [PROGRAM]
    assert any("not saved or not readable" in text for text in audits.app_audit("alpha", APP, None)["not_checked"])
    guest.links[PROGRAM] = "/private/var/Keychains/keychain-2.db"
    assert audits.app_collect("alpha", APP)["app"]["program_path"] is None
    app_of(guest)["executable"] = "../../../../etc/passwd"
    assert audits.app_collect("alpha", APP)["app"]["program_path"] is None


# MARK: Package


def test_signing_profiles():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    profile = package.read_profile(make_profile())
    facts = package.profile_facts(profile)
    assert (facts["kind"], facts["devices"], facts["expires"]) == ("development", 1, "2030-01-01")
    assert "FAKE-DEVICE" not in str(facts)
    assert [rule for rule, _, _ in package.check_profile(profile, now)] == [
        "APP-NOT-STORE-BUILD",
        "APP-PROFILE-WILDCARD",
    ]
    old = package.read_profile(make_profile(ExpirationDate=datetime(2020, 1, 1), Entitlements={}))  # noqa: DTZ001
    assert package.profile_facts(old)["kind"] == "ad hoc"
    assert "APP-PROFILE-EXPIRED" in [rule for rule, _, _ in package.check_profile(old, now)]
    everyone = package.read_profile(make_profile(ProvisionsAllDevices=True))
    assert package.profile_facts(everyone)["kind"] == "enterprise"


def test_damaged_profiles():
    entities = b'<?xml version="1.0"?><!DOCTYPE p [<!ENTITY a "aaaa">]><plist><string>&a;</string></plist>'
    for data in (b"", b"<?xml </plist>", b"</plist><?xml", entities, b"<?xml" + b" " * (5 << 20) + b"</plist>"):
        with pytest.raises(PhoneError):
            package.read_profile(data)
    strange = {"Entitlements": [1], "ProvisionedDevices": "x", "ExpirationDate": "soon", "Name": {"a": 1}}
    assert list(package.check_profile(strange)) == []


def test_names_in_the_package():
    names = [
        "Frameworks/XCTest.framework",
        "PlugIns/DemoTests.xctest",
        "keys/client.p12",
        "main.jsbundle.map",
        ".git/config",
        "Frameworks/libswiftCore.dylib",
        "Frameworks/DemoKit.framework",
        "extra.dylib",
    ]
    found = [(rule, text) for rule, _, text in package.check_names(names)]
    assert found == [
        ("APP-TEST-TOOL", "XCTest.framework"),
        ("APP-TEST-TOOL", "DemoTests.xctest"),
        ("APP-KEY-FILE", "keys/client.p12"),
        ("APP-LEFTOVER-FILE", "main.jsbundle.map"),
        ("APP-LEFTOVER-FILE", ".git/config"),
        ("APP-LEFTOVER-FILE", "extra.dylib"),
    ]
    hits = list(package.check_asked_schemes({"LSApplicationQueriesSchemes": ["Cydia", "whatsapp", 1]}))
    assert [text for _, _, text in hits] == ["cydia"]


# MARK: Cookie files


def test_cookie_files():
    row = {"site": ".example.com", "name": "session", "value": "not-a-real-one", "expires": 1.9e9}
    data = make_cookies([row, row | {"name": "sid", "secure": True, "http_only": True}, row | {"name": "theme"}])
    cookies = stored.read_cookies(data)
    assert [(c.name, c.value, c.secure, c.http_only) for c in cookies][1] == ("sid", "not-a-real-one", True, True)
    assert cookies[0].expires == 1.9e9
    hits = list(stored.check_cookies(cookies, 1.8e9))
    assert "not-a-real-one" not in str(hits) and "theme" not in str(hits)
    assert [rule for rule, _, text in hits if text.startswith("sid")] == ["STORAGE-SESSION-COOKIE", "COOKIE-LONG-LIFE"]
    assert "COOKIE-LONG-LIFE" not in [rule for rule, _, _ in stored.check_cookies(cookies, 1.9e9)]


def test_damaged_cookie_files():
    good = make_cookies([{"site": "a.example", "name": "session", "value": "x", "expires": float("nan")}] * 3)
    list(stored.check_cookies(stored.read_cookies(good)))
    chance = random.Random(2)  # noqa: S311
    wrong = [good[:n] for n in range(0, len(good), 7)]
    for _ in range(500):
        data = bytearray(good)
        data[chance.randrange(len(data))] = chance.choice((0, 1, 0x7F, 0xFF))
        wrong.append(bytes(data))
    for data in wrong:
        try:
            list(stored.check_cookies(stored.read_cookies(data)))
        except PhoneError as error:
            assert error.code == "damaged"


def test_a_cookie_file_that_repeats_itself_stays_small():
    """Thousands of entries that all point at one huge cookie would be copied thousands of times."""
    size = 8 << 20
    start = 8 + 4 * 5000
    cookie = struct.pack("<8I8xdd", size - start, 0, 0, 0, 56, 56, 56, 56, 0.0, 0.0)
    page = (b"\0\0\1\0" + struct.pack("<5001I", 5000, *[start] * 5000) + cookie).ljust(size, b"a")
    started = time.monotonic()
    with pytest.raises(PhoneError):
        stored.read_cookies(b"cook" + struct.pack(">II", 1, len(page)) + page)
    assert time.monotonic() - started < 5


# MARK: Packed settings


def test_packed_settings_are_opened():
    inner = json.dumps({"apiToken": "x", "deeper": base64.b64encode(plistlib.dumps({"a": 1})).decode()})
    value = {"config": inner, "blob": plistlib.dumps({"b": 2}, fmt=plistlib.FMT_BINARY), "text": "nothing here"}
    found = dict(stored.unpack(value))
    assert set(found) == {"config", "blob", "config > deeper"} and found["config > deeper"] == {"a": 1}


def test_packed_settings_have_limits(monkeypatch: pytest.MonkeyPatch):
    layers = {"a": 1}
    for _ in range(10):
        layers = {"more": json.dumps(layers)}
    assert len(list(stored.unpack(layers))) == 4
    assert len(list(stored.unpack([json.dumps({"key": n}) + " " * 9 for n in range(1000)]))) == 300
    monkeypatch.setattr(stored, "_MAX_PACKED_BYTES", 100)
    assert len(list(stored.unpack([json.dumps({"key": "x" * 60})] * 9))) == 1
    assert list(stored.unpack(["[" * 50_000, '{"a": ' * 20_000, b"bplist00" + b"\xff" * 40])) == []


# MARK: Shared folders and keychain


def test_stored_things_on_the_phone(audits: Audits):
    collected = audits.app_collect("alpha", APP)
    assert collected["shared_folders"] == [{"group": f"group.{APP}", "path": DEMO_SHARED}]
    result = audits.app_audit("alpha", APP, None)
    files = {(row["title"], row["file"]) for row in result["leads"]}
    assert any(file == f"Shared group.{APP}/shared.json" for _, file in files)
    assert any("cookie" in title.casefold() and file.endswith("Cookies.binarycookies") for title, file in files)
    places = [place["place"] for row in result["leads"] for place in row["places"]]
    assert any("remoteConfig > apiToken" in place for place in places)
    assert result["checked"]["web_session_files"] == 1


@pytest.mark.parametrize(
    "path",
    [
        "/private/var/Keychains",
        "/private/var/mobile/Containers/Shared/AppGroup/",
        "/private/var/mobile/Containers/Shared/AppGroup/../../Data/x",
        "relative",
        None,
        7,
    ],
)
def test_wrong_shared_folders_are_left_alone(audits: Audits, guest: FakeGuest, path):
    app_of(guest)["group_containers"] = {"group.x": path}
    result = audits.app_collect("alpha", APP)
    assert result["shared_folders"] == [] and "shared folder" in result["notes"][0]
    assert all(row["path"].startswith((DEMO_BUNDLE, DEMO_DATA)) for row in result["files"])


def test_only_so_many_shared_folders():
    groups = {f"g{n:02d}": f"/private/var/mobile/Containers/Shared/AppGroup/{n}" for n in range(30)}
    found, notes = collect.shared_folders({"group_containers": groups})
    assert len(found) == collect.MAX_GROUPS and len(notes) == 1


def test_lock_classes_need_their_permission(audits: Audits, guest: FakeGuest):
    guest.locks = [lock_row("dk")]
    audits.app_collect("alpha", APP)
    assert "keychain.list" not in [request["t"] for request in guest.requests]
    result = audits.app_audit("alpha", APP, None)
    assert result["keychain"] == [] and any("their list is off" in text for text in result["not_checked"])


def test_lock_classes_of_the_app(tools: Tools, guest: FakeGuest):
    tools.machines.permissions = Permissions(secrets=frozenset({"keychain-list"}))
    audits = Audits(tools)
    guest.locks = [lock_row("dk"), lock_row("ck"), lock_row("aku"), lock_row("aku"), lock_row("dk", "OTHER.app")]
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    assert {row["lock"]: row["items"] for row in result["keychain"]} == {
        "always": 1,
        "after first unlock": 1,
        "when unlocked, this device only": 2,
    }
    assert "OTHER.app" not in json.dumps(result) and "demo@example.com" not in json.dumps(result["keychain"])
    titles = {row["title"] for row in result["leads"] if row["file"] == "keychain"}
    assert len(titles) == 2
    lines = [json.loads(line) for line in (tools.session.root / "audit.jsonl").read_text().splitlines()]
    assert {line["tool"] for line in lines} == {"app_collect"} and len(lines) == 2


def test_strange_keychain_answers():
    rows = stored.keychain_rows([None, 1, {}, lock_row("zz"), {"accessGroup": GROUP, "protection": 7}], [GROUP])
    assert [row["lock"] for row in rows] == ["unknown (zz)"] and list(stored.check_keychain(rows)) == []
    assert stored.own_groups({"application-identifier": "A.b", "keychain-access-groups": ["*", "A.*", 3]}) == ["A.b"]
    assert stored.own_groups(None) == []
