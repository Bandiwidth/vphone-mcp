"""The connection to a vphone-windows phone: loopback only, the right phone only, and broken replies."""

from __future__ import annotations

import json
import os
import socket
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from vphone_mcp.emulator import EMULATOR, EmulatorCheck, Process, connection_owner, has_record, inspect_process
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.http_guest import FAKE_ECID, FakeHttpGuest
from vphone_mcp.http_driver import VphonedHttpDriver, connect_loopback, require_loopback
from vphone_mcp.machines import Config, Machines
from vphone_mcp.permissions import Permissions
from vphone_mcp.phone import Phone
from vphone_mcp.support import WINDOWS

PORT = 4456


def fails(code: str, action, *args, **kwargs) -> PhoneError:
    with pytest.raises(PhoneError) as caught:
        action(*args, **kwargs)
    assert caught.value.code == code, caught.value.message
    return caught.value


@pytest.fixture
def guest() -> FakeHttpGuest:
    return FakeHttpGuest()


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "phone"
    path.mkdir()
    (path / "ecid").write_text(f"{FAKE_ECID:#x}\r\n", encoding="ascii")
    return path


@pytest.fixture
def make_driver(guest: FakeHttpGuest, folder: Path) -> Callable[..., VphonedHttpDriver]:
    def make(fake: FakeHttpGuest | None = None, **options) -> VphonedHttpDriver:
        options = {"identify": lambda _: "same process", "connect": (fake or guest).connect} | options
        return VphonedHttpDriver(folder, PORT, **options)

    return make


@pytest.fixture
def make_phone(make_driver, sleeps: list[float]) -> Callable[..., Phone]:
    def make(fake: FakeHttpGuest | None = None, **options) -> Phone:
        return Phone("test", make_driver(fake, **options), sleep=sleeps.append)

    return make


# MARK: Loopback only

ELSEWHERE = [
    "0.0.0.0",
    "192.168.1.20",
    "10.0.0.5",
    "8.8.8.8",
    "169.254.1.1",
    "128.0.0.1",
    "localhost",
    "example.com",
    "127.0.0.1.example.com",
    "127.0.0.1@8.8.8.8",
    "127.1",
    "2130706433",
    "0177.0.0.1",
    "::",
    "::1",
    "::ffff:8.8.8.8",
    "",
    " 127.0.0.1",
]


@pytest.mark.parametrize("host", ELSEWHERE)
def test_other_addresses_are_refused(guest: FakeHttpGuest, folder: Path, monkeypatch, host: str):
    def forbidden(*_):
        raise AssertionError("tried to connect")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    fails("not_loopback", require_loopback, host)
    fails("not_loopback", connect_loopback, host, PORT, 1)
    fails("not_loopback", VphonedHttpDriver, folder, PORT, identify=lambda _: 1, host=host, connect=guest.connect)
    assert guest.connections == 0


def test_loopback_is_the_only_address_ever_dialed(folder: Path, monkeypatch):
    dialed = []

    def connect(_, address):
        dialed.append(address)
        raise ConnectionRefusedError

    monkeypatch.setattr(socket.socket, "connect", connect)
    fails("not_running", VphonedHttpDriver(folder, PORT, identify=lambda _: 1).ping)
    assert dialed == [("127.0.0.1", PORT)]


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        ("not json", "must be JSON"),
        ("[]", "must be JSON"),
        ('{"*": {"folder": "/x", "port": 1}}', "not a machine name"),
        ('{"a": {"folder": "FOLDER", "port": 1, "host": "192.168.1.20"}}', "exactly a folder and a port"),
        ('{"a": {"folder": "FOLDER"}}', "exactly a folder and a port"),
        ('{"a": "FOLDER"}', "exactly a folder and a port"),
        ('{"a": {"folder": "relative", "port": 1}}', "absolute"),
        ('{"a": {"folder": "FOLDER", "port": "4456"}}', "from 1 to 65535"),
        ('{"a": {"folder": "FOLDER", "port": true}}', "from 1 to 65535"),
        ('{"a": {"folder": "FOLDER", "port": 0}}', "from 1 to 65535"),
        ('{"mine": {"folder": "FOLDER", "port": 1}}', "in both"),
    ],
)
def test_bad_windows_settings_stop_the_server(tmp_path: Path, value: str, problem: str):
    value = value.replace("FOLDER", tmp_path.as_posix())
    with pytest.raises(ValueError, match=problem):
        Config.from_env({"VPHONE_MCP_WINDOWS_PHONES": value, "VPHONE_MCP_ALLOWED_MACHINES": "mine"})


def test_windows_settings(folder: Path, tmp_path: Path):
    value = json.dumps({"mine": {"folder": str(folder), "port": 4466}, "gone": {"folder": str(tmp_path), "port": 1}})
    config = Config.from_env({"VPHONE_MCP_WINDOWS_PHONES": value})
    machines = Machines(tmp_path / "none", config.allowed, config.windows, windows_running=tmp_path / "running")
    assert machines.phone("mine").driver.kind == "vphone-windows"
    row = {"runs_on": "vphone-windows", "support": WINDOWS}
    assert machines.listing()["machines"] == [
        {"name": "mine", **row, "state": "not_running", "vphone_version": None},
        {"name": "gone", **row, "state": "machine_not_found"},
    ]
    fails("machine_not_found", machines.phone, "gone")
    fails("machine_not_allowed", machines.phone, "other")


# MARK: The right phone: its ECID


def test_the_phone_is_checked_once_before_use(make_driver, guest: FakeHttpGuest):
    driver = make_driver()
    driver.ping()
    driver.rpc("apps.foreground", {}, timeout=5)
    assert [r.get("method", r["t"]) for r in guest.requests] == ["device.info", "ping", "apps.foreground"]


def test_an_empty_identity_does_not_skip_the_phone_check(make_driver, guest: FakeHttpGuest):
    guest.udid = "0000FE01-0000000000000BAD"
    fails("wrong_phone", make_driver(identify=lambda _: None).ping)


def test_another_process_is_checked_again(make_driver, guest: FakeHttpGuest):
    owners = iter(["first", "first", "second", "second"])
    driver = make_driver(identify=lambda _: next(owners))
    driver.ping()
    guest.udid = "0000FE01-0000000000000BAD"
    fails("wrong_phone", driver.ping)
    assert [r["t"] for r in guest.requests].count("ping") == 1


@pytest.mark.parametrize(
    ("udid", "code"),
    [
        ("0000FE01-0000000000000BAD", "wrong_phone"),
        ("", "unverified_phone"),
        (None, "unverified_phone"),
        (7, "unverified_phone"),
        ("my-own-udid", "unverified_phone"),
        (f"0000FE01-{FAKE_ECID:016X}\n", "unverified_phone"),
    ],
)
def test_wrong_or_unknown_phone_is_never_used(make_driver, tmp_path: Path, guest: FakeHttpGuest, udid, code):
    guest.udid = udid
    driver = make_driver()
    calls = [
        (driver.ping,),
        (driver.rpc, "apps.list", {}),
        (driver.screenshot, tmp_path / "a.jpg"),
        (driver.pull, "/x", tmp_path / "b"),
    ]
    for action, *args in calls:
        error = fails(code, action, *args, **({"timeout": 5} if action == driver.rpc else {}))
        assert not udid or str(udid) not in error.to_json()
    assert {r.get("method") for r in guest.requests} == {"device.info"}
    assert not list(tmp_path.glob("*.*"))


@pytest.mark.parametrize("text", [None, "", "no number", "0x" + "1" * 17, "0x1 0x2", "é"])
def test_unreadable_ecid_file_means_no_use(make_driver, guest: FakeHttpGuest, folder: Path, text: str | None):
    (folder / "ecid").unlink()
    if text is not None:
        (folder / "ecid").write_text(text, encoding="utf-8")
    fails("unverified_phone", make_driver().ping)
    assert guest.requests == []


def test_phone_that_cannot_name_itself_is_not_used(make_driver):
    fails("unverified_phone", make_driver(FakeHttpGuest(missing=frozenset({"device.info"}))).ping)


# MARK: The right process: vphone-windows and its record

STARTED = 639_022_000_000_000_000


@pytest.fixture
def running(tmp_path: Path, folder: Path) -> Path:
    path = tmp_path / "running"
    path.mkdir()
    write_record(path, folder)
    return path


def write_record(running: Path, folder: Path, **changes) -> None:
    record = {"Pid": 77, "VM": folder.as_posix(), "Vsock": PORT, "Qmp": 4455, "Started": str(STARTED)} | changes
    (running / "77.json").write_text(json.dumps(record), encoding="utf-8")


def check(folder: Path, running: Path, pid: int | None = 77, **changes) -> EmulatorCheck:
    process = {"pid": 77, "image": EMULATOR, "started": STARTED + 9_000_000, "is_current_user": True} | changes
    return EmulatorCheck(folder, PORT, running, owner=lambda _: pid, inspect=lambda _: Process(**process))


def test_recorded_emulator_is_accepted(folder: Path, running: Path):
    assert check(folder, running)(None) == (77, STARTED + 9_000_000)
    write_record(running, folder, VM=folder.as_posix().upper() + "/")
    if sys.platform == "win32":
        check(folder, running)(None)
    assert has_record(running, folder, PORT) is (sys.platform == "win32")
    assert not has_record(running, folder, PORT + 1)


@pytest.mark.parametrize(
    ("code", "process", "record"),
    [
        ("wrong_phone", {"image": "python.exe"}, {}),
        ("wrong_phone", {"image": "qemu-system-aarch64.exe.evil.exe"}, {}),
        ("unverified_phone", {"is_current_user": False}, {}),
        ("unverified_phone", {"started": STARTED + 20_000_000}, {}),
        ("unverified_phone", {}, {"Started": None}),
        ("unverified_phone", {}, {"Started": "x"}),
        ("wrong_phone", {}, {"VM": "C:/other/phone"}),
        ("wrong_phone", {}, {"VM": ""}),
        ("wrong_phone", {}, {"VM": None}),
        ("wrong_phone", {}, {"Vsock": 4466}),
    ],
)
def test_other_programs_and_phones_are_refused(folder: Path, running: Path, code: str, process, record):
    write_record(running, folder, **record)
    fails(code, check(folder, running, **process), None)


@pytest.mark.parametrize("content", [None, "", "[]", "{", "x" * 70_000])
def test_missing_or_broken_record_is_refused(folder: Path, running: Path, content: str | None):
    (running / "77.json").unlink()
    if content is not None:
        (running / "77.json").write_text(content, encoding="utf-8")
    fails("unverified_phone", check(folder, running), None)
    assert not has_record(running, folder, PORT)


def test_unknown_owner_is_refused(folder: Path, running: Path):
    assert fails("unverified_phone", check(folder, running, pid=None), None).retryable
    unreadable = EmulatorCheck(folder, PORT, running, owner=lambda _: 77, inspect=lambda _: None)
    assert "administrator" in fails("unverified_phone", unreadable, None).hint


def test_nothing_is_sent_to_an_unchecked_program(make_driver, guest: FakeHttpGuest, folder: Path, running: Path):
    received = []
    client, server = socket.socketpair()
    with server:
        driver = make_driver(
            identify=check(folder, running, image="python.exe"), connect=lambda *_: client
        )
        fails("wrong_phone", driver.ping)
        received.append(server.recv(100))
    assert received == [b""]


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
def test_windows_names_the_real_owner_of_a_connection(folder: Path, running: Path):
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        with connect_loopback("127.0.0.1", port, 5) as connection:
            assert connection_owner(connection) == os.getpid()
        process = inspect_process(os.getpid())
        assert process.image.lower().startswith("python") and process.is_current_user
        # This test is itself a program that is not the emulator.
        fails("wrong_phone", VphonedHttpDriver(folder, port, identify=EmulatorCheck(folder, port, running)).ping)


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
def test_windows_does_not_open_system_processes():
    assert inspect_process(4) is None


@pytest.mark.skipif(sys.platform == "win32", reason="not for Windows")
def test_other_systems_get_a_clear_answer():
    fails("unsupported_platform", inspect_process, os.getpid())


# MARK: Dropped, slow and broken replies


@pytest.mark.parametrize("fault", ["drop", "drop_mid_reply"])
def test_one_dropped_connection_is_retried(make_phone, guest: FakeHttpGuest, sleeps, fault):
    phone = make_phone()
    phone.methods()
    guest.faults.append(fault)
    assert phone.call("apps.foreground")["name"] == "Demo Notes"
    assert sleeps == [1.0]


@pytest.mark.parametrize("fault", ["drop", "drop_mid_reply"])
def test_repeated_drops_fail_with_advice(make_phone, guest: FakeHttpGuest, fault):
    phone = make_phone()
    phone.methods()
    guest.faults.extend([fault] * 5)
    assert "ask for less" in fails("connection_dropped", phone.call, "apps.list").hint
    assert len(guest.faults) == 3


def test_phone_that_is_still_starting_is_retried_five_times(make_phone, guest: FakeHttpGuest, sleeps):
    phone = make_phone()
    guest.faults.extend(["not_connected"] * 4)
    phone.ping()
    assert sleeps == [1.0] * 4
    guest.faults.extend(["not_connected"] * 5)
    fails("not_connected", phone.ping)


@pytest.mark.parametrize("fault", ["hang", "slow"])
def test_slow_phone_times_out(make_driver, guest: FakeHttpGuest, tmp_path: Path, fault: str):
    """`slow` sends a byte every 20 ms, so only a limit on the whole exchange ends it."""
    driver = make_driver()
    driver.ping()
    guest.faults.append(fault)
    fails("timeout", driver.rpc, "apps.foreground", {}, timeout=0.3)


def test_a_slow_first_check_takes_no_time_from_the_request(make_driver, guest: FakeHttpGuest):
    guest.overrides["device.info"] = lambda _: time.sleep(0.6) or {"udid": guest.udid}
    assert make_driver().rpc("apps.foreground", {}, timeout=0.4)["name"] == "Demo Notes"


def test_an_action_is_not_sent_when_the_check_takes_too_long(make_driver, guest: FakeHttpGuest):
    driver = make_driver()
    driver.CHECK_SECONDS = 0.3
    guest.method_faults["device.info"] = "hang"
    phone = Phone("test", driver, Permissions(change=True))
    phone._methods, phone._methods_at = {"input.tap": {}}, time.monotonic()
    error = fails("check_timeout", phone.act, "input.tap", {"x": 1, "y": 1})
    assert "not sent" in error.message and "still be starting" in error.hint
    assert [r["method"] for r in guest.requests] == ["device.info"]


REPLIES = {
    "not HTTP": b"hello\r\n\r\n",
    "no length": b"HTTP/1.1 200 OK\r\n\r\n{}",
    "two lengths": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
    "bad length": b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n{}",
    "huge number": b"HTTP/1.1 200 OK\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n{}",
    "chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
    "odd header": b"HTTP/1.1 200 OK\r\nno colon\r\nContent-Length: 2\r\n\r\n{}",
    "endless header": b"HTTP/1.1 200 OK\r\nX: " + b"a" * 200_000,
    "interim": b"HTTP/1.1 100 Continue\r\n\r\n",
    "list": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]",
    "bad text": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xff\xfe",
    "too deep": b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n" + b"[" * 200_000,
    "error without reason": b"HTTP/1.1 500 X\r\nContent-Length: 2\r\n\r\n{}",
    "garbage": "garbage",
    "not the emulator": "not_a_phone",
}


@pytest.mark.parametrize("reply", REPLIES.values(), ids=REPLIES.keys())
def test_malformed_replies(make_phone, guest: FakeHttpGuest, sleeps, reply):
    phone = make_phone()
    phone.ping()
    guest.faults.append(reply)
    fails("bad_reply", phone.ping)
    assert sleeps == []


def test_result_that_is_not_an_object(make_driver, guest: FakeHttpGuest):
    guest.overrides["apps.list"] = lambda _: ["x"]
    fails("bad_reply", make_driver().rpc, "apps.list", {}, timeout=5)


def test_busy_phone_says_so(make_phone, guest: FakeHttpGuest):
    phone = make_phone()
    phone.ping()
    guest.faults.append("health_busy")
    assert "still running" in phone.ping().message


# MARK: Size limits


def test_oversized_reply_is_refused_by_its_header(make_phone, guest: FakeHttpGuest):
    phone = make_phone(max_reply_bytes=200_000)
    phone.methods()
    guest.faults.append(b"HTTP/1.1 200 OK\r\nContent-Length: 200001\r\n\r\n")
    assert "smaller limit" in fails("reply_too_large", phone.call, "apps.list").hint


def test_oversized_request_is_not_sent(make_driver, guest: FakeHttpGuest):
    fails("request_too_large", make_driver().rpc, "files.list", {"path": "/" + "a" * (1 << 20)}, timeout=5)
    assert guest.connections == 0


def test_large_reply_arrives_whole(make_driver, guest: FakeHttpGuest):
    guest.overrides["apps.list"] = lambda _: {"apps": ["x" * 5_000_000]}
    assert len(make_driver().rpc("apps.list", {}, timeout=20)["apps"][0]) == 5_000_000


# MARK: Files and images


def test_file_names_are_sent_exactly(make_driver, guest: FakeHttpGuest, tmp_path: Path):
    name = "/var/a b&path=/etc/x?#%2e+é\r\nHost: evil"
    guest.files[name] = b"data"
    assert make_driver().pull(name, tmp_path / "f") == 4
    assert guest.requests[-1] == {"t": "pull", "path": name}
    assert (tmp_path / "f").read_bytes() == b"data"


def test_empty_file(make_driver, guest: FakeHttpGuest, tmp_path: Path):
    guest.files["/empty"] = b""
    assert make_driver().pull("/empty", tmp_path / "f") == 0
    assert (tmp_path / "f").read_bytes() == b""


@pytest.mark.parametrize(("fault", "code"), [("drop_mid_reply", "connection_dropped"), ("none", "file_too_large")])
def test_failed_download_leaves_no_file(make_driver, guest: FakeHttpGuest, tmp_path: Path, fault: str, code: str):
    guest.files["/big"] = bytes(300_000)
    driver = make_driver(max_file_bytes=299_999 if code == "file_too_large" else 1 << 20)
    driver.ping()
    if fault != "none":
        guest.faults.append(fault)
    folder = tmp_path / "out"
    folder.mkdir()
    fails(code, driver.pull, "/big", folder / "f")
    assert list(folder.iterdir()) == []


def test_missing_file(make_driver, tmp_path: Path):
    fails("phone_not_found", make_driver().pull, "/nope", tmp_path / "f")


def test_full_disk_is_not_blamed_on_the_phone(make_driver, guest: FakeHttpGuest, tmp_path: Path):
    guest.files["/a"] = b"data"
    fails("save_failed", make_driver().pull, "/a", tmp_path / "missing" / "f")


@pytest.mark.parametrize("data", [None, "", "***", "aGVsbG8="])
def test_screenshot_that_is_not_an_image(make_driver, guest: FakeHttpGuest, tmp_path: Path, data):
    guest.overrides["screen.screenshot"] = lambda _: {"data": data}
    fails("bad_reply", make_driver().screenshot, tmp_path / "s.jpg")
    assert not (tmp_path / "s.jpg").exists()


# MARK: What the phone supports


def test_missing_method_is_not_supported_and_not_sent(make_phone, sleeps):
    fake = FakeHttpGuest(missing=frozenset({"ui.ocr"}))
    assert fails("not_supported", make_phone(fake).call, "ui.ocr").message == "ui.ocr is not supported on this phone."
    assert {r["method"] for r in fake.requests} == {"device.info", "methods.list"}
    assert sleeps == []


def test_missing_screenshot_method_is_not_supported(make_phone, tmp_path: Path):
    fake = FakeHttpGuest(missing=frozenset({"screen.screenshot"}))
    fails("not_supported", make_phone(fake).screenshot, tmp_path / "s.jpg")


def test_missing_param_is_not_supported(make_phone):
    fake = FakeHttpGuest(missing_params=frozenset({("logs.syslog", "category")}))
    assert "category" in fails("not_supported", make_phone(fake).call, "logs.syslog", {"category": "x"}).message


def test_unreadable_method_list_lets_the_phone_decide(make_phone):
    fake = FakeHttpGuest(missing=frozenset({"ui.ocr"}))
    fake.method_faults["methods.list"] = "drop"
    phone = make_phone(fake)
    assert phone.call("apps.foreground")["pid"] == 402
    fails("not_supported", phone.call, "ui.ocr")


# MARK: Read-only


@pytest.mark.parametrize("method", ["apps.uninstall", "files.remove", "input.tap", "keychain.list", "udid.set"])
def test_other_methods_never_leave_this_server(make_phone, guest: FakeHttpGuest, method: str):
    fails("refused", make_phone().call, method, {"force": True})
    assert guest.connections == 0


@pytest.mark.parametrize(
    ("verb", "target"),
    [
        ("PUT", "/v1/files/other?path=/x"),
        ("DELETE", "/v1/files/content?path=/x"),
        ("DELETE", "/v1/keychain"),
        ("POST", "/v1/apps/install"),
        ("GET", "/v1/shell"),
    ],
)
def test_other_routes_are_refused(make_driver, verb: str, target: str):
    client, server = socket.socketpair()
    with client, server:
        fails("refused", make_driver()._exchange, client, verb, target, None, 1e12)
        server.setblocking(False)
        with pytest.raises(BlockingIOError):
            server.recv(1)
