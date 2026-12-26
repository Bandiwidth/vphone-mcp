from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from vphone_mcp.driver import Capture
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import FakeGuest
from vphone_mcp.http_driver import VphonedHttpDriver
from vphone_mcp.permissions import ACTION_METHODS, SECRETS, Permissions
from vphone_mcp.phone import READ_ONLY_METHODS, Phone
from vphone_mcp.socket_driver import VphoneSocketDriver, connect_unix


def fails(code: str, action, *args, **kwargs) -> PhoneError:
    with pytest.raises(PhoneError) as caught:
        action(*args, **kwargs)
    assert caught.value.code == code, caught.value.message
    return caught.value


@pytest.fixture
def guest() -> FakeGuest:
    return FakeGuest()


# MARK: Dropped and broken connections


@pytest.mark.parametrize("fault", ["drop", "drop_mid_reply"])
def test_one_dropped_connection_is_retried(make_phone, guest: FakeGuest, sleeps, fault):
    phone = make_phone()
    phone.methods()
    guest.faults.append(fault)
    assert phone.call("apps.foreground")["name"] == "Demo Notes"
    assert sleeps == [1.0]


@pytest.mark.parametrize("fault", ["drop", "drop_mid_reply"])
def test_repeated_drops_fail_with_advice(make_phone, guest: FakeGuest, fault):
    phone = make_phone()
    phone.methods()
    guest.faults.extend([fault] * 5)
    error = fails("connection_dropped", phone.call, "apps.list")
    assert "ask for less" in error.hint
    assert len(guest.faults) == 3


@pytest.mark.parametrize("fault", ["not_connected", "mid_call_drop"])
def test_disconnected_agent_is_retried_five_times(make_phone, guest: FakeGuest, sleeps, fault):
    phone = make_phone()
    guest.faults.extend([fault] * 4)
    phone.ping()
    assert sleeps == [1.0] * 4
    guest.faults.extend([fault] * 5)
    fails("not_connected", phone.ping)


def test_localized_disconnect_is_recognized(make_phone, guest: FakeGuest):
    reply = '{"ok": false, "error": "客户机未连接"}\n'.encode()
    guest.faults.extend([reply] * 5)
    fails("not_connected", make_phone().ping)


def test_paused_phone_is_not_retried(make_phone, guest: FakeGuest, sleeps):
    guest.faults.append("paused")
    assert "paused" in fails("phone_error", make_phone().ping).message
    assert sleeps == []


@pytest.mark.parametrize("reply", ["garbage", b"[]\n", b'{"result": {}}\n', b"\xff\xfe\n", b"[" * 200_000 + b"\n"])
def test_malformed_replies(make_phone, guest: FakeGuest, reply):
    guest.faults.append(reply)
    fails("bad_reply", make_phone().ping)


def test_silent_phone_times_out(guest: FakeGuest):
    guest.faults.append("hang")
    driver = VphoneSocketDriver(Path("x"), connect=guest.connect)
    fails("timeout", driver.rpc, "apps.foreground", {}, timeout=0.2)


def test_a_timeout_says_what_to_do_and_is_not_repeated(guest: FakeGuest, sleeps):
    guest.method_faults["apps.foreground"] = "hang"
    phone = Phone("test", VphoneSocketDriver(Path("x"), connect=guest.connect), sleep=sleeps.append)
    error = fails("timeout", phone.call, "apps.foreground", timeout=0.2)
    assert "within 0.2 seconds" in error.message and "still be starting" in error.hint
    assert [r["method"] for r in guest.requests].count("apps.foreground") == 1 and sleeps == []


class PatientDriver:
    """Notes how long each request may take."""

    kind, pinned_version, image_suffix, tool_methods, lacks = "other", "2", ".png", {}, ()

    def __init__(self) -> None:
        self.allowed: dict[str, float] = {}

    def rpc(self, method, params, *, timeout):
        self.allowed[method] = timeout
        names = sorted(READ_ONLY_METHODS | set(ACTION_METHODS))
        return {"methods": [{"name": name} for name in names]} if method == "methods.list" else {}


def test_every_request_may_take_as_long_as_a_slow_phone_needs():
    """A real phone needed up to 33 seconds for one answer while it started, and sometimes more than 40."""
    driver = PatientDriver()
    phone = Phone("test", driver, Permissions(True, True, frozenset(SECRETS)))
    for method in READ_ONLY_METHODS:
        phone.call(method)
    for method in ACTION_METHODS:
        phone.act(method)
    assert set(driver.allowed) == READ_ONLY_METHODS | set(ACTION_METHODS)
    assert min(driver.allowed.values()) >= 90
    assert VphonedHttpDriver.CHECK_SECONDS >= 90


# MARK: Size limits


def test_oversized_reply_is_discarded(make_phone, guest: FakeGuest):
    phone = make_phone(max_reply_bytes=200_000)
    phone.methods()
    guest.overrides["apps.list"] = lambda _: {"apps": ["x" * 300_000]}
    assert "smaller limit" in fails("reply_too_large", phone.call, "apps.list").hint


def test_endless_reply_stops_at_the_limit(make_phone, guest: FakeGuest):
    guest.faults.append(b"x" * 1_000_000)
    fails("reply_too_large", make_phone(max_reply_bytes=100_000).ping)


def test_oversized_request_is_not_sent(guest: FakeGuest):
    driver = VphoneSocketDriver(Path("x"), connect=guest.connect)
    fails("request_too_large", driver.rpc, "files.list", {"path": "/" + "a" * (1 << 20)}, timeout=5)
    assert guest.requests == []


# MARK: What the phone supports


def test_missing_method_is_not_supported_and_not_sent(make_phone, sleeps):
    fake = FakeGuest(missing=frozenset({"ui.ocr"}))
    error = fails("not_supported", make_phone(fake).call, "ui.ocr")
    assert error.message == "ui.ocr is not supported on this phone."
    assert {r["method"] for r in fake.requests} == {"methods.list"}
    assert sleeps == []


def test_missing_param_is_not_supported(make_phone):
    fake = FakeGuest(missing_params=frozenset({("logs.syslog", "category")}))
    phone = make_phone(fake)
    phone.call("logs.syslog", {"seconds": 1})
    assert "category" in fails("not_supported", phone.call, "logs.syslog", {"category": "x"}).message


def test_unreadable_method_list_lets_the_phone_decide(make_phone):
    fake = FakeGuest(missing=frozenset({"ui.ocr"}))
    fake.method_faults["methods.list"] = "drop"
    phone = make_phone(fake)
    assert phone.call("apps.foreground")["pid"] == 402
    fails("not_supported", phone.call, "ui.ocr")


def test_missing_file_is_not_mistaken_for_a_missing_method(make_phone):
    fails("phone_not_found", make_phone().call, "files.read", {"path": "/nope"})


def test_method_list_is_read_again_after_an_upgrade(make_phone):
    fake = FakeGuest(missing=frozenset({"ui.ocr"}))
    phone = make_phone(fake)
    fails("not_supported", phone.call, "ui.ocr")
    fake.catalog = FakeGuest().catalog
    assert phone.call("ui.ocr")["count"] == 1


# MARK: Read-only


@pytest.mark.parametrize("method", ["apps.uninstall", "files.remove", "input.tap", "keychain.list", "nope"])
def test_other_methods_never_leave_this_server(make_phone, guest: FakeGuest, method):
    fails("refused", make_phone().call, method, {"force": True})
    assert guest.requests == []


def test_method_that_now_needs_force_is_refused(make_phone, guest: FakeGuest):
    guest.overrides["methods.list"] = lambda _: {"methods": [{"name": "apps.list", "force": "always"}]}
    fails("refused", make_phone().call, "apps.list")


@pytest.mark.parametrize("verb", ["tap", "swipe", "key", "shell", "snapshot", "stop"])
def test_socket_driver_sends_no_other_verbs(guest: FakeGuest, verb: str):
    driver = VphoneSocketDriver(Path("x"), connect=guest.connect)
    fails("refused", driver._request, {"t": verb}, timeout=1)
    assert guest.requests == []


@pytest.mark.parametrize("mode", ["none", "bridged", "off", ""])
def test_socket_driver_knows_two_network_modes(guest: FakeGuest, mode: str):
    fails("refused", VphoneSocketDriver(Path("x"), connect=guest.connect).network, mode)
    assert guest.requests == []


# MARK: The connection is replaceable


class OtherDriver:
    """Has nothing to do with sockets."""

    kind = "other"

    def ping(self):
        pass

    def rpc(self, method, params, *, timeout):
        return {"methods": [{"name": "apps.foreground"}]} if method == "methods.list" else {"name": "Other"}

    def screenshot(self, destination):
        destination.write_bytes(b"\x89PNG\r\n\x1a\n")
        return Capture(destination, 1, 1)

    def pull(self, guest_path, destination):
        return destination.write_bytes(b"data")


def test_phone_works_with_another_driver():
    phone = Phone("x", OtherDriver())
    assert phone.call("apps.foreground") == {"name": "Other"}
    fails("not_supported", phone.call, "apps.list")


# MARK: The real Unix socket


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_windows_gets_a_clear_answer():
    fails("unsupported_platform", connect_unix, Path("x"), 1)


unix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs Unix sockets")


@pytest.fixture
def short_folder():
    folder = Path(tempfile.mkdtemp(prefix="vpt-", dir="/tmp"))
    yield folder
    shutil.rmtree(folder)


@unix_only
@pytest.mark.parametrize("depth", [0, 3])
def test_real_unix_socket(guest: FakeGuest, short_folder: Path, depth: int):
    folder = short_folder.joinpath(*["n" * 40] * depth)
    folder.mkdir(parents=True, exist_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    before = os.getcwd()
    try:
        os.chdir(folder)
        server.bind("vphone.sock")
    finally:
        os.chdir(before)
    server.listen()
    with server:
        thread = threading.Thread(target=lambda: guest.serve(server.accept()[0]), daemon=True)
        thread.start()
        VphoneSocketDriver(folder / "vphone.sock").ping()
        thread.join(5)
    assert guest.requests == [{"t": "ping"}]


@unix_only
def test_only_a_socket_is_opened(short_folder: Path):
    path = short_folder / "vphone.sock"
    fails("not_running", connect_unix, path, 1)
    path.write_text("not a socket")
    fails("unsafe_socket", connect_unix, path, 1)
    path.unlink()
    path.symlink_to(short_folder / "elsewhere")
    fails("unsafe_socket", connect_unix, path, 1)
