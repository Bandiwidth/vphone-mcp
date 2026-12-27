"""Recording traffic: what a capture changes on the phone, and that it is always undone."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from vphone_mcp import server as server_module
from vphone_mcp.control import Control
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake import network, programs
from vphone_mcp.fake.guest import FakeGuest
from vphone_mcp.fake.traffic import Killed, ThreadLauncher, demo_rows
from vphone_mcp.inbox import Inbox
from vphone_mcp.lifecycle import Lifecycle
from vphone_mcp.machines import Config, Machines, WindowsPhone
from vphone_mcp.permissions import Permissions
from vphone_mcp.session import Session
from vphone_mcp.socket_driver import VphoneSocketDriver
from vphone_mcp.tools import Tools
from vphone_mcp.traffic import keeper as keeper_module
from vphone_mcp.traffic.capture import Capture, Captures, Store, fingerprint, is_ours

MODES = {
    "nat": {"mode": "nat"},
    "tunnel": {"mode": "tunnel"},
    "tunnel without QUIC": {"mode": "tunnel", "interceptBlockQUIC": True},
}


class Proxy:
    """A stand-in for a running mitmdump."""

    def __init__(self, options: dict[str, str], pid: int) -> None:
        self.options, self.pid, self.running = options, pid, True
        self.ended = threading.Event()

    def end(self) -> None:
        self.running = False
        self.ended.set()

    def poll(self) -> int | None:
        return None if self.running else 0

    def wait(self) -> int:
        self.ended.wait()
        return 0


class QuickSystem(programs.FakeSystem):
    """The stand-in programs without starting a process for each, because the crash tests run them very often."""

    def __init__(self, folder: Path) -> None:
        super().__init__(folder)
        self.commands: list[list[str]] = []
        self.proxies: dict[int, Proxy] = {}
        self.fail: str | None = None
        self.stubborn = False

    def capture(self, argv, timeout):
        self.commands.append(list(argv))
        said: list[str] = []
        original, programs._say = programs._say, said.append
        try:
            programs._vphone_cli(list(argv[1:]), {"fail": self.fail})
        except programs.Failure as error:
            return 1, "", str(error)
        finally:
            programs._say = original
        return 0, "\n".join(said), ""

    def spawn(self, argv, output):
        self.commands.append(list(argv))
        if self.fail == "mitmdump":
            raise OSError(2, "No such file")
        options = dict(argv[i + 1].split("=", 1) for i, part in enumerate(argv) if part == "--set")
        proxy = self.proxies[len(self.proxies) + 7001] = Proxy(options, len(self.proxies) + 7001)
        folder = Path(options["confdir"])
        folder.mkdir()
        pem = base64.b64encode(os.urandom(200)).decode()
        text = f"-----BEGIN CERTIFICATE-----\n{pem}\n-----END CERTIFICATE-----\n"
        (folder / "mitmproxy-ca-cert.pem").write_text(text, encoding="ascii")
        (folder / "mitmproxy-ca.pem").write_text("not a real private key", encoding="ascii")
        rows = "".join(json.dumps(row) + "\n" for row in demo_rows())
        Path(options["vphone_output"]).write_text(rows, encoding="utf-8")
        Path(options["vphone_ready"]).write_text('{"port": 50123}', encoding="utf-8")
        return proxy

    def identity(self, pid):
        if pid in self.proxies:
            return "proxy" if self.proxies[pid].running else None
        return "keeper"

    def signal_group(self, pid, *, force):
        if force or not self.stubborn:
            self.proxies[pid].end()


class Setup:
    def __init__(self, tmp: Path, mode: str = "nat", permissions: Permissions | None = None) -> None:
        self.tmp = tmp
        self.folder = tmp / "library" / "alpha"
        self.folder.mkdir(parents=True)
        (tmp / "inbox").mkdir()
        self.before = MODES[mode]
        network.save(self.folder, dict(self.before))
        self.boot()
        for name in ("vphone-cli", "mitmdump"):
            (tmp / name).touch()
        self.guest = FakeGuest()
        self.system = QuickSystem(tmp / "programs")
        self.permissions = permissions or Permissions(change=True)
        self.new_server()

    def new_server(self) -> None:
        self.machines = Machines(
            self.tmp / "library",
            ("alpha",),
            {"pc": WindowsPhone(self.tmp / "pc", 4456)},
            permissions=self.permissions,
            driver_factory=self.driver,
        )
        self.session = Session(self.tmp / "sessions")
        self.control = Control(self.machines, self.session, Inbox(self.tmp / "inbox"))
        self.lifecycle = Lifecycle(self.control, vphone_cli=self.tmp / "vphone-cli", system=self.system)
        self.launcher = ThreadLauncher(self.control, self.lifecycle, self.tmp / "mitmdump", self.system)
        self.launcher.poll = 0.01
        self.captures = Captures(
            self.control,
            self.lifecycle,
            mitmdump=self.tmp / "mitmdump",
            system=self.system,
            launcher=self.launcher,
        )
        self.captures.WAIT = 10
        self.captures.cleaner.sleep = lambda _: None

    def driver(self, folder: Path) -> VphoneSocketDriver:
        def connect(path: Path, timeout: float):
            if not path.exists():
                raise PhoneError("not_running", "The phone has no control socket.")
            return self.guest.connect(path, timeout)

        return VphoneSocketDriver(folder / "vphone.sock", connect=connect)

    # MARK: The phone

    def boot(self) -> None:
        network.start(self.folder)
        (self.folder / "vphone.sock").touch()

    def shut_down(self) -> None:
        (self.folder / "vphone.sock").unlink()
        network.stop(self.folder)

    @property
    def saved(self) -> dict:
        return network.saved(self.folder)

    @property
    def open(self) -> bool:
        return (self.tmp / "sessions" / "captures" / "alpha.json").exists()

    def record(self) -> dict:
        return json.loads((self.tmp / "sessions" / "captures" / "alpha.json").read_text(encoding="utf-8"))

    def audit(self) -> list[dict]:
        return [json.loads(line) for line in (self.tmp / "sessions" / "audit.jsonl").read_text("utf-8").splitlines()]

    def assert_restored(self) -> None:
        assert self.saved == self.before
        if (self.folder / "vphone.sock").exists():
            assert network.live(self.folder) == self.before
        assert self.guest.anchors == {}
        assert not self.open
        assert not list((self.tmp / "sessions").glob("captures/*/proxy"))


@pytest.fixture(params=MODES)
def setup(tmp_path: Path, request: pytest.FixtureRequest) -> Setup:
    return Setup(tmp_path, request.param)


@pytest.fixture
def nat(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


def error_of(action, *args) -> PhoneError:
    with pytest.raises(PhoneError) as caught:
        action(*args)
    return caught.value


def code_of(action, *args) -> str:
    return error_of(action, *args).code


def wait_until(happened) -> None:
    deadline = time.monotonic() + 10
    while not happened():
        assert time.monotonic() < deadline
        time.sleep(0.01)


# MARK: The usual way


def test_a_capture_changes_the_phone_and_puts_it_back(setup: Setup):
    started = setup.captures.capture_start("alpha", 10)
    assert started["state"] == "recording"
    assert setup.saved["mode"] == "tunnel" and setup.saved["intercept"] == "socks5://127.0.0.1:50123"
    assert network.live(setup.folder)["intercept"] == "socks5://127.0.0.1:50123"
    assert setup.saved["interceptBlockQUIC"] is True
    (sha256,) = setup.guest.anchors
    assert setup.record()["certificate"] == sha256
    assert setup.captures.capture_status("alpha")["state"] == "recording"

    stopped = setup.captures.capture_stop("alpha")
    assert stopped["state"] == "stopped" and stopped["reason"] == "stopped"
    assert stopped["network_restored"] and stopped["certificate_removed"]
    setup.assert_restored()
    assert not any(proxy.running for proxy in setup.system.proxies.values())
    assert setup.captures.capture_status("alpha")["last"]["capture"] == started["capture"]


def test_the_recording_is_an_artifact_of_its_session(nat: Setup):
    started = nat.captures.capture_start("alpha", 10)
    assert nat.session.artifacts("alpha") == []
    nat.captures.capture_stop("alpha")
    (row,) = nat.session.artifacts("alpha")
    assert (row["tool"], row["file"]) == ("traffic_capture", started["file"])
    assert nat.session.locate(row).is_file()


def test_the_audit_log_tells_about_both_changes(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    nat.captures.capture_stop("alpha")
    rows = [(row["tool"], row["event"], row.get("outcome"), row["tier"]) for row in nat.audit()]
    assert rows == [
        ("capture_start", "attempt", None, "change"),
        ("capture_start", "result", "done", "change"),
        ("capture_stop", "attempt", None, "change"),
        ("capture_end", "attempt", None, "change"),
        ("capture_end", "result", "done", "change"),
        ("capture_stop", "result", "done", "change"),
    ]


def test_command_lines(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    nat.captures.capture_stop("alpha")
    cli, root = str(nat.tmp / "vphone-cli"), ("--library-root", str(nat.tmp / "library"), "--", "alpha")
    changes = [line for line in nat.system.commands if line[1:3] == ["vm", "config"]]
    options = ("--network", "tunnel", "--intercept", "socks5://127.0.0.1:50123", "--intercept-block-quic")
    assert changes == [[cli, "vm", "config", *options, *root]]
    (proxy,) = [line for line in nat.system.commands if line[0].endswith("mitmdump")]
    assert proxy[1:4] == ["--mode", "socks5@127.0.0.1:0", "--scripts"]
    assert "ssl_insecure=false" in proxy and "onboarding=false" in proxy
    confdir = next(part for part in proxy if part.startswith("confdir="))
    assert str(nat.tmp / "sessions" / "captures") in confdir
    # Only the certificate goes to the phone, never the private key.
    sent = json.dumps(nat.guest.requests)
    assert "BEGIN CERTIFICATE" in sent and "private key" not in sent.lower()


# MARK: When it is refused


def test_without_permission_nothing_happens(tmp_path: Path):
    for permissions in (Permissions(), Permissions(destroy=True)):
        setup = Setup(tmp_path / str(permissions.destroy), permissions=permissions)
        assert code_of(setup.captures.capture_start, "alpha", 10) == "disabled"
        assert code_of(setup.captures.capture_stop, "alpha") == "disabled"
        assert setup.system.commands == [] and setup.guest.requests == []
        assert not (setup.tmp / "sessions").exists()
        assert setup.captures.capture_status("alpha")["state"] == "none"


def test_other_machines_are_refused(nat: Setup):
    for action in (lambda n: nat.captures.capture_start(n, 10), nat.captures.capture_stop, nat.captures.capture_status):
        assert code_of(action, "secret-phone") == "machine_not_allowed"


@pytest.mark.parametrize("permissions", [Permissions(), Permissions(change=True)])
def test_windows_is_not_supported(tmp_path: Path, permissions: Permissions):
    setup = Setup(tmp_path, permissions=permissions)
    assert code_of(setup.captures.capture_start, "pc", 10) == "not_supported"
    assert code_of(setup.captures.capture_stop, "pc") == "not_supported"
    assert setup.captures.capture_status("pc")["supported"] is False
    assert not (tmp_path / "sessions").exists()


def test_a_mac_phone_on_another_computer(nat: Setup):
    nat.system.platforms = {"win32"}
    assert code_of(nat.captures.capture_start, "alpha", 10) == "unsupported_platform"


def test_the_place_of_mitmdump_must_be_set(nat: Setup):
    nat.captures.mitmdump = None
    error = error_of(nat.captures.capture_start, "alpha", 10)
    assert error.code == "tool_not_found" and "VPHONE_MCP_MITMDUMP" in error.hint
    with pytest.raises(ValueError, match="VPHONE_MCP_MITMDUMP"):
        Config.from_env({"VPHONE_MCP_MITMDUMP": "mitmdump"})
    path = Path.home() / "mitmdump"
    assert Config.from_env({"VPHONE_MCP_MITMDUMP": str(path)}).mitmdump == path


@pytest.mark.parametrize(
    ("saved", "code"),
    [
        ({"mode": "tunnel", "intercept": "http://user:***@10.0.0.1:8080"}, "proxy_set"),
        ({"mode": "tunnel", "interceptDNS": "1.1.1.1"}, "proxy_set"),
        ({"mode": "none"}, "no_network"),
    ],
)
def test_a_setting_that_could_not_be_put_back_is_left_alone(nat: Setup, saved: dict, code: str):
    network.save(nat.folder, saved)
    network.start(nat.folder)
    assert code_of(nat.captures.capture_start, "alpha", 10) == code
    assert nat.saved == saved and nat.guest.anchors == {} and not nat.open


def test_a_phone_that_runs_with_another_setting_than_the_saved_one(nat: Setup):
    network.save(nat.folder, {"mode": "tunnel"})
    assert code_of(nat.captures.capture_start, "alpha", 10) == "network_unclear"


def test_a_phone_that_is_off(nat: Setup):
    nat.shut_down()
    assert code_of(nat.captures.capture_start, "alpha", 10) == "not_running"
    assert not nat.open


def test_only_one_capture_at_a_time(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    assert code_of(nat.captures.capture_start, "alpha", 10) == "capture_open"
    store = nat.captures.store
    capture = store.load("alpha")
    capture.id = "20260101T000000Z-abcdef"
    assert code_of(store.create, capture) == "capture_open"
    assert not store.folder_of(capture).exists()
    nat.captures.capture_stop("alpha")
    assert code_of(nat.captures.capture_stop, "alpha") == "nothing_to_stop"


def test_the_phone_is_not_stopped_or_saved_during_a_capture(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    assert code_of(nat.lifecycle.machine_stop, "alpha") == "capture_open"
    assert code_of(nat.lifecycle.snapshot_create, "alpha", "clean") == "capture_open"
    nat.captures.capture_stop("alpha")
    assert nat.lifecycle.open_capture("alpha") is None


# MARK: When starting fails


@pytest.mark.parametrize("fail", ["mitmdump", "config"])
def test_a_program_that_fails(setup: Setup, fail: str):
    setup.system.fail = fail
    error = error_of(setup.captures.capture_start, "alpha", 10)
    # capture_start can return while the keeper is still restoring state.
    for _, thread in setup.launcher.keepers.values():
        thread.join(20)
        assert not thread.is_alive()
    if fail == "config" and setup.open:
        # Putting the setting back needs the same command, so it is left to do, and said.
        assert setup.captures.capture_status("alpha")["state"] == "cleanup_needed"
        setup.system.fail = None
        assert setup.captures.capture_stop("alpha")["state"] == "stopped"
    assert error.code == "capture_failed"
    setup.assert_restored()


@pytest.mark.parametrize("method", ["security.ca_install", "network"])
@pytest.mark.parametrize("fault", ["drop", "garbage"])
def test_a_phone_that_fails(setup: Setup, method: str, fault: str):
    class Once(dict):
        """The first change fails. Looking at the network before does not count."""

        def get(self, name, default=None):
            request = setup.guest.requests[-1]
            if name == method and (method != "network" or "mode" in request) and self.pop("left", None):
                return fault
            return default

    setup.guest.method_faults = Once(left=True)
    assert code_of(setup.captures.capture_start, "alpha", 10) == "capture_failed"
    setup.assert_restored()


def test_a_certificate_the_phone_does_not_take(setup: Setup):
    setup.guest.overrides["security.ca_install"] = lambda params: {"sha256": "0" * 64, "subject": "", "domain": ""}
    assert code_of(setup.captures.capture_start, "alpha", 10) == "capture_failed"
    setup.assert_restored()


# MARK: Ends that nobody asked for


@pytest.mark.parametrize("why", ["time_limit", "proxy_ended"])
def test_a_capture_ends_by_itself(setup: Setup, why: str):
    setup.captures.capture_start("alpha", 10)
    (keeper, thread) = next(iter(setup.launcher.keepers.values()))
    if why == "time_limit":
        keeper.capture.until = time.time() - 1
    else:
        next(iter(setup.system.proxies.values())).end()
    thread.join(10)
    setup.assert_restored()
    assert setup.captures.capture_status("alpha")["last"]["reason"] == why


def test_a_phone_that_is_switched_off(setup: Setup):
    """The certificate can only be removed while iOS runs, so the capture stays open until then."""
    setup.captures.capture_start("alpha", 10)
    setup.shut_down()
    next(iter(setup.launcher.keepers.values()))[1].join(10)
    assert setup.saved == setup.before
    status = setup.captures.capture_status("alpha")
    assert status["state"] == "cleanup_needed" and status["reason"] == "phone_stopped"
    assert status["network_restored"] and not status["certificate_removed"]
    # The private key does not wait for the phone.
    assert not list((setup.tmp / "sessions").glob("captures/*/proxy"))
    assert code_of(setup.captures.capture_start, "alpha", 10) in ("cleanup_needed", "not_running")
    assert code_of(setup.lifecycle.snapshot_create, "alpha", "clean") == "capture_open"
    assert setup.captures.capture_stop("alpha")["state"] == "cleanup_needed"
    setup.boot()
    assert setup.captures.capture_stop("alpha")["state"] == "stopped"
    setup.assert_restored()


def test_a_setting_someone_changed_meanwhile_is_kept(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    theirs = {"mode": "tunnel", "intercept": "http://10.0.0.1:8080"}
    network.save(nat.folder, theirs)
    stopped = nat.captures.capture_stop("alpha")
    assert nat.saved == theirs and nat.guest.anchors == {}
    assert "Someone else" in stopped["notes"][0]


def test_a_mode_someone_changed_ends_the_capture(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    network.switch(nat.folder, "nat")
    next(iter(nat.launcher.keepers.values()))[1].join(10)
    assert nat.captures.capture_status("alpha")["last"]["reason"] == "network_changed"
    nat.assert_restored()


def test_a_deleted_machine_needs_no_cleanup(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    for path in nat.folder.iterdir():
        path.unlink()
    nat.folder.rmdir()
    keeper, thread = next(iter(nat.launcher.keepers.values()))
    keeper.stop.set()
    thread.join(10)
    assert not nat.open


def test_a_proxy_that_does_not_listen_is_ended_by_force(nat: Setup, monkeypatch: pytest.MonkeyPatch):
    clock = [0.0]
    nat.captures.capture_start("alpha", 10)
    nat.system.stubborn = True
    monkeypatch.setattr("vphone_mcp.traffic.capture.time.monotonic", lambda: clock.append(0) or len(clock) * 0.2)
    nat.captures.WAIT = 1e9
    nat.captures.capture_stop("alpha")
    nat.assert_restored()
    assert not any(proxy.running for proxy in nat.system.proxies.values())


def test_the_phone_is_put_back_even_if_nothing_can_be_written(nat: Setup, monkeypatch: pytest.MonkeyPatch):
    nat.captures.capture_start("alpha", 10)

    def full(*_):
        raise PhoneError("save_failed", "No space left on device")

    monkeypatch.setattr(Store, "_write", staticmethod(full))
    monkeypatch.setattr(
        nat.control.audit, "_write", lambda entry: (_ for _ in ()).throw(PhoneError("audit_failed", ""))
    )
    keeper, thread = next(iter(nat.launcher.keepers.values()))
    keeper.stop.set()
    thread.join(10)
    assert nat.saved == nat.before and network.live(nat.folder) == nat.before and nat.guest.anchors == {}
    monkeypatch.undo()
    # The record is out of date. Doing the same again harms nothing.
    nat.captures.capture_stop("alpha")
    nat.assert_restored()


# MARK: Crashes


class Deadly:
    """Ends the keeper at its n-th step, before or after the step took effect, as `kill -9` would."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, setup: Setup, limit: int) -> None:
        self.left, self.setup = limit, setup
        for owner, name in (
            (Store, "_write"),
            (keeper_module.System, "signal_group"),
            (type(setup.system), "spawn"),
            (type(setup.lifecycle.mac), "set_network"),
            (type(setup.machines.phone("alpha")), "act"),
        ):
            self._arm(monkeypatch, owner, name)
        original = type(setup.machines.phone("alpha")).network

        def switch(phone, mode=None):
            return original(phone, mode) if mode is None else self._run(lambda: original(phone, mode))

        monkeypatch.setattr(type(setup.machines.phone("alpha")), "network", switch)

    def _arm(self, monkeypatch, owner, name) -> None:
        original = getattr(owner, name)
        static = isinstance(owner.__dict__.get(name), staticmethod)

        def wrapped(*args, **options):
            return self._run(lambda: original(*args, **options))

        monkeypatch.setattr(owner, name, staticmethod(wrapped) if static else wrapped)

    def _run(self, step):
        if not any(thread is threading.current_thread() for _, thread in self.setup.launcher.keepers.values()):
            return step()
        self._tick()
        result = step()
        self._tick()
        return result

    def _tick(self) -> None:
        self.left -= 1
        if self.left == 0:
            raise Killed


@pytest.mark.parametrize("off", [False, True], ids=["phone on", "phone off"])
def test_a_crash_at_any_step_is_cleaned_up_by_the_next_server(tmp_path: Path, monkeypatch, off: bool, request):
    steps = 0
    for mode in MODES:
        for number in range(1, 200):
            setup = Setup(tmp_path / f"{len(mode)}-{number}", mode)
            with monkeypatch.context() as patch:
                deadly = Deadly(patch, setup, number)
                try:
                    setup.captures.capture_start("alpha", 10)
                    setup.captures.store.load("alpha")
                    keeper, thread = next(iter(setup.launcher.keepers.values()))
                    keeper.stop.set()
                    thread.join(10)
                except PhoneError as error:
                    assert error.code == "capture_failed"
                    next(iter(setup.launcher.keepers.values()))[1].join(10)
            if deadly.left > 0:
                assert number > 20
                break
            steps += 1
            if off:
                setup.shut_down()
            # mitmdump ends itself when its keeper is gone, unless it is recorded and ended by the cleanup.
            setup.new_server()
            setup.captures.recover()
            if off and setup.open:
                assert setup.saved == setup.before, (mode, number)
                assert setup.captures.capture_status("alpha")["state"] == "cleanup_needed"
                setup.boot()
                setup.captures.recover()
            setup.assert_restored()
            recorded = [
                json.loads(p.read_text()) for p in (tmp_path / setup.tmp).glob("sessions/captures/*/capture.json")
            ]
            for capture in recorded:
                if capture["proxy_pid"]:
                    assert not setup.system.proxies[capture["proxy_pid"]].running
        else:
            raise AssertionError("the capture never came to its end")
    assert steps > 60


def test_recovery_leaves_running_captures_and_other_settings_alone(nat: Setup):
    nat.captures.capture_start("alpha", 10)
    commands = len(nat.system.commands)
    nat.captures.recover()
    assert len(nat.system.commands) == commands and nat.open
    nat.captures.capture_stop("alpha")


def test_recovery_needs_the_permission(nat: Setup, monkeypatch: pytest.MonkeyPatch):
    nat.captures.capture_start("alpha", 10)
    monkeypatch.setattr(nat.launcher, "is_alive", lambda capture: False)
    record = nat.record()
    nat.permissions = Permissions()
    launcher = nat.launcher
    nat.new_server()
    nat.captures.recover()
    assert nat.record() == record
    assert nat.captures.capture_status("alpha")["state"] == "cleanup_needed"
    next(iter(launcher.keepers.values()))[0].stop.set()
    next(iter(launcher.keepers.values()))[1].join(10)


def test_a_damaged_record_changes_nothing(nat: Setup):
    folder = nat.tmp / "sessions" / "captures"
    folder.mkdir(parents=True)
    for text in ("{", '{"id": "../../x", "machine": "alpha"}', "[]"):
        (folder / "alpha.json").write_text(text, encoding="utf-8")
        assert code_of(nat.captures.capture_stop, "alpha") == "capture_unreadable"
        assert code_of(nat.captures.capture_start, "alpha", 10) == "capture_unreadable"
        nat.captures.recover()
    assert nat.system.commands == []


# MARK: Parts


def test_capture_record_can_be_read_while_the_keeper_updates_it(tmp_path: Path):
    store = Store(tmp_path)
    capture = Capture("20261227T010203Z-abcdef", "fixture", "session", "flows.jsonl", 0, 1, {"mode": "nat"})
    store.create(capture)
    start = threading.Barrier(4)

    def update():
        start.wait()
        for index in range(100):
            capture.notes = [str(index)]
            store.save(capture)
        store.close(capture)

    def inspect_record():
        start.wait()
        for _ in range(200):
            observed = store.load(capture.machine)
            if observed is None:
                break
            assert observed.id == capture.id
            assert observed.before == {"mode": "nat"}

    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(update), *(pool.submit(inspect_record) for _ in range(3))]
        for job in jobs:
            job.result(timeout=20)
    assert store.load(capture.machine) is None
    assert store.last(capture.machine).notes == ["99"]


def test_fingerprint():
    text = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n"
    assert fingerprint(text) == "ae4b3280e56e2faf83f414a6e3dabe9d5fbe18976544c05fed121accb85b53fc"
    for bad in ("", text + text, text.replace("AAEC", "A")):
        assert code_of(fingerprint, bad) == "proxy_failed"


def test_is_ours():
    assert is_ours({"mode": "tunnel", "intercept": "socks5://127.0.0.1:50123"}, 50123)
    assert not is_ours({"mode": "tunnel", "intercept": "socks5://127.0.0.1:501234"}, 50123)
    assert not is_ours({"mode": "nat"}, 50123)


def test_the_socket_never_sends_another_mode(nat: Setup):
    phone = nat.machines.phone("alpha")
    assert code_of(phone.network, "none") == "refused"
    nat.permissions = Permissions()
    nat.new_server()
    assert nat.machines.phone("alpha").network()["mode"] == "nat"
    assert code_of(nat.machines.phone("alpha").network, "tunnel") == "disabled"


def test_tools_are_wired(nat: Setup):
    built = server_module.build_server(Tools(nat.machines, nat.session), nat.control, nat.lifecycle, nat.captures)
    assert built is not None
