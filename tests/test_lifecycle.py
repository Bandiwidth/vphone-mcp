"""Starting, stopping, making and deleting whole machines, with stand-ins for vphone's own programs."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from vphone_mcp.control import Control
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.http_guest import FAKE_ECID
from vphone_mcp.fake.programs import FakeSystem, note_start
from vphone_mcp.inbox import Inbox
from vphone_mcp.lifecycle import Lifecycle
from vphone_mcp.machines import Config, Machines, WindowsPhone
from vphone_mcp.permissions import Permissions
from vphone_mcp.session import Session
from vphone_mcp.system import GIB, System, child_environment

ALL = Permissions(True, True)
MAC_NEW = (None, "26.1", None)
WINDOWS_NEW = (None, None, None)


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Shorter than pytest's own, because vphone-windows takes at most 110 characters for a phone's folder."""
    with tempfile.TemporaryDirectory(prefix="vpm-", ignore_cleanup_errors=True) as folder:
        yield Path(folder).resolve()


@pytest.fixture
def system(tmp_path: Path) -> FakeSystem:
    return FakeSystem(tmp_path / "p")


class Setup:
    def __init__(self, tmp_path: Path, platform: str, system: FakeSystem) -> None:
        if platform == "windows" and sys.platform != "win32":
            pytest.skip("folders of vphone-windows are Windows paths")
        self.tmp, self.platform, self.system = tmp_path, platform, system
        self.is_mac = platform == "mac"
        self.library = tmp_path / "library"
        self.new = MAC_NEW if self.is_mac else WINDOWS_NEW
        for name in ("alpha", "secret-phone"):
            (self.library / name).mkdir(parents=True)
            (self.library / name / "ecid").write_text(f"{FAKE_ECID:#x}", encoding="ascii")
        app = tmp_path / "p" / "app"
        app.mkdir()
        for file in (tmp_path / "p" / "vphone-cli", app / "vphone.ps1", app / "vphone-make.ps1"):
            file.touch()
        self.app = app
        self.lifecycle = self.build()

    def folder(self, name: str) -> Path:
        return self.library / name

    def build(self, permissions: Permissions = ALL) -> Lifecycle:
        names = ("alpha", "fresh", "other", "-dash")
        ports = {name: WindowsPhone(self.folder(name), 4456 + 10 * i) for i, name in enumerate(names)}
        machines = Machines(
            self.library,
            names if self.is_mac else (),
            {} if self.is_mac else ports,
            permissions=permissions,
            windows_running=self.system.folder / "windows-running",
        )
        control = Control(machines, Session(self.tmp / "s"), Inbox(self.tmp / "inbox"))
        cli = self.tmp / "p" / "vphone-cli"
        lifecycle = Lifecycle(control, vphone_cli=cli, windows_app=self.app, system=self.system)
        lifecycle.WAIT = 20
        return lifecycle

    def set_running(self, name: str = "alpha") -> None:
        if self.is_mac:
            (self.folder(name) / "vphone.sock").touch()
        else:
            note_start(self.system.folder, self.folder(name), 4456)

    def finish(self, name: str, lifecycle: Lifecycle | None = None) -> dict:
        deadline = time.monotonic() + 20
        while True:
            view = (lifecycle or self.lifecycle).task_status(name)
            if view["state"] != "running":
                return view
            assert time.monotonic() < deadline, view
            time.sleep(0.05)

    def make_until_it_hangs(self, name: str) -> None:
        self.lifecycle.CREATE_WAIT = 0.1
        self.lifecycle.machine_create(name, *self.new)
        deadline = time.monotonic() + 20
        while not self.folder(name).exists():
            assert time.monotonic() < deadline
            time.sleep(0.05)

    def audit(self) -> list[dict]:
        text = (self.tmp / "s" / "audit.jsonl").read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]


@pytest.fixture
def setup(tmp_path: Path, platform: str, system: FakeSystem) -> Iterator[Setup]:
    value = Setup(tmp_path, platform, system)
    yield value
    for job in value.lifecycle.jobs._own.values():
        if job.process and job.process.poll() is None:
            job.process.kill()
            job.process.wait()


@pytest.fixture
def mac(tmp_path: Path, system: FakeSystem) -> Setup:
    return Setup(tmp_path, "mac", system)


@pytest.fixture
def windows(tmp_path: Path, system: FakeSystem) -> Setup:
    return Setup(tmp_path, "windows", system)


def error_of(action, *args) -> PhoneError:
    with pytest.raises(PhoneError) as caught:
        action(*args)
    return caught.value


def code_of(action, *args) -> str:
    return error_of(action, *args).code


def every_tool(lifecycle: Lifecycle, name: str) -> dict:
    return {
        "machine_start": lambda: lifecycle.machine_start(name, False),
        "machine_stop": lambda: lifecycle.machine_stop(name),
        "machine_create": lambda: lifecycle.machine_create(name, *MAC_NEW),
        "creation_cancel": lambda: lifecycle.creation_cancel(name),
        "snapshot_create": lambda: lifecycle.snapshot_create(name, "clean"),
        "snapshot_revert": lambda: lifecycle.snapshot_revert(name, "clean", None),
        "snapshot_delete": lambda: lifecycle.snapshot_delete(name, "clean", None),
        "machine_delete": lambda: lifecycle.machine_delete(name, None),
        "snapshots_list": lambda: lifecycle.snapshots_list(name),
        "task_status": lambda: lifecycle.task_status(name),
    }


DESTROYING = {"snapshot_revert", "snapshot_delete", "machine_delete"}
READING = {"snapshots_list", "task_status"}


# MARK: Permissions and the allowlist


@pytest.mark.parametrize("allowed", [Permissions(), Permissions(change=True), Permissions(destroy=True)])
def test_each_tool_needs_its_own_permission(setup: Setup, allowed: Permissions):
    for name, call in every_tool(setup.build(allowed), "secret-phone").items():
        needed = name in READING or (allowed.destroy if name in DESTROYING else allowed.change)
        assert code_of(call) == ("machine_not_allowed" if needed else "disabled"), name
    assert setup.system.calls == []
    assert not (setup.tmp / "s").exists()


@pytest.mark.parametrize("name", ["secret-phone", "missing", "ALPHA", "../library/alpha", "alpha/../secret-phone", ""])
def test_machines_outside_the_allowlist_are_refused(setup: Setup, name: str):
    assert {code_of(call) for call in every_tool(setup.lifecycle, name).values()} == {"machine_not_allowed"}
    assert setup.system.calls == []


def test_creating_does_not_widen_the_allowlist(setup: Setup):
    before = setup.lifecycle.machines.allowed
    assert code_of(setup.lifecycle.machine_create, "brand-new", *setup.new) == "machine_not_allowed"
    setup.lifecycle.machine_create("fresh", *setup.new)
    assert setup.finish("fresh")["state"] == "succeeded"
    assert setup.lifecycle.machines.allowed == before
    assert not setup.folder("brand-new").exists()
    assert code_of(setup.lifecycle.machine_stop, "brand-new") == "machine_not_allowed"


# MARK: What may start at all


def test_nothing_starts_as_administrator(setup: Setup):
    setup.system.is_elevated = True
    calls = every_tool(setup.lifecycle, "alpha")
    names = (
        set(calls) - {"task_status"} - (set() if setup.is_mac else {*DESTROYING, "snapshot_create", "snapshots_list"})
    )
    assert {name: code_of(calls[name]) for name in names} == dict.fromkeys(names, "elevated")
    assert setup.system.calls == []


def test_each_kind_of_phone_only_on_its_own_computer(setup: Setup):
    setup.system.platforms = {"linux", "win32" if setup.is_mac else "darwin"}
    assert code_of(setup.lifecycle.machine_start, "alpha", False) == "unsupported_platform"
    assert code_of(setup.lifecycle.machine_create, "fresh", *setup.new) == "unsupported_platform"
    assert setup.system.calls == []


def test_missing_programs_are_named(setup: Setup):
    for file in ((setup.tmp / "p" / "vphone-cli"), setup.app / "vphone-make.ps1"):
        file.unlink()
    error = error_of(setup.lifecycle.machine_start, "alpha", False)
    assert error.code == "tool_not_found"
    assert ("VPHONE_MCP_VPHONE_CLI" if setup.is_mac else "VPHONE_MCP_WINDOWS_APP") in error.hint


def test_program_settings():
    config = Config.from_env({"LOCALAPPDATA": str(Path.home())})
    assert config.vphone_cli is None
    assert config.windows_app == Path.home() / "Programs" / "vphone-windows"
    given = Config.from_env({"VPHONE_MCP_VPHONE_CLI": str(Path.home() / "x"), "LOCALAPPDATA": ""})
    assert (given.vphone_cli, given.windows_app) == (Path.home() / "x", None)
    for variable in ("VPHONE_MCP_VPHONE_CLI", "VPHONE_MCP_WINDOWS_APP"):
        with pytest.raises(ValueError, match=variable):
            Config.from_env({variable: "vphone-cli"})


# MARK: Exact command lines


def test_processors_reach_the_programs(setup: Setup):
    setup.lifecycle.machine_start("alpha", False, 2)
    setup.lifecycle.machine_create("fresh", *setup.new, 4)
    assert setup.finish("fresh")["state"] == "succeeded"
    calls = setup.system.calls
    if setup.is_mac:
        config, launch, create = calls
        assert config[1:5] == ["vm", "config", "--cpu", "2"] and launch[2] == "launch" and "--cpu" not in launch
        assert create[create.index("--cpu") + 1] == "4"
    else:
        start, make = calls
        assert start[-2:] == ["-Smp", "2"] and make[make.index("-Smp") + 1] == "4"
    assert [row["target"].get("processors") for row in setup.audit() if row["event"] == "attempt"] == [2, 4]


@pytest.mark.parametrize("count", [0, 1, 9, -2, True, "2", 2.0])
def test_odd_numbers_of_processors_are_refused(setup: Setup, count):
    assert code_of(setup.lifecycle.machine_start, "alpha", False, count) == "invalid_request"
    assert code_of(setup.lifecycle.machine_create, "fresh", *setup.new, count) == "invalid_request"
    assert setup.system.calls == []


def test_a_running_mac_phone_keeps_its_processors(mac: Setup):
    mac.set_running()
    assert code_of(mac.lifecycle.machine_start, "alpha", False, 2) == "machine_running"
    assert mac.system.calls == []


def test_a_phone_is_not_started_when_its_processors_cannot_be_saved(mac: Setup):
    mac.system.behave(fail="config")
    assert code_of(mac.lifecycle.machine_start, "alpha", False, 2) == "command_failed"
    assert [call[2] for call in mac.system.calls] == ["config"]


def test_mac_command_lines(mac: Setup):
    life, cli = mac.lifecycle, str(mac.tmp / "p" / "vphone-cli")
    root = ("--library-root", str(mac.library), "--")
    life.machine_start("alpha", True)
    life.machine_stop("alpha")
    life.machine_create("-dash", "iPhone17,3", None, "23B85")
    mac.finish("-dash")
    life.machine_start("-dash", False)
    assert mac.system.calls == [
        [cli, "vm", "launch", "--detach", "--timeout", "300", "--headless", *root, "alpha"],
        [cli, "vm", "stop", *root, "alpha"],
        [cli, "vm", "create", "--iphone-build", "23B85", "--device", "iPhone17,3", *root, "-dash"],
        [cli, "vm", "launch", "--detach", "--timeout", "300", *root, "-dash"],
    ]


def test_windows_command_lines(windows: Setup):
    life = windows.lifecycle
    life.machine_start("alpha", False)
    life.machine_stop("alpha")
    life.machine_create("fresh", "iPad16,1", None, None)
    windows.finish("fresh")
    start, stop, make = windows.system.calls
    for call, script in ((start, "vphone.ps1"), (stop, "vphone.ps1"), (make, "vphone-make.ps1")):
        assert call[0].lower().endswith(r"system32\windowspowershell\v1.0\powershell.exe")
        assert call[1:6] == ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(windows.app / script)]
    assert start[6:] == ["-VM", str(windows.folder("alpha")), "-Vsock", "4456"]
    assert stop[6:] == ["-Stop", "-VM", str(windows.folder("alpha"))]
    assert make[6:-1] == ["-Destination", str(windows.folder("fresh")), "-Device", "iPad16,1", "-Log"]
    # Each of these would switch the maker to WSL.
    forbidden = {"-wsl", "-distro", "-wslfolder", "-tools", "-build", "-removedistro", "-reinstall", "-gui"}
    assert not {part.lower() for call in windows.system.calls for part in call} & forbidden


def test_programs_start_without_a_shell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    seen = []

    class Popen(subprocess.Popen):
        def __init__(self, args, **options):
            seen.append((args, options))
            super().__init__(args, **options)

    monkeypatch.setattr(subprocess, "Popen", Popen)
    monkeypatch.setenv("VPHONE_MCP_ALLOW_CHANGES", "on")
    monkeypatch.setenv("PSModulePath", "x")
    odd = "$(whoami) & echo %PATH% ; `x` \"q\" 'q'"
    argv = [sys.executable, "-c", "import sys; print(ascii(sys.argv[1]))", odd]
    process = System().spawn(argv, tmp_path / "out.log")
    assert process.wait(20) == 0
    assert (tmp_path / "out.log").read_text().strip() == ascii(odd)
    code, output, _ = System().capture(argv, 20)
    assert (code, output.strip()) == (0, ascii(odd))
    for args, options in seen:
        assert args == argv and options["shell"] is False and options["stdin"] == subprocess.DEVNULL
        assert not {k for k in options["env"] if k.startswith("VPHONE_MCP_") or k.upper() == "PSMODULEPATH"}
    assert "PATH" in {k.upper() for k in child_environment()}


# MARK: Start and stop


def test_start_and_stop(setup: Setup):
    started = setup.lifecycle.machine_start("alpha", False)
    assert (started["state"], started["task"]) == ("succeeded", "start")
    assert "machine_status" in started["next"]
    assert setup.lifecycle.machine_stop("alpha")["state"] == "succeeded"
    # Stopping a stopped machine is no failure.
    assert "not running" in setup.lifecycle.machine_stop("alpha")["output"][0]
    assert setup.lifecycle.task_status("alpha")["task"] == "stop"
    assert [(row["event"], row["tool"], row["tier"], row.get("outcome")) for row in setup.audit()[:2]] == [
        ("attempt", "machine_start", "change", None),
        ("result", "machine_start", "change", "done"),
    ]


def test_starting_a_missing_machine(setup: Setup):
    assert code_of(setup.lifecycle.machine_start, "fresh", False) == "machine_not_found"
    assert code_of(setup.lifecycle.machine_stop, "fresh") == "machine_not_found"
    assert setup.system.calls == []


@pytest.mark.parametrize("verb", ["launch", "stop"])
def test_a_failure_shows_what_vphone_said(setup: Setup, verb: str):
    setup.system.behave(fail=verb)
    call = (
        (setup.lifecycle.machine_start, "alpha", False) if verb == "launch" else (setup.lifecycle.machine_stop, "alpha")
    )
    error = error_of(*call)
    assert error.code == "command_failed"
    said = json.dumps(error.to_dict())
    assert "failed on purpose" in said and "hunter2" not in said
    assert setup.audit()[-1]["outcome"] == "command_failed"
    assert "on purpose" not in json.dumps(setup.audit())


def test_a_long_start_goes_on_by_itself_and_can_be_stopped(setup: Setup):
    setup.system.behave(hang="launch")
    setup.lifecycle.WAIT = 0.5
    view = setup.lifecycle.machine_start("alpha", False)
    assert view["state"] == "running" and "task_status" in view["next"]
    assert setup.audit()[-1]["outcome"] == "still_running"
    assert setup.lifecycle.task_status("alpha")["state"] == "running"
    assert code_of(setup.lifecycle.machine_start, "alpha", False) == "busy"
    setup.system.behave()
    setup.lifecycle.WAIT = 20
    assert setup.lifecycle.machine_stop("alpha")["state"] == "succeeded"


def test_a_taken_port_is_refused(windows: Setup):
    windows.system.busy_ports = {4456}
    assert error_of(windows.lifecycle.machine_start, "alpha", False).message == "Port 4456 is in use."
    windows.set_running()
    error = error_of(windows.lifecycle.machine_start, "alpha", False)
    assert error.code == "port_in_use" and "already" in error.message
    assert windows.system.calls == []


def test_the_real_port_check():
    import socket

    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert not System().port_free(port)
    assert System().port_free(port)


def test_no_headless_start_on_windows(windows: Setup):
    assert code_of(windows.lifecycle.machine_start, "alpha", True) == "not_supported"
    assert windows.system.calls == []


# MARK: Creation


def test_creation_runs_in_the_background(setup: Setup):
    setup.system.behave(delay=0.4)
    setup.lifecycle.CREATE_WAIT = 0.3
    view = setup.lifecycle.machine_create("fresh", *setup.new)
    assert view["state"] == "running" and view["folder"] == str(setup.folder("fresh"))
    assert setup.audit()[-1]["outcome"] == "started"
    steps = set()
    while (view := setup.lifecycle.task_status("fresh"))["state"] == "running":
        steps.add(json.dumps(view["progress"]))
        time.sleep(0.05)
    assert len(steps) > 2
    assert view["state"] == "succeeded", view
    if setup.is_mac:
        assert view["progress"]["step"] == "Done" and "Restore phase" in view["progress"]["steps_seen"]
    else:
        assert view["progress"]["parts_done"] == ["firmware", "gpu-driver", "bundle", "restore"]
        assert view["progress"]["step"] == "2/2 Make the phone"
    assert setup.lifecycle.machines.folder("fresh") == setup.folder("fresh")


def test_one_creation_at_a_time(setup: Setup):
    setup.system.behave(hang="create" if setup.is_mac else "make")
    setup.make_until_it_hangs("fresh")
    assert code_of(setup.lifecycle.machine_create, "other", *setup.new) == "busy"
    if setup.is_mac:
        # A stop would end the virtual machine that the creation works in.
        assert code_of(setup.lifecycle.machine_stop, "fresh") == "busy"
    assert len(setup.system.calls) == 1
    # Another phone can still be used meanwhile.
    setup.system.behave()
    assert setup.lifecycle.machine_start("alpha", False)["state"] == "succeeded"
    setup.lifecycle.creation_cancel("fresh")


@pytest.mark.parametrize("stubborn", [False, True])
def test_cancel(setup: Setup, stubborn: bool, monkeypatch: pytest.MonkeyPatch):
    setup.system.behave(hang="create" if setup.is_mac else "make", stubborn=stubborn)
    if stubborn:
        wait = setup.lifecycle.jobs.wait
        monkeypatch.setattr(setup.lifecycle.jobs, "wait", lambda job, seconds: wait(job, min(seconds, 1.5)))
    assert code_of(setup.lifecycle.creation_cancel, "fresh") == "nothing_to_cancel"
    setup.make_until_it_hangs("fresh")
    view = setup.lifecycle.creation_cancel("fresh")
    assert view["state"] == "cancelled" and "warnings" not in view
    assert setup.folder("fresh").exists(), "nothing is deleted by a cancel"
    last = setup.system.calls[-1]
    if setup.is_mac:
        assert last[1:3] == ["vm", "stop"] and last[-1] == "fresh"
    elif stubborn:
        assert last[0].lower().endswith(r"system32\taskkill.exe") and last[1] == "/PID" and last[3:] == ["/T", "/F"]
    else:
        assert len(setup.system.calls) == 1
    assert code_of(setup.lifecycle.creation_cancel, "fresh") == "nothing_to_cancel"


def test_a_failed_creation(setup: Setup):
    setup.system.behave(fail="create" if setup.is_mac else "make")
    setup.lifecycle.CREATE_WAIT = 20
    error = error_of(setup.lifecycle.machine_create, "fresh", *setup.new)
    assert error.code == "command_failed" and "progress" in error.details
    assert setup.lifecycle.task_status("fresh")["state"] == "failed"


def test_an_unfinished_windows_creation_can_go_on(windows: Setup):
    windows.system.behave(fail="make")
    windows.lifecycle.CREATE_WAIT = 20
    assert code_of(windows.lifecycle.machine_create, "fresh", *WINDOWS_NEW) == "command_failed"
    windows.system.behave()
    view = windows.lifecycle.machine_create("fresh", *WINDOWS_NEW)
    assert view["state"] == "succeeded" and view["resumes_unfinished_creation"] is True
    # A new log each time: the cancel file of an old one would stop the next run.
    logs = [call[-1] for call in windows.system.calls]
    assert len(set(logs)) == 2


def test_an_ended_maker_without_done_is_no_success(windows: Setup):
    windows.lifecycle.CREATE_WAIT = 20
    windows.lifecycle.machine_create("fresh", *WINDOWS_NEW)
    job = windows.lifecycle.jobs.latest("fresh")
    assert job.exit_code == 0
    (job.folder / "maker.log").write_text("STEP 2/2 Make the phone\n", encoding="utf-8")
    assert windows.lifecycle.task_status("fresh")["state"] == "failed"


def test_a_creation_is_found_again_after_a_restart(setup: Setup):
    setup.system.behave(hang="create" if setup.is_mac else "make")
    setup.make_until_it_hangs("fresh")
    again = setup.build()
    assert again.task_status("fresh")["state"] == "running"
    assert code_of(again.machine_create, "other", *setup.new) == "busy"
    assert again.creation_cancel("fresh")["state"] == "cancelled"
    assert setup.finish("fresh")["state"] == "cancelled"


def test_the_end_of_an_older_creation_is_read_from_its_log(setup: Setup):
    setup.lifecycle.CREATE_WAIT = 20
    setup.lifecycle.machine_create("fresh", *setup.new)
    job = setup.lifecycle.jobs.latest("fresh")
    record = json.loads((job.folder / "job.json").read_text(encoding="utf-8"))
    (job.folder / "job.json").write_text(json.dumps(record | {"ended": None, "exit_code": None, "pid": 1}))
    assert setup.build().task_status("fresh")["state"] == "succeeded"


def test_a_reused_process_number_is_not_the_job(setup: Setup):
    setup.lifecycle.CREATE_WAIT = 20
    setup.lifecycle.machine_create("fresh", *setup.new)
    job = setup.lifecycle.jobs.latest("fresh")
    record = json.loads((job.folder / "job.json").read_text(encoding="utf-8"))
    (job.folder / "job.json").write_text(json.dumps(record | {"ended": None, "pid": os.getpid(), "identity": "1"}))
    again = setup.build()
    assert code_of(again.creation_cancel, "fresh") == "nothing_to_cancel"


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"id": 1}', "not json"])
def test_a_damaged_record_is_ignored(setup: Setup, text: str):
    folder = setup.tmp / "s" / "jobs" / "20260101T000000000000Z-aaaaaa"
    folder.mkdir(parents=True)
    (folder / "job.json").write_text(text, encoding="utf-8")
    assert setup.lifecycle.task_status("alpha") == {"machine": "alpha", "state": "none"}
    assert setup.lifecycle.machine_start("alpha", False)["state"] == "succeeded"


def test_an_existing_machine_is_never_made_again(setup: Setup):
    assert code_of(setup.lifecycle.machine_create, "alpha", *setup.new) == "already_exists"
    setup.folder("other").mkdir()
    (setup.folder("other") / "holiday.jpg").touch()
    code = code_of(setup.lifecycle.machine_create, "other", *setup.new)
    assert code == ("already_exists" if setup.is_mac else "folder_not_empty")
    assert setup.system.calls == []


@pytest.mark.parametrize(
    "request_",
    [
        (None, None, None),
        (None, "26.1", "23B85"),
        (None, "--help", None),
        (None, "26.1; id", None),
        (None, None, "$(id)"),
        ("--preset=x", "26.1", None),
        ("iPhone17,3 -v", "26.1", None),
    ],
)
def test_bad_mac_requests(mac: Setup, request_: tuple):
    assert code_of(mac.lifecycle.machine_create, "fresh", *request_) == "invalid_request"
    assert mac.system.calls == []


def test_bad_windows_requests(windows: Setup):
    create = windows.lifecycle.machine_create
    assert code_of(create, "fresh", "iPhone11,6", None, None) == "invalid_request"
    assert code_of(create, "fresh", None, "26.1", None) == "not_supported"
    assert code_of(create, "fresh", None, None, "23B85") == "not_supported"
    assert windows.system.calls == []


@pytest.mark.parametrize("folder", ["C:\\", r"C:\a[1]", "C:\\" + "a" * 120, r"\\server\share\phone"])
def test_folders_the_windows_maker_cannot_use(windows: Setup, folder: str):
    windows.lifecycle.machines.windows["fresh"] = WindowsPhone(Path(folder), 4466)
    assert code_of(windows.lifecycle.machine_create, "fresh", *WINDOWS_NEW) == "invalid_folder"
    assert windows.system.calls == []


# MARK: Room on the disk and in memory


def test_mac_disk_space(mac: Setup):
    mac.system.disk = 40 * 10**9 - 1
    error = error_of(mac.lifecycle.machine_create, "fresh", *MAC_NEW)
    assert error.code == "disk_full" and "40 GB" in error.message
    assert mac.system.calls == []
    mac.system.disk = 40 * 10**9
    assert "65 GB" in mac.lifecycle.machine_create("fresh", *MAC_NEW)["warnings"][0]
    mac.finish("fresh")
    mac.system.disk = 65 * 10**9
    assert "warnings" not in mac.lifecycle.machine_create("other", *MAC_NEW)


def test_windows_disk_space(windows: Setup):
    full = 60 * GIB + int(13.5e9)
    windows.system.disk = full - 1
    error = error_of(windows.lifecycle.machine_create, "fresh", *WINDOWS_NEW)
    assert error.code == "disk_full" and "73 GiB" in error.message
    assert windows.system.calls == []
    windows.system.disk = full
    assert "warnings" not in windows.lifecycle.machine_create("fresh", *WINDOWS_NEW)


def test_windows_disk_space_counts_what_is_there(windows: Setup, monkeypatch: pytest.MonkeyPatch):
    downloads, work = windows.library / "vphone-make-files", windows.folder("fresh") / ".make"
    downloads.mkdir()
    work.mkdir(parents=True)
    (work / "state.json").touch()
    sizes = {"iPhone17,3_26.1_Restore.ipsw": 12e9, "cloudOS-1.ipsw.part": 1.5e9, "system.img": 64e9, "x.bin": 5 * GIB}
    real = Path.stat

    def stat(self: Path, **options):
        found = real(self, **options)
        if self.name not in sizes:
            return found
        return os.stat_result((*found[:6], int(sizes[self.name]), *found[7:10]))

    for name in sizes:
        (downloads if "ipsw" in name else work).joinpath(name).touch()
    monkeypatch.setattr(Path, "stat", stat)
    windows.system.disk = 55 * GIB - 1
    assert code_of(windows.lifecycle.machine_create, "fresh", *WINDOWS_NEW) == "disk_full"
    windows.system.disk = 55 * GIB
    assert windows.lifecycle.machine_create("fresh", *WINDOWS_NEW)["resumes_unfinished_creation"]


def test_windows_memory(windows: Setup):
    windows.system.memory = 10 * GIB - 1
    error = error_of(windows.lifecycle.machine_create, "fresh", *WINDOWS_NEW)
    assert error.code == "memory_low" and "Do not close any yourself" in error.hint
    assert windows.system.calls == []
    windows.system.memory = 10 * GIB
    assert windows.lifecycle.machine_create("fresh", *WINDOWS_NEW)["free_memory_gib"] == 10


def test_the_real_facts(tmp_path: Path):
    system = System()
    assert system.free_disk(tmp_path / "not" / "there") > 0
    assert system.identity(os.getpid()) == system.identity(os.getpid()) is not None
    assert system.elevated() in (True, False)
    assert system.socket_live(tmp_path / "vphone.sock") is False
    (tmp_path / "vphone.sock").touch()
    assert system.socket_live(tmp_path / "vphone.sock") is True
    if sys.platform == "win32":
        assert system.free_memory() > GIB // 10


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such state")
def test_an_ended_process_is_not_taken_for_a_running_one():
    process = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    try:
        assert System().identity(process.pid)
        process.stdin.close()
        # Until this test asks for its result, the system still lists the process, as a zombie.
        deadline = time.monotonic() + 20
        while System().identity(process.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert System().identity(process.pid) is None
    finally:
        process.kill()
        process.wait()


# MARK: Snapshots and deleting


def test_windows_has_no_snapshots_and_no_delete(windows: Setup):
    for name, call in every_tool(windows.lifecycle, "alpha").items():
        if name in {*DESTROYING, "snapshot_create", "snapshots_list"}:
            error = error_of(call)
            assert error.code == "not_supported" and "vphone-windows 0.6.0" in error.hint, name
    assert windows.system.calls == []
    assert windows.folder("alpha").is_dir()


def test_snapshots(mac: Setup):
    life = mac.lifecycle
    assert life.snapshots_list("alpha")["snapshots"] == []
    assert life.snapshot_create("alpha", "clean start")["state"] == "succeeded"
    assert life.snapshots_list("alpha")["snapshots"] == [{"name": "clean start", "created": "2026-01-02T03:04:05Z"}]
    assert code_of(life.snapshot_create, "alpha", "Clean Start") == "already_exists"
    for name in ("snapshot_revert", "snapshot_delete"):
        call = getattr(life, name)
        assert code_of(call, "alpha", "clean", None) == "snapshot_not_found"
        count = len(mac.system.calls)
        preview = call("alpha", "clean start", None)
        assert preview["done"] is False and preview["target"]["name"] == "clean start"
        assert [c[2:4] for c in mac.system.calls[count:]] == [["snapshot", "list"]]
        assert call("alpha", "clean start", preview["confirmation_token"])["state"] == "succeeded"
        root = ["--library-root", str(mac.library), "--"]
        verb = name.removeprefix("snapshot_")
        assert mac.system.calls[-1][1:] == ["vm", "snapshot", verb, "--force", *root, "alpha", "clean start"]
        assert code_of(call, "alpha", "clean start", preview["confirmation_token"]) == "confirmation_invalid"
    assert life.snapshots_list("alpha")["snapshots"] == []


@pytest.mark.parametrize("name", ["", "-f", ".x", "a/b", "a\nb", "a" * 65, "ends ", "$(id)"])
def test_bad_snapshot_names(mac: Setup, name: str):
    assert code_of(mac.lifecycle.snapshot_create, "alpha", name) == "invalid_name"
    assert mac.system.calls == []


def test_a_token_is_only_for_its_own_action(mac: Setup):
    life = mac.lifecycle
    for name in ("one", "two"):
        life.snapshot_create("alpha", name)

    def token() -> str:
        return life.snapshot_delete("alpha", "one", None)["confirmation_token"]

    assert code_of(life.snapshot_delete, "alpha", "two", token()) == "confirmation_invalid"
    assert code_of(life.snapshot_revert, "alpha", "one", token()) == "confirmation_invalid"
    assert code_of(life.machine_delete, "alpha", token()) == "confirmation_invalid"
    assert code_of(life.snapshot_delete, "alpha", "one", "made-up") == "confirmation_invalid"
    assert len(life.snapshots_list("alpha")["snapshots"]) == 2
    assert [r["tool"] for r in mac.audit() if r["event"] == "refused"] == [
        "snapshot_delete",
        "snapshot_revert",
        "machine_delete",
        "snapshot_delete",
    ]


def test_a_replaced_snapshot_needs_a_new_preview(mac: Setup):
    life = mac.lifecycle
    life.snapshot_create("alpha", "clean")
    token = life.snapshot_revert("alpha", "clean", None)["confirmation_token"]
    store = mac.folder("alpha") / "snapshots.json"
    store.write_text(json.dumps([{"name": "clean", "created": "2026-02-02T00:00:00Z"}]), encoding="utf-8")
    assert code_of(life.snapshot_revert, "alpha", "clean", token) == "target_changed"
    assert mac.system.calls[-1][3] == "list"


def test_a_running_machine_is_not_reverted_or_deleted(mac: Setup):
    life = mac.lifecycle
    life.snapshot_create("alpha", "clean")
    revert = life.snapshot_revert("alpha", "clean", None)["confirmation_token"]
    delete = life.machine_delete("alpha", None)["confirmation_token"]
    mac.set_running()
    for token in (revert, None):
        assert code_of(life.snapshot_revert, "alpha", "clean", token) == "machine_running"
    for token in (delete, None):
        assert code_of(life.machine_delete, "alpha", token) == "machine_running"
    assert mac.folder("alpha").is_dir()
    assert not {"revert", "delete"} & {part for call in mac.system.calls for part in call}


def test_deleting_a_machine(mac: Setup):
    life = mac.lifecycle
    life.snapshot_create("alpha", "clean")
    preview = life.machine_delete("alpha", None)
    assert preview["target"]["snapshots"] == ["clean"] and mac.folder("alpha").is_dir()
    assert life.machine_delete("alpha", preview["confirmation_token"])["state"] == "succeeded"
    assert not mac.folder("alpha").exists() and mac.folder("secret-phone").is_dir()
    # vphone's own delete does not look whether the machine runs.
    assert [call[2] for call in mac.system.calls[-2:]] == ["stop", "delete"]
    assert mac.system.calls[-1][3:] == ["--force", "--library-root", str(mac.library), "--", "alpha"]
    row = mac.audit()[-1]
    assert (row["tool"], row["tier"], row["outcome"]) == ("machine_delete", "destroy", "done")


def test_a_machine_that_does_not_stop_is_not_deleted(mac: Setup):
    token = mac.lifecycle.machine_delete("alpha", None)["confirmation_token"]
    mac.system.behave(fail="stop")
    assert code_of(mac.lifecycle.machine_delete, "alpha", token) == "command_failed"
    token = mac.lifecycle.machine_delete("alpha", None)["confirmation_token"]
    mac.system.behave(hang="stop")
    mac.lifecycle.WAIT = 0.5
    assert code_of(mac.lifecycle.machine_delete, "alpha", token) == "outcome_unknown"
    assert mac.folder("alpha").is_dir() and "delete" not in [call[2] for call in mac.system.calls]
    for job in mac.lifecycle.jobs._own.values():
        job.process.kill()


def test_another_machine_with_the_same_name_needs_a_new_preview(mac: Setup):
    token = mac.lifecycle.machine_delete("alpha", None)["confirmation_token"]
    mac.folder("alpha").rename(mac.library / "moved")
    mac.folder("alpha").mkdir()
    assert code_of(mac.lifecycle.machine_delete, "alpha", token) == "target_changed"
    assert mac.folder("alpha").is_dir()


@pytest.mark.parametrize("fails", ["output", "code"])
def test_an_unreadable_snapshot_list(mac: Setup, fails: str):
    if fails == "code":
        mac.system.behave(fail="snapshot list")
    else:
        (mac.folder("alpha") / "snapshots.json").write_text('{"name": 1}', encoding="utf-8")
    code = code_of(mac.lifecycle.snapshots_list, "alpha")
    assert code == ("command_failed" if fails == "code" else "bad_reply")


# MARK: The audit log


def test_nothing_starts_when_the_audit_log_cannot_be_written(setup: Setup):
    (setup.tmp / "s" / "audit.jsonl").mkdir(parents=True)
    assert code_of(setup.lifecycle.machine_start, "alpha", False) == "audit_failed"
    assert code_of(setup.lifecycle.machine_create, "fresh", *setup.new) == "audit_failed"
    assert setup.system.calls == []
