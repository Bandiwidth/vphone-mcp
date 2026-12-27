"""How a machine is started, stopped and made: with `vphone-cli` on a Mac, with vphone-windows' scripts on Windows.

A backend checks a request and builds the exact command line for it. It does not run it, except to read a list.
"""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from . import PINNED_WINDOWS_VERSION
from .emulator import has_record
from .errors import PhoneError
from .jobs import Job, Jobs, read_log
from .machines import ENV_VPHONE_CLI, ENV_WINDOWS_APP, Machines
from .redact import redact_text
from .system import GIB, System

GB = 10**9

Command = Callable[[Path], list[str]]


@dataclass(frozen=True)
class CreateRequest:
    device: str | None = None
    ios_version: str | None = None
    ios_build: str | None = None
    processors: int | None = None


@dataclass(frozen=True)
class Creation:
    command: Command
    facts: dict[str, Any]
    warnings: list[str] = field(default_factory=list)


class Backend(Protocol):
    """`command` functions get the folder of the job they run in."""

    def require_ready(self) -> None: ...

    def start(self, name: str, headless: bool, processors: int | None = None) -> Command: ...

    def before_start(self, name: str, processors: int | None) -> None:
        """What must be saved for the machine first. Runs only after the audit log has the attempt."""

    def stop(self, name: str) -> Command: ...

    def create(self, name: str, request: CreateRequest) -> Creation: ...

    def progress(self, job: Job) -> dict[str, Any]: ...

    def succeeded(self, job: Job) -> bool | None: ...

    def cancel(self, job: Job, jobs: Jobs) -> str | None:
        """End a creation. Returns a warning when something of it may still run."""

    def require_snapshots(self) -> None: ...

    def require_delete(self) -> None: ...


def not_offered(what: str, why: str) -> PhoneError:
    return PhoneError("not_supported", f"{what} is not supported on this kind of phone.", hint=why)


def _check_processors(count: int | None) -> tuple[str, ...]:
    if count is None:
        return ()
    if type(count) is not int or not 2 <= count <= 8:
        raise PhoneError("invalid_request", "Give 2 to 8 processors.")
    return (str(count),)


def _require_rights(system: System) -> None:
    if system.elevated():
        raise PhoneError(
            "elevated",
            "This server runs as administrator or root, so it starts no programs.",
            hint="The user should run it as their normal user.",
        )


def _require_room(free: int, needed: int, unit: int, where: Path) -> None:
    if free < needed:
        name = "GiB" if unit == GIB else "GB"
        raise PhoneError(
            "disk_full",
            f"A new phone needs {math.ceil(needed / unit)} {name} free on the drive of {where}, "
            f"and {free // unit} {name} are free. Nothing was started.",
        )


# MARK: Mac


class MacBackend:
    """`vphone-cli vm ...`. Names come after `--`, so that none can be read as an option."""

    # What vphone itself refuses to start below for an iPhone when every download is already there, and what it
    # expects at most for one with none. It makes an exact check of its own.
    _LEAST = 40 * GB
    _EXPECTED = 65 * GB
    _DEVICE = re.compile(r"[A-Za-z]{2,20}\d{1,3},\d{1,3}")
    _VERSION = re.compile(r"\d{1,2}(?:\.\d{1,2}){0,3}")
    _BUILD = re.compile(r"\d{2}[A-Z]\d{1,6}[a-z]?")
    _NEW_SNAPSHOT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._ -]{0,62}[A-Za-z0-9_]|[A-Za-z0-9_]")
    _HEADER = re.compile(r"=== (.{1,80}) ===")

    def __init__(self, machines: Machines, system: System, cli: Path | None) -> None:
        self._machines = machines
        self._system = system
        self.cli = cli

    def require_ready(self) -> None:
        if not self._system.runs("darwin"):
            raise PhoneError("unsupported_platform", "This machine can only be managed on the Mac that runs vphone.")
        _require_rights(self._system)
        if self.cli is None or not self.cli.is_file():
            raise PhoneError(
                "tool_not_found",
                "This server does not know where vphone-cli is.",
                hint=f"The user must set {ENV_VPHONE_CLI} to its full path.",
            )

    def _command(self, *verb: str, options: tuple[str, ...] = (), names: tuple[str, ...]) -> Command:
        argv = [str(self.cli), "vm", *verb, *options, "--library-root", str(self._machines.library), "--", *names]
        return lambda _: argv

    def start(self, name: str, headless: bool, processors: int | None = None) -> Command:
        self._machines.folder(name)
        if _check_processors(processors):
            self.require_not_running(name)
        options = ("--detach", "--timeout", "300", *(("--headless",) if headless else ()))
        return self._command("launch", options=options, names=(name,))

    def before_start(self, name: str, processors: int | None) -> None:
        # `vm launch` takes no number of processors. It uses the one saved for the machine.
        if count := _check_processors(processors):
            command = self._command("config", options=("--cpu", *count), names=(name,))
            self._ask(command, "save the number of processors")

    def stop(self, name: str) -> Command:
        self._machines.folder(name)
        return self._command("stop", names=(name,))

    # MARK: Network

    def network(self, name: str) -> dict[str, Any]:
        """The network setting saved for a machine. A password in it is not shown by vphone."""
        self._machines.folder(name)
        output = self._ask(self._command("info", options=("--json",), names=(name,)), "read the network setting")
        try:
            network = json.loads(output)["network"]
            if not isinstance(network["mode"], str):
                raise TypeError
        except (ValueError, TypeError, KeyError):
            raise PhoneError("bad_reply", "vphone-cli's answer about the machine has another form.") from None
        return network

    def set_network(self, name: str, mode: str, *, proxy_port: int | None = None, block_quic: bool = False) -> None:
        """Save a machine's network setting. vphone clears all of its proxy settings when the mode is not tunnel."""
        self._machines.folder(name)
        options = ["--network", mode]
        if mode == "tunnel":
            options += ["--intercept", f"socks5://127.0.0.1:{proxy_port}"] if proxy_port else ["--no-intercept"]
            options.append("--intercept-block-quic" if block_quic else "--no-intercept-block-quic")
        self._ask(self._command("config", options=tuple(options), names=(name,)), "save the network setting")

    def _ask(self, command: Command, what: str) -> str:
        try:
            code, output, problem = self._system.capture(command(Path()), timeout=60)
        except (OSError, subprocess.SubprocessError):
            raise PhoneError("command_failed", f"vphone-cli did not {what}.") from None
        if code != 0:
            said = {"output": redact_text(problem[-1000:])}
            raise PhoneError("command_failed", f"vphone-cli did not {what}.", details=said)
        return output

    # MARK: Creation

    def create(self, name: str, request: CreateRequest) -> Creation:
        if (request.ios_version is None) == (request.ios_build is None):
            raise PhoneError("invalid_request", "Give either ios_version, such as 26.1, or ios_build, such as 23B85.")
        given = [
            ("--iphone-version", request.ios_version, self._VERSION),
            ("--iphone-build", request.ios_build, self._BUILD),
            ("--device", request.device, self._DEVICE),
        ]
        options: list[str] = []
        for option, value, pattern in given:
            if value is None:
                continue
            if not pattern.fullmatch(value):
                raise PhoneError("invalid_request", f"{value!r} is not a value for {option.removeprefix('--')}.")
            options += [option, value]
        if count := _check_processors(request.processors):
            options += ["--cpu", *count]
        library = self._machines.library
        if os.path.lexists(library / name):
            raise PhoneError("already_exists", f"There already is a machine named {name}. It was not touched.")
        free = self._system.free_disk(library)
        _require_room(free, self._LEAST, GB, library)
        warnings = []
        if free < self._EXPECTED:
            warnings.append(
                f"{free // GB} GB are free. With downloads, a creation can take {self._EXPECTED // GB} GB, "
                "and vphone stops it if the space is not enough."
            )
        command = self._command("create", options=tuple(options), names=(name,))
        return Creation(command, {"folder": str(library / name), "free_disk_gb": free // GB}, warnings)

    def progress(self, job: Job) -> dict[str, Any]:
        steps = [m[1] for line in read_log(job.output) if (m := self._HEADER.fullmatch(line.strip()))]
        return {"step": steps[-1] if steps else None, "steps_seen": list(dict.fromkeys(steps))[-20:]}

    def succeeded(self, job: Job) -> bool | None:
        if job.exit_code is not None:
            return job.exit_code == 0
        return any(line.strip() == "=== Done ===" for line in read_log(job.output))

    def cancel(self, job: Job, jobs: Jobs) -> str | None:
        if job.pid is None:
            return None
        self._system.signal_group(job.pid, force=False)
        jobs.wait(job, 20)
        self._system.signal_group(job.pid, force=True)
        jobs.wait(job, 5)
        # The virtual machine of a creation may have left that group. vphone's own stop finds it by its disk.
        if (self._machines.library / job.machine).is_dir():
            try:
                code = self._system.capture(self._command("stop", names=(job.machine,))(job.folder), timeout=60)[0]
            except (OSError, subprocess.SubprocessError):
                code = 1
            if code != 0:
                return "vphone could not confirm that the half-made machine is stopped. The user should check."
        return None

    # MARK: Snapshots and deleting

    def require_snapshots(self) -> None:
        pass

    def require_delete(self) -> None:
        pass

    def snapshots(self, name: str) -> list[dict[str, str]]:
        self._machines.folder(name)
        argv = self._command("snapshot", "list", options=("--json",), names=(name,))(Path())
        try:
            code, output, problem = self._system.capture(argv, timeout=60)
        except (OSError, subprocess.SubprocessError):
            raise PhoneError("command_failed", "vphone-cli did not list the snapshots.") from None
        if code != 0:
            raise PhoneError(
                "command_failed", "vphone-cli did not list the snapshots.", details={"output": problem[-1000:]}
            )
        try:
            rows = json.loads(output)
            return [{k: str(row[k]) for k in ("name", "created", "note") if k in row} for row in rows if row["name"]]
        except (ValueError, TypeError, KeyError):
            raise PhoneError("bad_reply", "vphone-cli's list of snapshots is not in the expected form.") from None

    def snapshot_create(self, name: str, snapshot: str) -> Command:
        if not self._NEW_SNAPSHOT.fullmatch(snapshot):
            raise PhoneError("invalid_name", "Use 1 to 64 letters, digits, spaces and . _ - for a snapshot's name.")
        if any(row["name"].casefold() == snapshot.casefold() for row in self.snapshots(name)):
            raise PhoneError("already_exists", f"{name} already has a snapshot with this name.")
        return self._command("snapshot", "create", names=(name, snapshot))

    def snapshot_revert(self, name: str, snapshot: str) -> Command:
        return self._command("snapshot", "revert", options=("--force",), names=(name, snapshot))

    def snapshot_delete(self, name: str, snapshot: str) -> Command:
        return self._command("snapshot", "delete", options=("--force",), names=(name, snapshot))

    def delete(self, name: str) -> Command:
        return self._command("delete", options=("--force",), names=(name,))

    def require_not_running(self, name: str) -> None:
        folder = self._machines.folder(name)
        if any(self._system.socket_live(folder / part) for part in ("vphone.sock", "vphone-vsock.sock")):
            raise PhoneError("machine_running", f"{name} is running.", hint="Stop it first, with machine_stop.")


# MARK: Windows


class WindowsBackend:
    """`vphone.ps1` and `vphone-make.ps1` of vphone-windows, called as its own `vphone.cmd` does, without cmd.exe."""

    # Decimal GB to download for each phone that vphone-windows can make.
    DEVICES = {"iPhone17,3": 13.5, "iPhone19,4": 14.0, "iPad16,1": 13.0}
    _LOCAL = re.compile(r"[A-Za-z]:\\.+")
    _MEMORY = 10 * GIB
    _ROOM = 60 * GIB
    _LEAST_ROOM = 10 * GIB
    _SYSTEM_DRIVE = 20 * GIB
    _LOG = "maker.log"
    _WHY = f"vphone-windows {PINNED_WINDOWS_VERSION} has no command for it."

    def __init__(self, machines: Machines, system: System, app: Path | None) -> None:
        self._machines = machines
        self._system = system
        self.app = app

    def require_ready(self) -> None:
        if not self._system.runs("win32"):
            raise PhoneError("unsupported_platform", "This phone can only be managed on the Windows PC that runs it.")
        _require_rights(self._system)
        if self.app is None or not all((self.app / name).is_file() for name in ("vphone.ps1", "vphone-make.ps1")):
            raise PhoneError(
                "tool_not_found",
                "vphone-windows is not installed where this server looks for it.",
                hint=f"The user must install it, or set {ENV_WINDOWS_APP} to its folder.",
            )

    def version(self) -> str | None:
        try:
            text = (self.app / "VERSION").read_text(encoding="utf-8-sig").strip() if self.app else ""
        except (OSError, ValueError):
            return None
        return text if re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", text) else None

    def _script(self, script: str, *arguments: str) -> list[str]:
        system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        powershell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        policy = ("-NoProfile", "-ExecutionPolicy", "Bypass")
        return [str(powershell), *policy, "-File", str(self.app / script), *arguments]

    def start(self, name: str, headless: bool, processors: int | None = None) -> Command:
        if headless:
            raise not_offered("Starting without a window", self._WHY)
        count = _check_processors(processors)
        folder, port = self._machines.folder(name), self._machines.windows[name].port
        if not self._system.port_free(port):
            started = has_record(self._machines.windows_running, folder, port)
            raise PhoneError(
                "port_in_use",
                f"Port {port} is in use" + (": this phone seems to run already." if started else "."),
                hint="machine_status shows whether the phone answers. Otherwise another program or phone has the port.",
            )
        # The port is given, because vphone-windows would else take the next free one, which this server may not use.
        options = ("-Smp", *count) if count else ()
        argv = self._script("vphone.ps1", "-VM", str(folder), "-Vsock", str(port), *options)
        return lambda _: argv

    def before_start(self, name: str, processors: int | None) -> None:
        pass

    def stop(self, name: str) -> Command:
        argv = self._script("vphone.ps1", "-Stop", "-VM", str(self._machines.folder(name)))
        return lambda _: argv

    # MARK: Creation

    def _destination(self, name: str) -> tuple[Path, bool]:
        """The folder set for this phone, and whether an unfinished creation is in it."""
        folder = self._machines.windows[name].folder
        text = str(folder)
        if not self._LOCAL.fullmatch(text) or len(text) > 110 or set(text) & set('[]"'):
            raise PhoneError(
                "invalid_folder",
                "vphone-windows cannot make a phone in the folder set for this name.",
                hint="It must be a folder below a drive, such as C:\\vphone\\phone, of at most 110 characters, "
                "without [ and ]. Only the user can change it.",
            )
        try:
            found = {item.name for item in folder.iterdir()} if os.path.lexists(folder) else set()
        except OSError:
            raise PhoneError("invalid_folder", "The folder set for this name cannot be read.") from None
        if (folder / ".make" / "state.json").is_file():
            return folder, True
        if "ecid" in found or "Disk.img" in found:
            raise PhoneError("already_exists", f"The folder set for {name} already holds a phone. It was not touched.")
        if found - {".make"}:
            raise PhoneError("folder_not_empty", f"The folder set for {name} holds other files. It was not touched.")
        return folder, False

    def _needed(self, folder: Path, device: str) -> int:
        """Free bytes the maker asks for: 60 GiB and the downloads, less what an earlier run left."""
        downloads = folder.parent / "vphone-make-files"
        missing = self.DEVICES[device] * GB
        for pattern in ("cloudOS-*.ipsw*", f"{device}*.ipsw*"):
            missing -= sum(path.stat().st_size for path in downloads.glob(pattern))
        kept = 0
        for path in (folder / ".make").rglob("*"):
            # These two are sparse, so their size says nothing about the space they take.
            if path.name not in ("Disk.img", "system.img") and path.is_file():
                kept += path.stat().st_size
        return int(max(0, missing) + max(self._LEAST_ROOM, self._ROOM - kept))

    def create(self, name: str, request: CreateRequest) -> Creation:
        if request.ios_version or request.ios_build:
            raise not_offered("Choosing the iOS version", f"vphone-windows {PINNED_WINDOWS_VERSION} always picks it.")
        device = request.device or next(iter(self.DEVICES))
        if device not in self.DEVICES:
            raise PhoneError("invalid_request", f"vphone-windows can make: {', '.join(self.DEVICES)}.")
        folder, resumes = self._destination(name)
        free = self._system.free_disk(folder)
        _require_room(free, self._needed(folder, device), GIB, folder)
        memory = self._system.free_memory()
        if memory < self._MEMORY:
            raise PhoneError(
                "memory_low",
                f"Making a phone needs {self._MEMORY // GIB} GiB of free memory, and Windows has "
                f"{memory / GIB:.1f}. Nothing was started.",
                hint="The user can close programs, first of all another running phone. Do not close any yourself.",
            )
        warnings = []
        drive = Path(os.environ.get("SystemDrive", "C:") + "\\")
        if self._system.free_disk(drive) < self._SYSTEM_DRIVE:
            warnings.append(f"Less than 20 GiB are free on {drive}, which Windows may need for its page file.")
        facts = {
            "folder": str(folder),
            "downloads": str(folder.parent / "vphone-make-files"),
            "device": device,
            "resumes_unfinished_creation": resumes,
            "free_disk_gib": free // GIB,
            "free_memory_gib": round(memory / GIB, 1),
        }

        count = _check_processors(request.processors)
        options = ("-Smp", *count) if count else ()

        # Only these. Several other parameters would switch the maker to WSL.
        def command(job: Path) -> list[str]:
            log = str(job / self._LOG)
            return self._script(
                "vphone-make.ps1", "-Destination", str(folder), "-Device", device, *options, "-Log", log
            )

        return Creation(command, facts, warnings)

    def progress(self, job: Job) -> dict[str, Any]:
        step = part = message = None
        done: list[str] = []
        for line in read_log(job.folder / self._LOG):
            if line.startswith("STEP "):
                step = line[5:]
            elif line.startswith(("PROGRESS ", "ERROR ", "FAILED ")):
                message = line
            elif line.startswith("==> \u25b6 "):
                part = line[6:]
            elif match := re.fullmatch(r"==>\s+(?:\u2022 )?(\S+)\s+(?:took .+|\(already done\))", line):
                done.append(match[1])
        return {"step": step, "part": None if part in done else part, "parts_done": done, "last_message": message}

    def succeeded(self, job: Job) -> bool | None:
        # The maker writes one of these as its last word. Its exit code alone does not say that a phone is there.
        return any(line.startswith("DONE ") for line in read_log(job.folder / self._LOG)[-5:])

    def cancel(self, job: Job, jobs: Jobs) -> str | None:
        """Ask the maker to end, and end it with everything it started if it does not. vphone-windows does the same."""
        (job.folder / f"{self._LOG}.cancel").touch()
        if jobs.wait(job, 15) or not job.pid or not job.identity or self._system.identity(job.pid) != job.identity:
            return None
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            self._system.capture([str(taskkill), "/PID", str(job.pid), "/T", "/F"], timeout=30)
        except (OSError, subprocess.SubprocessError):
            pass
        jobs.wait(job, 10)
        return None

    # MARK: What it lacks

    def require_snapshots(self) -> None:
        raise not_offered("A snapshot", self._WHY)

    def require_delete(self) -> None:
        raise not_offered("Deleting a whole phone", f"{self._WHY} The user can delete its folder.")
