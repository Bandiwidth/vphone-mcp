"""Stand-ins for `vphone-cli`, mitmdump and the vphone-windows scripts. They change only files of fake phones.

`FakeSystem` starts this file as a real program in place of the real ones, with the same arguments. It refuses any
argument the real program does not have, or that this server must never use.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..system import GIB, System
from . import network

FAKE_CREATED = "2026-01-02T03:04:05Z"


class FakeSystem(System):
    """Runs the stand-ins, and answers with facts that a test can set."""

    def __init__(self, folder: Path, *, delay: float = 0) -> None:
        super().__init__()
        self.folder = folder
        self.disk = 500 * GIB
        self.memory = 32 * GIB
        self.is_elevated = False
        self.platforms = {"darwin", "win32"}
        self.busy_ports: set[int] = set()
        self.behave(delay=delay)

    def behave(self, **behaviour: Any) -> None:
        """`fail` or `hang` name a verb such as launch or make, `stubborn` ignores a cancel, `delay` slows steps."""
        self.folder.mkdir(parents=True, exist_ok=True)
        (self.folder / "behaviour.json").write_text(json.dumps(behaviour), encoding="utf-8")

    @property
    def calls(self) -> list[list[str]]:
        """The exact command line of every program started so far."""
        try:
            lines = (self.folder / "calls.jsonl").read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        return [json.loads(line) for line in lines]

    def _wrap(self, argv: Sequence[str]) -> list[str]:
        with (self.folder / "calls.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(list(argv)) + "\n")
        return [sys.executable, "-m", __name__, str(self.folder), *argv]

    def spawn(self, argv: Sequence[str], output: Path) -> subprocess.Popen[bytes]:
        return super().spawn(self._wrap(argv), output)

    def capture(self, argv: Sequence[str], timeout: float) -> tuple[int, str, str]:
        return super().capture(self._wrap(argv), timeout)

    def signal_group(self, pid: int, *, force: bool) -> None:
        if os.name != "nt":
            return super().signal_group(pid, force=force)
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    def runs(self, platform: str) -> bool:
        return platform in self.platforms

    def elevated(self) -> bool:
        return self.is_elevated

    def free_disk(self, folder: Path) -> int:
        return self.disk

    def free_memory(self) -> int:
        return self.memory

    def port_free(self, port: int) -> bool:
        return port not in self.busy_ports

    def socket_live(self, path: Path) -> bool:
        return path.exists()


def note_start(state: Path, folder: Path, port: int) -> None:
    """What vphone-windows writes when it starts a phone."""
    record = _start_record(state, folder)
    record.parent.mkdir(exist_ok=True)
    record.write_text(json.dumps({"VM": str(folder), "Vsock": port}), encoding="utf-8")


def _start_record(state: Path, folder: Path) -> Path:
    return state / "windows-running" / (re.sub(r"\W", "_", str(folder)).lower()[-60:] + ".json")


# MARK: The programs


class Failure(Exception):
    pass


def _say(text: str) -> None:
    sys.stdout.buffer.write((text + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def _parse(arguments: list[str], values: set[str], switches: set[str]) -> tuple[dict[str, str], list[str]]:
    options: dict[str, str] = {}
    rest = list(arguments)
    while rest:
        item = rest.pop(0)
        if item == "--":
            return options, rest
        if item in switches:
            options[item] = "yes"
        elif item in values and rest:
            options[item] = rest.pop(0)
        else:
            raise Failure(f"Unexpected argument: {item}")
    return options, []


def _pause(behaviour: dict[str, Any], verb: str) -> None:
    time.sleep(behaviour.get("delay") or 0)
    if behaviour.get("fail") == verb:
        raise Failure(f"{verb} failed on purpose, password=hunter2secret")
    if behaviour.get("hang") == verb:
        time.sleep(120)


_MAC: dict[str, tuple[set[str], set[str]]] = {
    "launch": ({"--timeout"}, {"--detach", "--headless"}),
    "stop": (set(), set()),
    "create": ({"--iphone-version", "--iphone-build", "--device", "--cpu"}, set()),
    "delete": (set(), {"--force"}),
    "info": (set(), {"--json"}),
    "config": (
        {"--network", "--intercept", "--cpu"},
        {"--no-intercept", "--intercept-block-quic", "--no-intercept-block-quic"},
    ),
    "snapshot create": (set(), set()),
    "snapshot list": (set(), {"--json"}),
    "snapshot revert": (set(), {"--force"}),
    "snapshot delete": (set(), {"--force"}),
}


def _vphone_cli(arguments: list[str], behaviour: dict[str, Any]) -> None:
    if arguments[:1] != ["vm"]:
        raise Failure("Only vm commands are known here.")
    length = 3 if arguments[1] == "snapshot" else 2
    verb = " ".join(arguments[1:length])
    values, switches = _MAC[verb]
    options, names = _parse(arguments[length:], values | {"--library-root"}, switches)
    if len(names) != (2 if verb.startswith("snapshot") and verb != "snapshot list" else 1):
        raise Failure("Wrong number of names")
    if verb in ("delete", "snapshot revert", "snapshot delete") and "--force" not in options:
        raise Failure("This would wait for an answer.")
    folder = Path(options["--library-root"]) / names[0]
    control_socket, store = folder / "vphone.sock", folder / "snapshots.json"

    if verb == "create":
        if folder.exists():
            raise Failure(f"{names[0]} already exists")
        _say("=== vm new ===")
        folder.mkdir(parents=True)
        for step in ("fw prepare", "fw patch", "Restore phase", "CFW install (host-mount)", "First boot check"):
            _say(f"\x1b[1m=== {step} ===\x1b[0m")
            _pause(behaviour, verb)
        _say("=== Done ===")
        return

    if not folder.is_dir():
        raise Failure(f"no VM named {names[0]}")
    snapshots = json.loads(store.read_text(encoding="utf-8")) if store.exists() else []
    if verb in ("snapshot create", "snapshot revert") and control_socket.exists():
        raise Failure(f"{names[0]} is running or starting")
    _pause(behaviour, verb)
    if verb == "launch":
        if control_socket.exists():
            raise Failure(f"{names[0]} is running or starting")
        network.start(folder)
        control_socket.touch()
        _say("vphoned answered after 1s")
    elif verb == "stop":
        if not control_socket.exists():
            _say(f"{names[0]}: not running")
        control_socket.unlink(missing_ok=True)
        network.stop(folder)
    elif verb == "info":
        _say(json.dumps({"name": names[0], "network": network.saved(folder)}))
    elif verb == "config":
        _configure(folder, options)
    elif verb == "delete":
        for path in folder.iterdir():
            path.unlink()
        folder.rmdir()
        _say(f"deleted {names[0]}")
    elif verb == "snapshot list":
        _say(json.dumps(snapshots))
    elif verb == "snapshot create":
        store.write_text(json.dumps([*snapshots, {"created": FAKE_CREATED, "name": names[1]}]), encoding="utf-8")
    elif not any(row["name"] == names[1] for row in snapshots):
        raise Failure("no such snapshot")
    elif verb == "snapshot delete":
        store.write_text(json.dumps([row for row in snapshots if row["name"] != names[1]]), encoding="utf-8")


def _configure(folder: Path, options: dict[str, str]) -> None:
    value = network.saved(folder) | {"mode": options.get("--network", network.saved(folder)["mode"])}
    if value["mode"] not in network.MODES:
        raise Failure("unknown network mode")
    if value["mode"] != "tunnel" and any("intercept" in name for name in options):
        raise Failure("Usage: interception requires --network tunnel")
    if "--intercept" in options:
        value["intercept"] = options["--intercept"]
    elif "--no-intercept" in options:
        value.pop("intercept", None)
    if "--intercept-block-quic" in options:
        value["interceptBlockQUIC"] = True
    elif "--no-intercept-block-quic" in options:
        value.pop("interceptBlockQUIC", None)
    network.save(folder, value)
    _say(f"updated {folder.name}: net={value['mode']}")


def _mitmdump(arguments: list[str], behaviour: dict[str, Any]) -> None:
    """Makes a certificate that is none, and says that it recorded the demo traffic."""
    from .traffic import demo_rows

    options: dict[str, str] = {}
    rest = list(arguments)
    while rest:
        name, value = rest.pop(0), rest.pop(0)
        if name == "--set":
            name, _, value = value.partition("=")
        options[name] = value
    if options["--mode"] != "socks5@127.0.0.1:0" or not Path(options["--scripts"]).is_file():
        raise Failure("Unexpected mode or script")
    _pause(behaviour, "mitmdump")
    folder, ready = Path(options["confdir"]), Path(options["vphone_ready"])
    folder.mkdir()
    pem = f"-----BEGIN CERTIFICATE-----\n{base64.b64encode(os.urandom(300)).decode()}\n-----END CERTIFICATE-----\n"
    (folder / "mitmproxy-ca-cert.pem").write_text(pem, encoding="ascii")
    (folder / "mitmproxy-ca.pem").write_text("not a real private key\n" + pem, encoding="ascii")
    with socket.create_server(("127.0.0.1", 0)) as server:
        with Path(options["vphone_output"]).open("a", encoding="utf-8", newline="\n") as stream:
            for row in demo_rows(time.time()):
                stream.write(json.dumps(row) + "\n")
        fresh = ready.with_suffix(".new")
        fresh.write_text(json.dumps({"port": server.getsockname()[1]}), encoding="utf-8")
        os.replace(fresh, ready)
        try:
            while time.time() < float(options["vphone_until"]) and behaviour.get("fail") != "mitmdump later":
                time.sleep(0.1)
        except KeyboardInterrupt:
            pass


def _launcher(arguments: list[str], behaviour: dict[str, Any], state: Path) -> None:
    options, _ = _parse(arguments, {"-VM", "-Vsock", "-Smp"}, {"-Stop"})
    folder = Path(options["-VM"])
    record = _start_record(state, folder)
    if "-Stop" in options:
        _pause(behaviour, "stop")
        _say("vphone stopped." if record.exists() else f"This phone is not running: {folder}")
        record.unlink(missing_ok=True)
        return
    _pause(behaviour, "launch")
    if record.exists():
        raise Failure("This phone already runs.")
    note_start(state, folder, int(options["-Vsock"]))


def _maker(arguments: list[str], behaviour: dict[str, Any]) -> None:
    from .http_guest import FAKE_ECID

    options, _ = _parse(arguments, {"-Destination", "-Device", "-Smp", "-Log"}, set())
    folder, log = Path(options["-Destination"]), Path(options["-Log"])
    work = folder / ".make"
    log.write_bytes(b"\xef\xbb\xbfPROGRESS Making a phone takes about 15 minutes.\r\n")

    def note(text: str) -> None:
        with log.open("a", encoding="utf-8", newline="\r\n") as stream:
            stream.write(text + "\n")

    def pause(seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while True:
            if Path(f"{log}.cancel").exists() and not behaviour.get("stubborn"):
                note("FAILED Cancelled. Run again to resume.")
                raise Failure("cancelled")
            if time.monotonic() >= deadline:
                return
            time.sleep(0.05)

    note("STEP 1/2 Check this PC")
    note("STEP 2/2 Make the phone")
    work.mkdir(parents=True, exist_ok=True)
    (work / "state.json").write_text("{}", encoding="utf-8")
    note("==>   \u2022 firmware  (already done)")
    for part in ("gpu-driver", "bundle", "restore"):
        note(f"==> \u25b6 {part}")
        pause(120 if behaviour.get("hang") == "make" else behaviour.get("delay") or 0)
        if behaviour.get("fail") == "make":
            note("ERROR The restore failed.")
            note("FAILED The restore failed.")
            raise Failure("failed")
        note(f"==>   {part} took 0 min 1 s")
    shutil.rmtree(work)
    (folder / "ecid").write_text(f"{FAKE_ECID:#x}", encoding="ascii")
    note(f"DONE {folder}")


def main(arguments: list[str]) -> int:
    state = Path(arguments[0])
    program, rest = Path(arguments[1]), arguments[2:]
    behaviour = json.loads((state / "behaviour.json").read_text(encoding="utf-8"))
    try:
        if program.name == "vphone-cli":
            _vphone_cli(rest, behaviour)
        elif program.name == "mitmdump":
            _mitmdump(rest, behaviour)
        elif program.name == "taskkill.exe":
            if rest[0] != "/PID" or rest[2:] != ["/T", "/F"]:
                raise Failure("Unexpected taskkill")
            os.kill(int(rest[1]), signal.SIGTERM)
        elif program.name == "powershell.exe" and rest[:4] == ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]:
            script = Path(rest[4]).name
            if script == "vphone.ps1":
                _launcher(rest[5:], behaviour, state)
            elif script == "vphone-make.ps1":
                _maker(rest[5:], behaviour)
            else:
                raise Failure(f"Unexpected script: {script}")
        else:
            raise Failure(f"Unexpected program: {program}")
    except Failure as error:
        _say(f"error: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
