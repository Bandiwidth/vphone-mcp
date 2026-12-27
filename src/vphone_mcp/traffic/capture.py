"""Turning a capture on and off, and putting the phone back as it was.

A capture changes two things: the phone trusts one more certificate, and vphone sends its traffic to a proxy on this
Mac. Before each change, what is about to happen is written to `<sessions>/captures/<machine>.json`. Whoever finds
that file later can undo the change, also when the program that made it is gone. The file goes away only when both
changes are undone.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from ..audit import AuditLog
from ..backends import MacBackend, not_offered
from ..control import Control
from ..errors import PhoneError
from ..lifecycle import Lifecycle
from ..locks import locked
from ..machines import ENV_MITMDUMP, Machines
from ..permissions import CHANGE
from ..phone import Phone
from ..session import Session
from ..system import System

log = logging.getLogger("vphone_mcp")

TOOL = "traffic_capture"
_WINDOWS = "vphone-windows has no way to send a phone's traffic through a proxy."
# A keeper that has not said its number after this long never started.
_START_SECONDS = 60
_PROXY_KEYS = ("intercept", "interceptUDP", "interceptDNS")
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----")


@dataclass
class Capture:
    id: str
    machine: str
    session: str
    # The recorded traffic, below the session's folder.
    file: str
    created: float
    until: float
    # The network setting before: `mode`, and `block_quic` in tunnel mode.
    before: dict[str, Any]
    phase: str = "starting"
    pid: int | None = None
    identity: str | None = None
    proxy_pid: int | None = None
    proxy_identity: str | None = None
    port: int | None = None
    # untouched, changing, on, restored
    network: str = "untouched"
    certificate: str | None = None
    certificate_removed: bool = False
    indexed: bool = False
    reason: str | None = None
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ended: float | None = None

    @property
    def is_clean(self) -> bool:
        return self.network in ("untouched", "restored") and (self.certificate is None or self.certificate_removed)


class Store:
    """The captures on disk: `<machine>.json` while one is open, `<id>/` for its files and, later, its record."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def folder_of(self, capture: Capture) -> Path:
        return self.folder / capture.id

    def _open_file(self, machine: str) -> Path:
        return self.folder / f"{machine}.json"

    def _record_lock(self, machine: str) -> AbstractContextManager[None]:
        return locked(self.folder / f"{machine}.record.lock", "Another process is updating the capture record.")

    def load(self, machine: str) -> Capture | None:
        path = self._open_file(machine)
        try:
            with self._record_lock(machine):
                return self._read(path, machine)
        except FileNotFoundError:
            return None
        except (OSError, ValueError, TypeError):
            raise PhoneError(
                "capture_unreadable",
                "The record of a traffic capture cannot be read, so nothing was changed.",
                hint=f"The user should look at {path}, the phone's network mode and its trusted certificates.",
            ) from None

    @staticmethod
    def _read(path: Path, machine: str) -> Capture:
        value = json.loads(path.read_text(encoding="utf-8"))
        capture = Capture(**{f.name: value[f.name] for f in fields(Capture) if f.name in value})
        if capture.machine != machine or not re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{6}", capture.id):
            raise ValueError
        return capture

    def create(self, capture: Capture) -> None:
        """Refuses when another one is open, also when two servers try at the same moment."""
        self.folder_of(capture).mkdir(mode=0o700, parents=True)
        first = self._write(self.folder_of(capture) / "first.json", capture)
        target = self._open_file(capture.machine)
        try:
            with self._record_lock(capture.machine):
                if os.name == "nt":
                    os.rename(first, target)
                else:
                    os.link(first, target)
                    first.unlink()
        except FileExistsError:
            shutil.rmtree(self.folder_of(capture), ignore_errors=True)
            raise PhoneError("capture_open", "A capture of this phone is already open.") from None

    @staticmethod
    def _write(path: Path, capture: Capture) -> Path:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as stream:
            json.dump(asdict(capture), stream)
            stream.flush()
            os.fsync(stream.fileno())
        return path

    def save(self, capture: Capture) -> None:
        with self._record_lock(capture.machine):
            self._save(capture)

    def _save(self, capture: Capture) -> None:
        try:
            _replace(self._write(self.folder_of(capture) / "next.json", capture), self._open_file(capture.machine))
        except OSError as error:
            raise PhoneError("save_failed", f"The capture's record cannot be written: {error.strerror}") from None

    def close(self, capture: Capture) -> None:
        with self._record_lock(capture.machine):
            self._save(capture)
            _replace(self._open_file(capture.machine), self.folder_of(capture) / "capture.json")

    def last(self, machine: str) -> Capture | None:
        """The newest capture that is over."""
        try:
            names = sorted((path.name for path in self.folder.iterdir() if path.is_dir()), reverse=True)
        except OSError:
            return None
        for name in names:
            try:
                return self._read(self.folder / name / "capture.json", machine)
            except (OSError, ValueError, TypeError):
                continue
        return None


def _replace(source: Path, target: Path) -> None:
    """Windows refuses this for a moment while another program reads the target."""
    for attempt in range(40):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 39:
                raise
            time.sleep(0.025)


def fingerprint(pem: str) -> str:
    """The SHA-256 of the one certificate in a PEM file."""
    found = _PEM.findall(pem)
    try:
        if len(found) != 1:
            raise ValueError
        return hashlib.sha256(base64.b64decode("".join(found[0].split()), validate=True)).hexdigest()
    except (binascii.Error, ValueError):
        raise PhoneError("proxy_failed", "mitmdump made no usable certificate.") from None


def live_mode(phone: Phone) -> str | None:
    """The network mode the phone runs with, or None if it does not run."""
    try:
        return phone.network()["mode"]
    except PhoneError as error:
        if error.code == "not_running" or "not running" in error.message.lower():
            return None
        raise


class Cleaner:
    """Undoes what a capture changed. Every step can be repeated, so it does not matter where an earlier try ended."""

    def __init__(self, machines: Machines, mac: MacBackend, system: System, store: Store) -> None:
        self.machines = machines
        self._mac = mac
        self._system = system
        self._store = store
        self.sleep = time.sleep

    def clean(self, capture: Capture, reason: str) -> None:
        """Afterwards the record is closed, or still open and says in `problems` what is left to do."""
        capture.reason = capture.reason or reason
        capture.phase, capture.problems = "cleaning", []
        self._note(capture)
        if self._is_gone(capture):
            capture.network, capture.certificate_removed = "restored", True
            capture.notes.append("The machine was deleted, and the changes with it.")
        # The network comes first: with the proxy gone, the phone would have no connection at all.
        for step in (self._network, self._proxy, self._certificate, self._index):
            try:
                step(capture)
            except PhoneError as error:
                capture.problems.append(f"{error.code}: {error.message}")
            self._note(capture)
        if capture.is_clean and self._proxy_ended(capture):
            capture.phase, capture.ended = "ended", capture.ended or time.time()
            try:
                self._store.close(capture)
            except (PhoneError, OSError):
                log.error("the capture is over, but its record cannot be written")
        else:
            capture.phase = "cleanup_needed"
            self._store.save(capture)

    def _is_gone(self, capture: Capture) -> bool:
        try:
            self.machines.folder(capture.machine)
        except PhoneError as error:
            return error.code == "machine_not_found"
        return False

    def _note(self, capture: Capture) -> None:
        """A full disk must not keep the phone from being put back. A stale record only means one more try later."""
        try:
            self._store.save(capture)
        except PhoneError as error:
            log.error("the capture's record is not up to date: %s", error.message)

    def _network(self, capture: Capture) -> None:
        if capture.network in ("untouched", "restored"):
            return
        name, before = capture.machine, capture.before
        saved = self._mac.network(name)
        if capture.network == "on" and not is_ours(saved, capture.port) and not is_same(saved, before):
            capture.network = "restored"
            capture.notes.append(
                "Someone else changed the phone's network setting during the capture, so it was left as it is. If the "
                "phone has no connection, restart it."
            )
            return
        # From here on, a setting that is no longer the capture's can be this server's own work.
        capture.network = "changing"
        self._note(capture)
        phone = self.machines.phone(name)
        live = live_mode(phone)
        if live == "tunnel":
            # vphone rereads its proxy setting only when the mode changes.
            self._switch(phone, "nat")
        if not is_same(self._mac.network(name), before):
            self._mac.set_network(name, before["mode"], block_quic=before.get("block_quic", False))
        if live is not None and before["mode"] == "tunnel":
            self._switch(phone, "tunnel")
        now = live_mode(phone)
        if not is_same(self._mac.network(name), before) or now not in (None, before["mode"]):
            raise PhoneError("not_restored", "The phone's network setting is not what it was before the capture.")
        capture.network = "restored"

    def _switch(self, phone: Phone, mode: str) -> None:
        # vphone refuses while another switch is under way.
        for attempt in range(3):
            try:
                phone.network(mode)
                return
            except PhoneError:
                if live_mode(phone) in (mode, None):
                    return
                if attempt == 2:
                    raise
                self.sleep(2)

    def _proxy_ended(self, capture: Capture) -> bool:
        return not capture.proxy_pid or self._system.identity(capture.proxy_pid) != capture.proxy_identity

    def _proxy(self, capture: Capture) -> None:
        for force, seconds in (False, 5), (True, 5):
            deadline = time.monotonic() + seconds
            if not self._proxy_ended(capture):
                self._system.signal_group(capture.proxy_pid or 0, force=force)
            while not self._proxy_ended(capture) and time.monotonic() < deadline:
                time.sleep(0.05)
        if not self._proxy_ended(capture):
            raise PhoneError("proxy_running", "mitmdump did not end.")
        # With the private key gone, the certificate is worth nothing, even if it had to stay on the phone.
        folder = self._store.folder_of(capture) / "proxy"
        shutil.rmtree(folder, ignore_errors=True)
        if folder.exists():
            raise PhoneError("save_failed", f"The proxy's private key could not be deleted: {folder}")

    def _certificate(self, capture: Capture) -> None:
        if capture.certificate is None or capture.certificate_removed:
            return
        phone = self.machines.phone(capture.machine)
        try:
            phone.act("security.ca_remove", {"sha256": capture.certificate})
        except PhoneError as error:
            if error.code not in ("phone_not_found", "outcome_unknown"):
                raise
        if capture.certificate in trusted(phone):
            raise PhoneError("not_restored", "The phone still trusts the capture's certificate.")
        capture.certificate_removed = True

    def _index(self, capture: Capture) -> None:
        # The index holds the file's checksum, so nobody may write to it any more.
        if capture.indexed or not self._proxy_ended(capture):
            return
        session = Session.open(self._store.folder.parent, capture.session)
        path = session.inside(capture.file)
        if path.is_file():
            source = f"traffic capture {capture.id}"
            session.record(path, machine=capture.machine, tool=TOOL, source=source)
        capture.indexed = True


def trusted(phone: Phone) -> set[str]:
    """The SHA-256 of every certificate someone added to the phone's trusted ones."""
    anchors = phone.call("security.ca_list").get("anchors")
    if not isinstance(anchors, list):
        raise PhoneError("bad_reply", "The phone did not list its trusted certificates.")
    return {str(row.get("sha256")).lower() for row in anchors if isinstance(row, dict)}


def is_ours(network: dict[str, Any], port: int | None) -> bool:
    address = str(network.get("intercept") or "")
    return network.get("mode") == "tunnel" and address.removeprefix("socks5://") == f"127.0.0.1:{port}"


def is_same(network: dict[str, Any], before: dict[str, Any]) -> bool:
    quic = network.get("interceptBlockQUIC") is True
    return (
        network.get("mode") == before["mode"]
        and not any(network.get(key) for key in _PROXY_KEYS)
        and quic == before.get("block_quic", False)
    )


class Launcher(Protocol):
    """Starts the keeper of a capture, which must outlive this server."""

    def start(self, capture: Capture) -> None: ...

    def is_alive(self, capture: Capture) -> bool: ...


class ProcessLauncher:
    def __init__(self, control: Control, lifecycle: Lifecycle, mitmdump: Path | None, system: System) -> None:
        self._arguments = [
            *("--sessions", str(control.session.root)),
            *("--library", str(control.machines.library)),
            *("--vphone-cli", str(lifecycle.mac.cli)),
            *("--mitmdump", str(mitmdump)),
        ]
        self._folder = control.session.root / "captures"
        self._system = system
        self._started: dict[str, subprocess.Popen[bytes]] = {}

    def start(self, capture: Capture) -> None:
        argv = [sys.executable, "-m", "vphone_mcp.traffic.keeper", *self._arguments]
        argv += ["--machine", capture.machine, "--capture", capture.id]
        try:
            process = self._system.spawn(argv, self._folder / capture.id / "keeper.log")
        except OSError as error:
            raise PhoneError("command_not_started", f"The capture could not be started: {error.strerror}") from None
        self._started[capture.id] = process
        # Asks for its result when it ends, so that it is not listed as a zombie.
        threading.Thread(target=process.wait, daemon=True).start()

    def is_alive(self, capture: Capture) -> bool:
        if (process := self._started.get(capture.id)) and process.poll() is not None:
            return False
        if capture.pid is None:
            return time.time() - capture.created < _START_SECONDS
        return self._system.identity(capture.pid) == capture.identity


class Captures:
    """What the capture tools do in this server. The work on the phone is done by the keeper, see `keeper.py`."""

    # How long a call waits for the keeper before it leaves it to work on.
    WAIT = 90.0

    def __init__(
        self,
        control: Control,
        lifecycle: Lifecycle,
        *,
        mitmdump: Path | None = None,
        system: System | None = None,
        launcher: Launcher | None = None,
    ) -> None:
        system = system or System()
        self.machines = control.machines
        self.session = control.session
        self.mitmdump = mitmdump
        self._audit = control.audit
        self._mac = lifecycle.mac
        self.store = Store(control.session.root / "captures")
        self.cleaner = Cleaner(self.machines, self._mac, system, self.store)
        self._launcher = launcher or ProcessLauncher(control, lifecycle, mitmdump, system)
        lifecycle.open_capture = self.state

    def _require_mac(self, machine: str) -> None:
        # Said before the permission is checked, because allowing changes would not help.
        if machine in self.machines.windows:
            raise not_offered("Recording traffic", f"{_WINDOWS} traffic_import can read traffic saved elsewhere.")

    def state(self, machine: str) -> str | None:
        """The phase of the open capture. One whose keeper is gone needs a cleanup, whatever its record says."""
        capture = self.store.load(machine)
        if capture is None:
            return None
        return capture.phase if self._launcher.is_alive(capture) else "cleanup_needed"

    def status(self) -> dict[str, Any]:
        return {"mitmdump": str(self.mitmdump) if self.mitmdump else None}

    # MARK: Tools

    def capture_status(self, machine: str) -> dict[str, Any]:
        self.machines.require_allowed(machine)
        view: dict[str, Any] = {"machine": machine}
        if machine in self.machines.windows:
            return view | {"supported": False, "why": _WINDOWS}
        capture, state = self.store.load(machine), self.state(machine)
        if capture is None:
            last = self.store.last(machine)
            view |= {"supported": True, "state": "none"}
            return view | ({"last": self._view(last)} if last else {})
        view |= {"supported": True, "state": state, **self._view(capture)}
        if state == "cleanup_needed":
            view["next"] = (
                "The phone is not back as it was. capture_stop finishes that, and needs the phone to run if the "
                "certificate is still on it."
            )
        return view

    @staticmethod
    def _view(capture: Capture) -> dict[str, Any]:
        view: dict[str, Any] = {
            "capture": capture.id,
            "session": capture.session,
            "file": capture.file,
            "started": _iso(capture.created),
            "ends_by_itself": _iso(capture.until),
            "network_restored": capture.network in ("untouched", "restored"),
            "certificate_removed": capture.certificate is None or capture.certificate_removed,
        }
        for name in ("reason", "problems", "notes"):
            if value := getattr(capture, name):
                view[name] = value
        if capture.ended:
            del view["ends_by_itself"]
            view["ended"] = _iso(capture.ended)
        return view

    def capture_start(self, machine: str, minutes: int) -> dict[str, Any]:
        self.machines.require_allowed(machine)
        self._require_mac(machine)
        self.machines.permissions.require(CHANGE)
        self._mac.require_ready()
        if self.mitmdump is None or not self.mitmdump.is_file():
            raise PhoneError(
                "tool_not_found",
                "This server does not know where mitmdump is.",
                hint=f"The user must install mitmproxy and set {ENV_MITMDUMP} to the full path of mitmdump.",
            )
        if state := self.state(machine):
            if state != "cleanup_needed":
                raise PhoneError("capture_open", "This phone's traffic is already being recorded.")
            raise PhoneError(
                "cleanup_needed", "An earlier capture is not cleaned up yet.", hint="Call capture_stop first."
            )
        phone = self.machines.phone(machine)
        before = self._before(machine, phone)
        phone.check_action("security.ca_install", {"pem": ""})
        phone.check_action("security.ca_remove", {"sha256": ""})
        trusted(phone)

        path = self.session.new_file(machine, "traffic", "capture.jsonl")
        now = time.time()
        capture = Capture(
            id=f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}",
            machine=machine,
            session=self.session.id,
            file=path.relative_to(self.session.folder.resolve()).as_posix(),
            created=now,
            until=now + minutes * 60,
            before=before,
        )
        with self._audit.action("capture_start", "change", machine, capture=capture.id, minutes=minutes) as result:
            self.store.create(capture)
            try:
                self._launcher.start(capture)
            except PhoneError:
                self.store.close(capture)
                raise
            state = self._wait(capture, lambda now: now is None or now.phase in ("recording", "cleanup_needed"))
            if state is None:
                raise self._failed(capture)
            if state.phase not in ("starting", "recording") or not self._launcher.is_alive(state):
                raise PhoneError(
                    "capture_failed",
                    "The capture could not be started, and the phone is not back as it was yet.",
                    hint="Call capture_stop, which finishes the cleanup.",
                    details=self._view(state),
                )
            if state.phase != "recording":
                result["outcome"] = "still_running"
        return {
            "machine": machine,
            "state": state.phase,
            **self._view(state),
            "next": "Use the app now. Then call capture_stop, and traffic_list to see what was recorded.",
            "note": "All apps on the phone are recorded, not only one. The file holds passwords and tokens as they "
            "are: do not open or print it.",
        }

    def _before(self, machine: str, phone: Phone) -> dict[str, Any]:
        """The present network setting, if it is one that can be put back exactly."""
        saved = self._mac.network(machine)
        if any(saved.get(key) for key in _PROXY_KEYS):
            raise PhoneError(
                "proxy_set",
                "The phone already uses a proxy of the user's. This server could not put it back, so it did nothing.",
                hint="Only the user can decide to remove it, with vphone's own settings.",
            )
        if saved["mode"] not in ("nat", "tunnel"):
            raise PhoneError("no_network", f"The phone's network mode is {saved['mode']}. It must be nat or tunnel.")
        live = live_mode(phone)
        if live is None:
            raise PhoneError("not_running", "The phone does not run.", hint="Start it with machine_start.")
        if live != saved["mode"]:
            raise PhoneError(
                "network_unclear",
                f"The phone runs with the network mode {live}, but {saved['mode']} is saved for it.",
                hint="Restart the phone, so that both are the same.",
            )
        return {"mode": saved["mode"], "block_quic": saved.get("interceptBlockQUIC") is True}

    def _failed(self, capture: Capture) -> PhoneError:
        over = self.store.last(capture.machine)
        if over is None or over.id != capture.id:
            return PhoneError("capture_failed", "The capture could not be started.")
        said = over.notes[0] if over.notes else over.reason
        return PhoneError(
            "capture_failed",
            f"The capture could not be started: {said}",
            details={"network_restored": True, "certificate_removed": True},
        )

    def _wait(self, capture: Capture, done: Callable[[Capture | None], bool]) -> Capture | None:
        """The newest record once `done`, or once nobody works on it any more. None when the capture is over."""
        deadline = time.monotonic() + self.WAIT
        while True:
            alive = self._launcher.is_alive(capture)
            now = self.store.load(capture.machine)
            now = now if now and now.id == capture.id else None
            if done(now) or not alive or time.monotonic() > deadline:
                return now
            capture = now or capture
            time.sleep(0.1)

    def capture_stop(self, machine: str) -> dict[str, Any]:
        self.machines.require_allowed(machine)
        self._require_mac(machine)
        self.machines.permissions.require(CHANGE)
        self._mac.require_ready()
        capture = self.store.load(machine)
        if capture is None:
            raise PhoneError("nothing_to_stop", "No capture of this phone is open.")
        with self._audit.action("capture_stop", "change", machine, capture=capture.id) as result:
            if self._launcher.is_alive(capture):
                (self.store.folder_of(capture) / "stop").touch()
                left = self._wait(capture, lambda now: now is None)
                if left is not None and self._launcher.is_alive(left):
                    result["outcome"] = "still_running"
                    return {"machine": machine, "state": "stopping", **self._view(left)}
            left = self._finish(machine)
            if left is not None:
                result["outcome"] = "incomplete"
        over = self.store.last(machine)
        if left is not None:
            view = {"machine": machine, "state": "cleanup_needed", **self._view(left)}
            view["next"] = "Call capture_stop again once the problems are solved, for example when the phone answers."
            return view
        view = {"machine": machine, "state": "stopped"} | (self._view(over) if over else {})
        return view | {"next": "traffic_list shows what was recorded."}

    # MARK: After a crash

    def _finish(self, machine: str) -> Capture | None:
        """Cleans up a capture whose keeper is gone. Returns the record if something is left to do."""
        self.store.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with locked(self.store.folder / f"{machine}.lock", "Another server is cleaning up this capture."):
            capture = self.store.load(machine)
            if capture is None or self._launcher.is_alive(capture):
                return capture
            self.cleaner.clean(capture, "interrupted")
            return self.store.load(machine)

    def recover(self) -> None:
        """At the start of the server: put phones back whose capture was cut off."""
        if not self.machines.permissions.change:
            return
        for machine in self.machines.allowed:
            try:
                capture = None if machine in self.machines.windows else self.store.load(machine)
                if capture is None or self._launcher.is_alive(capture):
                    continue
                self._mac.require_ready()
                with self._audit.action("capture_recovery", "change", machine, capture=capture.id) as result:
                    if self._finish(machine) is not None:
                        result["outcome"] = "incomplete"
            except PhoneError as error:
                log.warning("the capture of %s could not be cleaned up: %s", machine, error.code)


def finish_with_log(audit: AuditLog, cleaner: Cleaner, capture: Capture, reason: str) -> None:
    """The keeper's own end of a capture. It is noted in the audit log, but happens even if that cannot be written."""
    entered = False
    try:
        with audit.action("capture_end", "change", capture.machine, capture=capture.id, reason=reason) as result:
            entered = True
            cleaner.clean(capture, reason)
            if capture.phase != "ended":
                result["outcome"] = "incomplete"
    except PhoneError as error:
        if error.code != "audit_failed":
            raise
        if not entered:
            cleaner.clean(capture, reason)


def _iso(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
