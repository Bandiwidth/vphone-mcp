"""The program that keeps one capture: it starts mitmdump, changes the phone, waits, and puts the phone back.

It runs apart from the server, so that the phone is put back in time even when Cursor or the SSH connection ends.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

from ..audit import AuditLog
from ..backends import MacBackend
from ..errors import PhoneError
from ..machines import Machines
from ..permissions import Permissions
from ..system import System
from . import recorder_source
from .capture import Capture, Cleaner, Store, fingerprint, finish_with_log, is_ours, live_mode, trusted

log = logging.getLogger("vphone_mcp")


def proxy_command(mitmdump: Path, capture: Capture, folder: Path, output: Path, keeper: int) -> list[str]:
    """mitmdump on a free port of 127.0.0.1, with a new certificate and none of the user's own settings."""
    options = {
        "confdir": folder / "proxy",
        "onboarding": "false",
        "ssl_insecure": "false",
        "stream_large_bodies": "5m",
        "flow_detail": "0",
        "termlog_verbosity": "warn",
        "vphone_output": output,
        "vphone_ready": folder / "ready.json",
        # Only for the case that nobody ends it.
        "vphone_until": f"{capture.until + 120:.0f}",
        "vphone_keeper": keeper,
    }
    argv = [str(mitmdump), "--mode", "socks5@127.0.0.1:0", "--scripts", str(recorder_source())]
    return argv + [part for name, value in options.items() for part in ("--set", f"{name}={value}")]


class Keeper:
    POLL = 0.5
    PROXY_WAIT = 60.0
    PHONE_EVERY = 10.0

    def __init__(
        self,
        machines: Machines,
        mac: MacBackend,
        system: System,
        store: Store,
        audit: AuditLog,
        capture: Capture,
        mitmdump: Path,
    ) -> None:
        self._machines, self._mac, self._system = machines, mac, system
        self._store, self._audit, self.capture = store, audit, capture
        self._mitmdump = mitmdump
        self._folder = store.folder_of(capture)
        self.cleaner = Cleaner(machines, mac, system, store)
        self.stop = threading.Event()
        self._proxy = None

    def _save(self, **changes: object) -> None:
        for name, value in changes.items():
            setattr(self.capture, name, value)
        self._store.save(self.capture)

    def run(self) -> None:
        self._save(pid=os.getpid(), identity=self._system.identity(os.getpid()))
        try:
            certificate = self._start_proxy()
            self._install(certificate)
            self._route()
            self._save(phase="recording")
            reason = self._watch()
        except PhoneError as error:
            log.error("the capture failed: %s", error.to_json())
            self.capture.notes.append(f"{error.code}: {error.message}")
            reason = "failed"
        except Exception:
            log.exception("the capture failed")
            self.capture.notes.append("internal: an unexpected error, see keeper.log")
            reason = "failed"
        finish_with_log(self._audit, self.cleaner, self.capture, reason)

    # MARK: Turning it on. What is about to change is saved first.

    def _start_proxy(self) -> str:
        output = self._store.folder.parent / self.capture.session / self.capture.file
        argv = proxy_command(self._mitmdump, self.capture, self._folder, output, os.getpid())
        try:
            self._proxy = self._system.spawn(argv, self._folder / "proxy.log")
        except OSError as error:
            raise PhoneError("command_not_started", f"mitmdump could not be started: {error.strerror}") from None
        # Without this it would stay in the list of processes after its end, and look as if it still ran.
        threading.Thread(target=self._proxy.wait, daemon=True).start()
        self._save(proxy_pid=self._proxy.pid, proxy_identity=self._system.identity(self._proxy.pid))
        ready, pem = self._folder / "ready.json", self._folder / "proxy" / "mitmproxy-ca-cert.pem"
        deadline = time.monotonic() + self.PROXY_WAIT
        while not (ready.is_file() and pem.is_file()):
            if self._proxy.poll() is not None or time.monotonic() > deadline or self.stop.is_set():
                raise PhoneError("proxy_failed", f"mitmdump did not start. See {self._folder / 'proxy.log'}.")
            time.sleep(0.05)
        try:
            port = json.loads(ready.read_text(encoding="utf-8"))["port"]
            certificate = pem.read_text(encoding="ascii")
        except (OSError, ValueError, KeyError, TypeError):
            port = certificate = None
        if type(port) is not int or not 1 <= port <= 65535 or certificate is None:
            raise PhoneError("proxy_failed", "mitmdump did not say on which port it listens.")
        self._save(port=port)
        return certificate

    def _install(self, pem: str) -> None:
        phone, sha256 = self._machines.phone(self.capture.machine), fingerprint(pem)
        self._save(certificate=sha256)
        reply = phone.act("security.ca_install", {"pem": pem})
        if str(reply.get("sha256")).lower() != sha256 or sha256 not in trusted(phone):
            raise PhoneError("certificate_refused", "The phone does not list the capture's certificate as trusted.")

    def _route(self) -> None:
        name, phone = self.capture.machine, self._machines.phone(self.capture.machine)
        self._save(network="changing")
        if self.capture.before["mode"] == "tunnel":
            # vphone rereads its proxy setting only when the mode changes.
            phone.network("nat")
        self._mac.set_network(name, "tunnel", proxy_port=self.capture.port, block_quic=True)
        phone.network("tunnel")
        if live_mode(phone) != "tunnel" or not is_ours(self._mac.network(name), self.capture.port):
            raise PhoneError("not_routed", "vphone did not take over the proxy setting.")
        self._save(network="on")

    # MARK: Waiting

    def _watch(self) -> str:
        """Returns why the capture ends."""
        phone, missing, looked = self._machines.phone(self.capture.machine), 0, time.monotonic()
        while True:
            if self.stop.is_set() or (self._folder / "stop").exists():
                return "stopped"
            if time.time() >= self.capture.until:
                return "time_limit"
            if self._proxy is None or self._proxy.poll() is not None:
                return "proxy_ended"
            if time.monotonic() - looked >= self.PHONE_EVERY:
                looked = time.monotonic()
                try:
                    mode = live_mode(phone)
                except PhoneError:
                    mode = "unknown"
                missing = missing + 1 if mode is None else 0
                if missing > 1:
                    return "phone_stopped"
                if mode not in (None, "unknown", "tunnel"):
                    return "network_changed"
            self.stop.wait(self.POLL)


def main() -> None:
    parser = argparse.ArgumentParser(description="Keeps one traffic capture. Started by vphone-mcp only.")
    for name in ("--sessions", "--library", "--vphone-cli", "--mitmdump"):
        parser.add_argument(name, type=Path, required=True)
    parser.add_argument("--machine", required=True)
    parser.add_argument("--capture", required=True)
    options = parser.parse_args()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    usual_umask = os.umask(0o077)
    system = System(umask=usual_umask)
    machines = Machines(options.library, (options.machine,), permissions=Permissions(change=True))
    store = Store(options.sessions / "captures")
    capture = store.load(options.machine)
    if capture is None or capture.id != options.capture or capture.pid is not None:
        sys.exit("vphone-mcp: this capture is not waiting to be started")
    audit = AuditLog(options.sessions / "audit.jsonl", capture.session)
    mac = MacBackend(machines, system, options.vphone_cli)
    keeper = Keeper(machines, mac, system, store, audit, capture, options.mitmdump)
    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: keeper.stop.set())
    keeper.run()


if __name__ == "__main__":
    main()
