"""The real server and tools against invented phones and programs, for trying them out on any computer."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from .. import PINNED_VPHONE_VERSION
from ..control import Control
from ..driver import PhoneDriver
from ..emulator import has_record
from ..errors import PhoneError
from ..http_driver import VphonedHttpDriver
from ..inbox import Inbox
from ..lifecycle import Lifecycle
from ..machines import Machines, WindowsPhone
from ..permissions import SECRETS, Permissions
from ..server import build_server
from ..session import Session
from ..socket_driver import VphoneSocketDriver
from ..tools import Tools
from ..traffic.capture import Captures
from .guest import FakeGuest, make_ipa
from .http_guest import FAKE_ECID, FakeHttpGuest
from .online import FakeWeb
from .programs import FakeSystem, note_start
from .traffic import ThreadLauncher, demo_har

PHONES = {
    "demo-phone": FakeGuest(),
    # Shows the not_supported error. Which methods are missing here is invented.
    "demo-old-phone": FakeGuest(missing=frozenset({"ui.ocr", "logs.syslog"})),
}
WINDOWS_PHONE = "demo-windows-phone"
# Allowed, but not made yet. machine_create can make them.
NEW_PHONE = "demo-new-phone"
NEW_WINDOWS_PHONE = "demo-new-windows-phone"


Parts = tuple[Tools, Control, Lifecycle, Captures]


def _not_running() -> PhoneError:
    return PhoneError("not_running", "The phone is stopped.", hint="machine_start starts it.")


def build(data: Path, permissions: Permissions, *, delay: float = 1) -> Parts:
    library, windows, programs = data / "library", data / "windows" / WINDOWS_PHONE, data / "programs"
    system = FakeSystem(programs, delay=delay)
    running = programs / "windows-running"
    # The last one is not on the allowlist, to show that it is refused.
    for name in (*PHONES, "private-phone"):
        folder = library / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "vphone.sock").touch()
        (folder / "launchpad.json").write_text(json.dumps({"bundle": PINNED_VPHONE_VERSION}), encoding="utf-8")
    phone = WindowsPhone(windows, 4456)
    new_windows_phone = WindowsPhone(data / "new", 4466)
    windows.mkdir(parents=True, exist_ok=True)
    (windows / "ecid").write_text(f"{FAKE_ECID:#x}", encoding="ascii")
    note_start(programs, windows, phone.port)

    inbox = data / "inbox"
    inbox.mkdir(exist_ok=True)
    (inbox / "hello.ipa").write_bytes(make_ipa())
    (inbox / "traffic.har").write_text(json.dumps(demo_har()), encoding="utf-8")
    (inbox / "note.txt").write_text("A file for the fake phone.\n", encoding="utf-8")

    guests = dict(PHONES)
    windows_guests: dict[int, FakeHttpGuest] = {}

    def driver(folder: Path) -> PhoneDriver:
        guest = guests.setdefault(folder.name, FakeGuest())

        def connect(path: Path, timeout: float) -> Any:
            if not os.path.lexists(path):
                raise _not_running()
            return guest.connect(path, timeout)

        fake = VphoneSocketDriver(folder / "vphone.sock", connect=connect)
        fake.kind = "fake guest"
        return fake

    def windows_driver(phone: WindowsPhone) -> PhoneDriver:
        # There is no emulator process to check here. The phone's ECID is still checked.
        guest = windows_guests.setdefault(phone.port, FakeHttpGuest())

        def connect(host: str, port: int, timeout: float) -> Any:
            if not has_record(running, phone.folder, phone.port):
                raise _not_running()
            return guest.connect(host, port, timeout)

        fake = VphonedHttpDriver(phone.folder, phone.port, identify=lambda _: "fake", connect=connect)
        fake.kind = "fake vphone-windows guest"
        return fake

    machines = Machines(
        library,
        (*PHONES, NEW_PHONE),
        {WINDOWS_PHONE: phone, NEW_WINDOWS_PHONE: new_windows_phone},
        permissions=permissions,
        driver_factory=driver,
        windows_driver_factory=windows_driver,
        windows_running=running,
    )
    session = Session(data / "sessions")
    control = Control(machines, session, Inbox(inbox))
    app = programs / "vphone-windows"
    app.mkdir(exist_ok=True)
    cli, mitmdump = programs / "vphone-cli", programs / "mitmdump"
    for file in (cli, mitmdump, app / "vphone.ps1", app / "vphone-make.ps1"):
        file.write_text("Stands for the real program, which is not here.\n", encoding="ascii")
    lifecycle = Lifecycle(control, vphone_cli=cli, windows_app=app, system=system)
    launcher = ThreadLauncher(control, lifecycle, mitmdump, system)
    captures = Captures(control, lifecycle, mitmdump=mitmdump, system=system, launcher=launcher)
    # The text in the invented pictures comes from the invented phones, not from this computer.
    return Tools(machines, session, read_image=lambda path: None), control, lifecycle, captures


def main() -> None:
    parser = argparse.ArgumentParser(description="vphone-mcp with fake phones")
    parser.add_argument("--data", type=Path, required=True, help="folder for the fake library and saved files")
    parser.add_argument("--allow-everything", action="store_true", help="turn on every tool, for the fake phones only")
    options = parser.parse_args()
    data = options.data.expanduser().resolve()
    everything = Permissions(True, True, frozenset(SECRETS), hosts=("*.example.com",), libraries=True)
    permissions = everything if options.allow_everything else Permissions()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    build_server(*build(data, permissions), web=FakeWeb).run(transport="stdio")


if __name__ == "__main__":
    main()
