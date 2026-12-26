"""The real server and tools against three invented phones, for trying them out on any computer."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .. import PINNED_VPHONE_VERSION
from ..control import Control
from ..driver import PhoneDriver
from ..http_driver import VphonedHttpDriver
from ..inbox import Inbox
from ..machines import Machines, WindowsPhone
from ..permissions import SECRETS, Permissions
from ..server import build_server
from ..session import Session
from ..socket_driver import VphoneSocketDriver
from ..tools import Tools
from .guest import FakeGuest, make_ipa
from .http_guest import FAKE_ECID, FakeHttpGuest

PHONES = {
    "demo-phone": FakeGuest(),
    # Shows the not_supported error. Which methods are missing here is invented.
    "demo-old-phone": FakeGuest(missing=frozenset({"ui.ocr", "logs.syslog"})),
}
WINDOWS_PHONE = "demo-windows-phone"


def build(data: Path, permissions: Permissions) -> tuple[Tools, Control]:
    library, windows, running = data / "library", data / "windows" / WINDOWS_PHONE, data / "windows-running"
    # The last one is not on the allowlist, to show that it is refused.
    for name in (*PHONES, "private-phone"):
        folder = library / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "vphone.sock").touch()
        (folder / "launchpad.json").write_text(json.dumps({"bundle": PINNED_VPHONE_VERSION}), encoding="utf-8")
    phone = WindowsPhone(windows, 4456)
    windows.mkdir(parents=True, exist_ok=True)
    (windows / "ecid").write_text(f"{FAKE_ECID:#x}", encoding="ascii")
    running.mkdir(exist_ok=True)
    (running / "1.json").write_text(json.dumps({"VM": windows.as_posix(), "Vsock": phone.port}), encoding="utf-8")

    inbox = data / "inbox"
    inbox.mkdir(exist_ok=True)
    (inbox / "hello.ipa").write_bytes(make_ipa())
    (inbox / "note.txt").write_text("A file for the fake phone.\n", encoding="utf-8")

    def driver(folder: Path) -> PhoneDriver:
        fake = VphoneSocketDriver(folder / "vphone.sock", connect=PHONES[folder.name].connect)
        fake.kind = "fake guest"
        return fake

    def windows_driver(phone: WindowsPhone) -> PhoneDriver:
        # There is no emulator process to check here. The phone's ECID is still checked.
        guest = FakeHttpGuest()
        fake = VphonedHttpDriver(phone.folder, phone.port, identify=lambda _: "fake", connect=guest.connect)
        fake.kind = "fake vphone-windows guest"
        return fake

    machines = Machines(
        library,
        tuple(PHONES),
        {WINDOWS_PHONE: phone},
        permissions=permissions,
        driver_factory=driver,
        windows_driver_factory=windows_driver,
        windows_running=running,
    )
    session = Session(data / "sessions")
    return Tools(machines, session), Control(machines, session, Inbox(inbox))


def main() -> None:
    parser = argparse.ArgumentParser(description="vphone-mcp with fake phones")
    parser.add_argument("--data", type=Path, required=True, help="folder for the fake library and saved files")
    parser.add_argument("--allow-everything", action="store_true", help="turn on every tool, for the fake phones only")
    options = parser.parse_args()
    data = options.data.expanduser().resolve()
    permissions = Permissions(True, True, frozenset(SECRETS)) if options.allow_everything else Permissions()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    build_server(*build(data, permissions)).run(transport="stdio")


if __name__ == "__main__":
    main()
