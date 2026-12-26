"""The real server and tools against three invented phones, for trying them out on any computer."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .. import PINNED_VPHONE_VERSION
from ..driver import PhoneDriver
from ..http_driver import VphonedHttpDriver
from ..machines import Machines, WindowsPhone
from ..server import build_server
from ..session import Session
from ..socket_driver import VphoneSocketDriver
from ..tools import Tools
from .guest import FakeGuest
from .http_guest import FAKE_ECID, FakeHttpGuest

PHONES = {
    "demo-phone": FakeGuest(),
    # Shows the not_supported error. Which methods are missing here is invented.
    "demo-old-phone": FakeGuest(missing=frozenset({"ui.ocr", "logs.syslog"})),
}
WINDOWS_PHONE = "demo-windows-phone"


def build_tools(data: Path) -> Tools:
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
        driver_factory=driver,
        windows_driver_factory=windows_driver,
        windows_running=running,
    )
    return Tools(machines, Session(data / "sessions"))


def main() -> None:
    parser = argparse.ArgumentParser(description="vphone-mcp with fake phones")
    parser.add_argument("--data", type=Path, required=True, help="folder for the fake library and saved files")
    data = parser.parse_args().data.expanduser().resolve()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    build_server(build_tools(data)).run(transport="stdio")


if __name__ == "__main__":
    main()
