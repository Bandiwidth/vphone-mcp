"""The real server and tools against two invented phones, for trying them out on any computer."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .. import PINNED_VPHONE_VERSION
from ..driver import PhoneDriver
from ..machines import Machines
from ..server import build_server
from ..session import Session
from ..socket_driver import VphoneSocketDriver
from ..tools import Tools
from .guest import FakeGuest

PHONES = {
    "demo-phone": FakeGuest(),
    # Shows the not_supported error. Which methods are missing here is invented.
    "demo-old-phone": FakeGuest(missing=frozenset({"ui.ocr", "logs.syslog"})),
}


def build_tools(data: Path) -> Tools:
    library = data / "library"
    # The last one is not on the allowlist, to show that it is refused.
    for name in (*PHONES, "private-phone"):
        folder = library / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "vphone.sock").touch()
        (folder / "launchpad.json").write_text(json.dumps({"bundle": PINNED_VPHONE_VERSION}), encoding="utf-8")

    def driver(folder: Path) -> PhoneDriver:
        fake = VphoneSocketDriver(folder / "vphone.sock", connect=PHONES[folder.name].connect)
        fake.kind = "fake guest"
        return fake

    return Tools(Machines(library, tuple(PHONES), driver_factory=driver), Session(data / "sessions"))


def main() -> None:
    parser = argparse.ArgumentParser(description="vphone-mcp with fake phones")
    parser.add_argument("--data", type=Path, required=True, help="folder for the fake library and saved files")
    data = parser.parse_args().data.expanduser().resolve()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    build_server(build_tools(data)).run(transport="stdio")


if __name__ == "__main__":
    main()
