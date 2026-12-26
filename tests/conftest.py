from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from vphone_mcp.fake.guest import FakeGuest
from vphone_mcp.fake.http_guest import FAKE_ECID, FakeHttpGuest
from vphone_mcp.http_driver import VphonedHttpDriver
from vphone_mcp.machines import Machines, WindowsPhone
from vphone_mcp.phone import Phone
from vphone_mcp.session import Session
from vphone_mcp.socket_driver import MAX_REPLY_BYTES, VphoneSocketDriver
from vphone_mcp.tools import Tools


@pytest.fixture(params=["mac", "windows"])
def platform(request: pytest.FixtureRequest) -> str:
    """Tests that use the tools run once for each kind of phone."""
    return request.param


@pytest.fixture
def guest(platform: str) -> FakeGuest:
    return FakeGuest() if platform == "mac" else FakeHttpGuest()


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def make_phone(guest: FakeGuest, sleeps: list[float]) -> Callable[..., Phone]:
    def make(fake: FakeGuest | None = None, max_reply_bytes: int = MAX_REPLY_BYTES) -> Phone:
        driver = VphoneSocketDriver(
            Path("vphone.sock"), connect=(fake or guest).connect, max_reply_bytes=max_reply_bytes
        )
        return Phone("test", driver, sleep=sleeps.append)

    return make


@pytest.fixture
def library(tmp_path: Path) -> Path:
    root = tmp_path / "library"
    for name in ("alpha", "secret-phone"):
        (root / name).mkdir(parents=True)
        (root / name / "vphone.sock").touch()
        (root / name / "ecid").write_text(f"{FAKE_ECID:#x}\n", encoding="ascii")
    return root


@pytest.fixture
def tools(platform: str, guest: FakeGuest, library: Path, tmp_path: Path) -> Tools:
    on_windows = platform == "windows"
    machines = Machines(
        library,
        () if on_windows else ("alpha",),
        {"alpha": WindowsPhone(library / "alpha", 4456)} if on_windows else {},
        driver_factory=lambda folder: VphoneSocketDriver(folder / "vphone.sock", connect=guest.connect),
        windows_driver_factory=lambda phone: VphonedHttpDriver(
            phone.folder, phone.port, identify=lambda _: "fake", connect=guest.connect
        ),
        windows_running=tmp_path / "running",
    )
    return Tools(machines, Session(tmp_path / "sessions"))
