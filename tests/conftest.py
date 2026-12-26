from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from vphone_mcp.fake.guest import FakeGuest
from vphone_mcp.machines import Machines
from vphone_mcp.phone import Phone
from vphone_mcp.session import Session
from vphone_mcp.socket_driver import MAX_REPLY_BYTES, VphoneSocketDriver
from vphone_mcp.tools import Tools


@pytest.fixture
def guest() -> FakeGuest:
    return FakeGuest()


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
    return root


@pytest.fixture
def tools(guest: FakeGuest, library: Path, tmp_path: Path) -> Tools:
    machines = Machines(
        library,
        ("alpha",),
        driver_factory=lambda folder: VphoneSocketDriver(folder / "vphone.sock", connect=guest.connect),
    )
    return Tools(machines, Session(tmp_path / "sessions"))
