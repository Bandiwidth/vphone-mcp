"""The network of a fake phone, with vphone's rules for changing it.

`network.json` in the phone's folder is what is saved for it, as in the machine's config.plist. `live.json` is what
the phone runs with. vphone rereads the saved setting only when the phone starts or its mode changes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..locks import locked

MODES = ("nat", "tunnel", "none")
_PROXY = ("intercept", "interceptUDP", "interceptDNS", "interceptBlockQUIC")


def _lock_path(path: Path) -> Path:
    # The fixture can delete the VM while a fake guest still has a network request in flight.
    return path.parent.parent / f".{path.parent.name}.{path.stem}.lock"


def _read(path: Path) -> dict[str, Any] | None:
    try:
        with locked(_lock_path(path), "The test guest is updating its network settings."):
            return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def _write(path: Path, network: dict[str, Any]) -> None:
    with locked(_lock_path(path), "The test guest is updating its network settings."):
        path.write_text(json.dumps(network), encoding="utf-8")


def saved(folder: Path) -> dict[str, Any]:
    return _read(folder / "network.json") or {"mode": "nat", "macAddress": "02:00:00:00:00:01"}


def save(folder: Path, network: dict[str, Any]) -> None:
    if network["mode"] != "tunnel":
        network = {k: v for k, v in network.items() if k not in _PROXY}
    _write(folder / "network.json", network)


def start(folder: Path) -> None:
    _write(folder / "live.json", saved(folder))


def stop(folder: Path) -> None:
    (folder / "live.json").unlink(missing_ok=True)


def live(folder: Path) -> dict[str, Any]:
    """What the running phone uses. One that a test put there without starting it counts as just started."""
    network = _read(folder / "live.json")
    if network is None:
        start(folder)
        network = saved(folder)
    return network


def switch(folder: Path, mode: str) -> None:
    before = live(folder)["mode"]
    save(folder, saved(folder) | {"mode": mode})
    if before != mode:
        start(folder)


def describe(folder: Path) -> dict[str, Any]:
    """The answer of `vphone.sock` to a network request. It does not tell the proxy."""
    network = live(folder)
    return {
        "mode": network["mode"],
        "configured": saved(folder)["mode"],
        "mac": network.get("macAddress"),
        "guest_ipv4": "192.168.64.7",
        "forwards": [],
        "link": True,
    }
