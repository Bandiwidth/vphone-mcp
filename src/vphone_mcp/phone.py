"""One phone, whatever the driver: read-only guard, retries, and what this phone really supports."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from .driver import Capture, PhoneDriver
from .errors import PhoneError, not_supported

T = TypeVar("T")

READ_ONLY_METHODS = frozenset(
    {
        "apps.foreground",
        "apps.info",
        "apps.list",
        "device.info",
        "files.find",
        "files.list",
        "files.read",
        "logs.crashes",
        "logs.syslog",
        "methods.list",
        "ui.ocr",
        "ui.tree",
    }
)

_CONNECT_ATTEMPTS = 5
_DROP_ATTEMPTS = 2
_METHODS_TTL = 300.0


class Phone:
    def __init__(self, name: str, driver: PhoneDriver, *, sleep: Callable[[float], None] = time.sleep) -> None:
        self.name = name
        self.driver = driver
        self._sleep = sleep
        self._lock = threading.Lock()
        self._methods: dict[str, dict[str, Any]] | None = None
        self._methods_at = 0.0

    def ping(self) -> None:
        self._retry(self.driver.ping)

    def screenshot(self, destination: Path) -> Capture:
        return self._retry(lambda: self.driver.screenshot(destination))

    def pull(self, guest_path: str, destination: Path) -> int:
        return self._retry(lambda: self.driver.pull(guest_path, destination))

    def methods(self, *, refresh: bool = False) -> dict[str, dict[str, Any]]:
        """The phone's own method list. Cached briefly: a restart can bring another vphoned."""
        with self._lock:
            if self._methods is None or refresh or time.monotonic() - self._methods_at > _METHODS_TTL:
                self._methods = None
                rows = self._retry(lambda: self.driver.rpc("methods.list", {}, timeout=30)).get("methods")
                if not isinstance(rows, list):
                    raise PhoneError("bad_reply", "The phone's method list is not a list.")
                self._methods = {
                    row["name"]: row for row in rows if isinstance(row, dict) and isinstance(row.get("name"), str)
                }
                self._methods_at = time.monotonic()
            return self._methods

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 30) -> dict[str, Any]:
        params = {k: v for k, v in (params or {}).items() if v is not None}
        if method not in READ_ONLY_METHODS:
            raise PhoneError("refused", f"{method} is not one of this server's read-only methods.")
        self._require(method, params)
        try:
            return self._retry(lambda: self.driver.rpc(method, params, timeout=timeout))
        except PhoneError as error:
            if error.code == "not_supported":
                with self._lock:
                    self._methods = None
            raise

    def _require(self, method: str, params: dict[str, Any]) -> None:
        try:
            row = self.methods().get(method) or self.methods(refresh=True).get(method)
        except PhoneError as error:
            if error.code not in {"connection_dropped", "reply_too_large", "not_supported"}:
                raise
            # The list is by far the largest reply. When only it cannot be read, let the phone answer the
            # call itself: it names an unknown method, and that becomes the same not_supported error.
            return
        if row is None:
            raise not_supported(method)
        if row.get("force", "never") != "never":
            raise PhoneError("refused", f"This phone says {method} needs confirmation, so it is not read-only.")
        declared = row.get("params")
        if isinstance(declared, list):
            names = {p.get("name") for p in declared if isinstance(p, dict)}
            for name in params:
                if name not in names:
                    raise not_supported(f"{method} parameter {name}")

    def _retry(self, action: Callable[[], T]) -> T:
        """Safe to repeat because every request this server sends is read-only."""
        failures: dict[str, int] = {}
        while True:
            try:
                return action()
            except PhoneError as error:
                if not error.retryable:
                    raise
                failures[error.code] = failures.get(error.code, 0) + 1
                limit = _CONNECT_ATTEMPTS if error.code == "not_connected" else _DROP_ATTEMPTS
                if failures[error.code] >= limit:
                    if error.code == "connection_dropped" and not error.hint:
                        error.hint = (
                            "It dropped twice. vphone can lose large replies, so ask for less: a smaller limit, "
                            "max_lines or max_elements, or a narrower filter."
                        )
                    raise
                self._sleep(1.0)
