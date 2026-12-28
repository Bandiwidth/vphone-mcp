"""One phone, whatever the driver: permission guard, retries, and what this phone really supports."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from .driver import PATIENCE, Capture, PhoneDriver
from .errors import PhoneError, not_supported
from .permissions import ACTION_METHODS, CHANGE, DESTROY, FORCED_CHANGES, Permissions
from .picture import Picture

T = TypeVar("T")

READ_ONLY_METHODS = frozenset(
    {
        "apps.foreground",
        "apps.info",
        "apps.list",
        "device.info",
        "device.network",
        "device.screen",
        "display.auto_lock",
        "display.orientation",
        "files.find",
        "files.list",
        "files.read",
        "logs.crashes",
        "logs.syslog",
        "methods.list",
        "security.ca_list",
        "ui.element.attributes",
        "ui.element_at",
        "ui.ocr",
        "ui.tree",
        "ui.wait",
        "ui.wait_gone",
    }
)

_CONNECT_ATTEMPTS = 5
_DROP_ATTEMPTS = 2
_METHODS_TTL = 300.0
# After these, nobody can tell whether the phone carried out the request.
_UNCERTAIN = frozenset(
    {"connection_dropped", "timeout", "not_connected", "bad_reply", "reply_too_large", "phone_timeout"}
)


def outcome_unknown(message: str, cause: str) -> PhoneError:
    return PhoneError(
        "outcome_unknown",
        f"{message} The action may or may not have happened, so it was not repeated.",
        hint="Look at the phone first, for example with a screenshot, before you decide to do it again. "
        "A slow phone may still be working on it.",
        details={"cause": cause},
    )


class Phone:
    def __init__(
        self,
        name: str,
        driver: PhoneDriver,
        permissions: Permissions | None = None,
        *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.name = name
        self.driver = driver
        self._permissions = permissions or Permissions()
        self._sleep = sleep
        self._lock = threading.Lock()
        self._methods: dict[str, dict[str, Any]] | None = None
        self._methods_at = 0.0
        self._picture: Picture | None = None
        self._changes = 0

    def ping(self) -> PhoneError | None:
        return self._retry(self.driver.ping)

    # MARK: The newest picture of the screen

    @property
    def changes(self) -> int:
        """How many changes were sent so far. A picture taken before the last one shows an old screen."""
        return self._changes

    def remember(self, picture: Picture | None, changes: int) -> bool:
        """Keep the newest picture, unless a change was sent since `changes` was read."""
        with self._lock:
            self._picture = picture if changes == self._changes else None
            return self._picture is not None

    def picture(self, picture_id: str, *, use: bool = False) -> Picture | None:
        """The newest picture if it has this ID. With `use` it is given out once, so no touch is sent twice by it."""
        with self._lock:
            found = self._picture if self._picture and self._picture.id == picture_id else None
            if found and use:
                self._picture = None
            return found

    def screenshot(self, destination: Path) -> Capture:
        return self._retry(lambda: self.driver.screenshot(destination))

    def pull(self, guest_path: str, destination: Path) -> int:
        return self._retry(lambda: self.driver.pull(guest_path, destination))

    def methods(self, *, refresh: bool = False) -> dict[str, dict[str, Any]]:
        """The phone's own method list. Cached briefly: a restart can bring another vphoned."""
        with self._lock:
            if self._methods is None or refresh or time.monotonic() - self._methods_at > _METHODS_TTL:
                self._methods = None
                rows = self._retry(lambda: self.driver.rpc("methods.list", {}, timeout=PATIENCE)).get("methods")
                if not isinstance(rows, list):
                    raise PhoneError("bad_reply", "The phone's method list is not a list.")
                self._methods = {
                    row["name"]: row for row in rows if isinstance(row, dict) and isinstance(row.get("name"), str)
                }
                self._methods_at = time.monotonic()
            return self._methods

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = PATIENCE) -> dict[str, Any]:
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

    def check_action(self, method: str, params: dict[str, Any]) -> None:
        """Refuse what the settings do not allow or this phone does not offer, before anything is sent."""
        permission = ACTION_METHODS.get(method)
        if permission is None:
            raise PhoneError("refused", f"{method} is not one of the methods this server uses.")
        self._permissions.require(permission)
        self._require(method, params, action=True)

    def act(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = PATIENCE) -> dict[str, Any]:
        """Send a method that changes the phone or reads a secret. A change is sent once and never repeated."""
        params = {k: v for k, v in (params or {}).items() if v is not None}
        self.check_action(method, params)
        permission = ACTION_METHODS[method]
        may_force = permission == DESTROY or method in FORCED_CHANGES
        if may_force and self.methods()[method].get("force", "never") != "never":
            params["force"] = True
        if permission not in (CHANGE, DESTROY):
            return self._retry(lambda: self.driver.rpc(method, params, timeout=timeout))
        return self._once(lambda: self.driver.rpc(method, params, timeout=timeout))

    def push(self, source: Path, guest_path: str) -> int:
        self._permissions.require(CHANGE)
        self.ping()
        return self._once(lambda: self.driver.push(source, guest_path))

    def network(self, mode: str | None = None) -> dict[str, Any]:
        """The running phone's network, after switching it to `mode` if one is given."""
        if mode is None:
            return self._retry(lambda: self.driver.network(None))
        self._permissions.require(CHANGE)
        return self._once(lambda: self.driver.network(mode))

    def _once(self, action: Callable[[], T]) -> T:
        with self._lock:
            self._changes += 1
            self._picture = None
        try:
            return action()
        except PhoneError as error:
            if error.code not in _UNCERTAIN:
                raise
            message = error.message if error.code == "timeout" else "The phone did not confirm the action."
            raise outcome_unknown(message, error.code) from None

    def _require(self, method: str, params: dict[str, Any], *, action: bool = False) -> None:
        try:
            row = self.methods().get(method) or self.methods(refresh=True).get(method)
        except PhoneError as error:
            if action or error.code not in {"connection_dropped", "reply_too_large", "not_supported"}:
                raise
            # The list is by far the largest reply. When only it cannot be read, let the phone answer the
            # call itself: it names an unknown method, and that becomes the same not_supported error.
            return
        if row is None:
            raise not_supported(method)
        forced = row.get("force", "never") != "never"
        if forced and ACTION_METHODS.get(method) != DESTROY and method not in FORCED_CHANGES:
            raise PhoneError(
                "refused", f"This phone says {method} needs confirmation, so this server does not send it."
            )
        declared = row.get("params")
        if isinstance(declared, list):
            names = {p.get("name") for p in declared if isinstance(p, dict)}
            for name in params:
                if name not in names:
                    raise not_supported(f"{method} parameter {name}")

    def _retry(self, action: Callable[[], T]) -> T:
        """Only for requests that read. One that changes the phone goes through `_once`."""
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
