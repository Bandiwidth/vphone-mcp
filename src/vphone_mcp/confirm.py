"""One-time tokens that tie a destructive call to the preview shown just before it."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from .errors import PhoneError

LIFETIME = 300
_MAX_PENDING = 32


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


class Confirmations:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: OrderedDict[str, tuple[tuple[str, ...], Any, float]] = OrderedDict()

    def issue(self, action: tuple[str, ...], state: Any) -> str:
        """`action` names the tool, machine and target. `state` is what the preview showed."""
        token = secrets.token_urlsafe(18)
        with self._lock:
            self._pending[_digest(token)] = (action, state, self._clock() + LIFETIME)
            while len(self._pending) > _MAX_PENDING:
                self._pending.popitem(last=False)
        return token

    def redeem(self, token: str, action: tuple[str, ...]) -> Any:
        """The previewed state. The token is used up by any attempt, also one for another action."""
        with self._lock:
            entry = self._pending.pop(_digest(token), None)
        # One answer for every reason, so a failed guess teaches nothing.
        if entry is None or entry[0] != action or self._clock() > entry[2]:
            raise PhoneError(
                "confirmation_invalid",
                "The confirmation token is wrong, used, expired or meant for another action. Nothing was changed.",
                hint="Call again without a token for a new preview, and show it to the user.",
            )
        return entry[1]
