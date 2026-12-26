"""The audit log: one line before each action is sent to a phone, and one with its outcome.

It never holds typed text, element labels, tap positions, URLs beyond the site, or phone-made messages, because
each of those can give away what was typed or a secret. Callers pass only fields that are safe to keep.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import PhoneError
from .redact import redact

log = logging.getLogger("vphone_mcp")


class AuditLog:
    def __init__(self, path: Path, session_id: str) -> None:
        self.path = path
        self._session = session_id
        self._lock = threading.Lock()

    def refused(self, tool: str, tier: str, machine: str, code: str, **target: Any) -> None:
        self._write({"event": "refused", **self._head(tool, tier, machine, target), "outcome": code})

    @contextmanager
    def action(self, tool: str, tier: str, machine: str, **target: Any) -> Iterator[dict[str, str]]:
        """Nothing inside runs unless the attempt could be written down first.

        The caller may set another `outcome` than done, for something that still goes on.
        """
        result: dict[str, str] = {}
        entry = {"id": secrets.token_hex(6), **self._head(tool, tier, machine, target)}
        self._write({"event": "attempt", **entry})
        try:
            yield result
        except BaseException as error:
            outcome = error.code if isinstance(error, PhoneError) else "internal"
            try:
                self._write({"event": "result", **entry, "outcome": outcome})
            except PhoneError:
                log.error("could not write the outcome of audit entry %s", entry["id"])
            raise
        try:
            self._write({"event": "result", **entry, "outcome": result.get("outcome", "done")})
        except PhoneError:
            raise PhoneError(
                "audit_failed", "The action was carried out, but its outcome could not be written to the audit log."
            ) from None

    @staticmethod
    def _head(tool: str, tier: str, machine: str, target: dict[str, Any]) -> dict[str, Any]:
        return {"machine": machine, "tool": tool, "tier": tier, "target": redact(target)}

    def _write(self, entry: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        line = json.dumps({"time": now, "session": self._session, **entry}, ensure_ascii=False) + "\n"
        try:
            with self._lock:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8", newline="\n") as stream:
                    stream.write(line)
        except OSError:
            raise PhoneError(
                "audit_failed",
                "The audit log cannot be written, so nothing was done.",
                hint="The user must make the sessions folder writable again.",
            ) from None
