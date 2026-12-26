"""A lock on a file, for what several servers may write."""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import PhoneError

_LOCK_SECONDS = 10


@contextmanager
def locked(path: Path, busy: str) -> Iterator[None]:
    """Keeps other threads and other servers with the same sessions folder out. `busy` says who is in the way."""
    # Both kinds of lock belong to this opening of the file, so they keep other threads out too.
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "r+b") as stream:
        if os.name == "nt":
            import msvcrt

            def attempt() -> None:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)

            def release() -> None:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            def attempt() -> None:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)

            def release() -> None:
                fcntl.flock(stream, fcntl.LOCK_UN)

        deadline = time.monotonic() + _LOCK_SECONDS
        while True:
            try:
                attempt()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise PhoneError("busy", busy, retryable=True) from None
                time.sleep(0.05)
        try:
            yield
        finally:
            release()
