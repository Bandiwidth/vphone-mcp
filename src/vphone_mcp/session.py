"""Evidence on disk: `<root>/<session>/<machine>/<kind>/<file>`, with an index of what came from where.

Files here are raw and may hold secrets. Only redacted text derived from them goes to the model.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import PINNED_VPHONE_VERSION, PINNED_WINDOWS_VPHONED_VERSION, __version__
from .errors import PhoneError

FORMAT = "vphone-mcp-session/1"
KINDS = frozenset({"screenshots", "files", "logs", "secrets"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return clean[-80:].lstrip("._") or "file"


class Session:
    def __init__(self, root: Path) -> None:
        self.root = root
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.id = f"{stamp}-{secrets.token_hex(3)}"
        self.folder = root / self.id
        self._lock = threading.Lock()
        self._count = 0

    def new_file(self, machine: str, kind: str, name: str) -> Path:
        """Reserve a fresh path inside this session. Never returns a path that exists."""
        if kind not in KINDS:
            raise PhoneError("internal", f"Unknown artifact kind {kind!r}.")
        with self._lock:
            self._start()
            self._count += 1
            number = self._count
        folder = self.folder / machine / kind
        for part in (self.folder / machine, folder):
            part.mkdir(mode=0o700, exist_ok=True)
        path = folder / f"{number:04d}-{_safe_name(name)}"
        if not path.resolve().is_relative_to(self.folder.resolve()) or path.exists() or path.is_symlink():
            raise PhoneError("internal", "Refused to write outside this session's folder.")
        return path.resolve()

    def record(self, path: Path, *, machine: str, tool: str, source: str, secret: bool = False) -> dict[str, Any]:
        """Lock the file down, index it, and return the reference tools hand to the model.

        A secret gets no hash and no size: both help to guess a short one.
        """
        path.chmod(0o600)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
        entry = {
            "time": _now(),
            "machine": machine,
            "tool": tool,
            "source": source,
            "file": path.relative_to(self.folder.resolve()).as_posix(),
        }
        if not secret:
            entry |= {"size": path.stat().st_size, "sha256": digest.hexdigest()}
        with self._lock:
            self._append("artifacts.jsonl", entry)
        return {"path": str(path), **{k: entry[k] for k in ("size", "sha256") if k in entry}}

    def _start(self) -> None:
        if self.folder.exists():
            return
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.folder.mkdir(mode=0o700)
        self._append(
            "session.json",
            {
                "format": FORMAT,
                "id": self.id,
                "created": _now(),
                "server_version": __version__,
                "pinned_vphone_version": PINNED_VPHONE_VERSION,
                "pinned_windows_vphoned_version": PINNED_WINDOWS_VPHONED_VERSION,
            },
        )

    def _append(self, name: str, entry: dict[str, Any]) -> None:
        descriptor = os.open(self.folder / name, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False) + "\n")
