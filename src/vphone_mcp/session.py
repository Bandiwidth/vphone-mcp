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
KINDS = frozenset({"screenshots", "files", "logs", "secrets", "audits", "reports", "traffic", "navigation"})
_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return clean[-80:].lstrip("._") or "file"


def read_rows(path: Path) -> tuple[list[dict[str, Any]], int]:
    """The rows of a JSON lines file, and how many lines are damaged."""
    rows, damaged = [], 0
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                row = None
            if isinstance(row, dict):
                rows.append(row)
            elif line.strip():
                damaged += 1
    return rows, damaged


class Session:
    def __init__(self, root: Path) -> None:
        self.root = root
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.id = f"{stamp}-{secrets.token_hex(3)}"
        self.folder = root / self.id
        self._lock = threading.Lock()
        self._count = 0

    @classmethod
    def open(cls, root: Path, session_id: str) -> Session:
        """A session from an earlier run of this server, to go on with its audits."""
        missing = PhoneError("session_not_found", "There is no such session.", hint="audits_list shows them.")
        if not _ID.fullmatch(session_id):
            raise missing
        session = cls(root)
        session.id, session.folder = session_id, root / session_id
        if not session.folder.is_dir():
            raise missing
        if session.folder.resolve() != root.resolve() / session_id:
            raise PhoneError("unsafe_session", "The session's folder is a link to another place.")
        if session.header().get("format") != FORMAT:
            raise PhoneError("unknown_format", "This session was not made by a version this server understands.")
        numbers = [int(name[1]) for p in session.folder.glob("*/*/*") if (name := re.match(r"(\d{4,9})-", p.name))]
        session._count = max(numbers, default=0)
        return session

    def header(self) -> dict[str, Any]:
        try:
            value = json.loads(self.inside("session.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, PhoneError):
            return {}
        return value if isinstance(value, dict) else {}

    def artifacts(self, machine: str) -> list[dict[str, Any]]:
        """What the index says about one machine's files, oldest first."""
        if not (self.folder / "artifacts.jsonl").exists():
            return []
        return [
            row
            for row in read_rows(self.inside("artifacts.jsonl"))[0]
            if row.get("machine") == machine and all(isinstance(row.get(k), str) for k in ("file", "source", "tool"))
        ]

    def locate(self, row: dict[str, Any]) -> Path:
        """The saved file behind a row of the index, if it is still the same file."""
        path = self.inside(row["file"])
        if row["file"].split("/")[0] != row["machine"] or not path.is_file():
            raise PhoneError("evidence_missing", f"The saved file {row['file']} is gone or not where it belongs.")
        if "sha256" in row:
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(block)
            if digest.hexdigest() != row["sha256"]:
                raise PhoneError("evidence_changed", f"The saved file {row['file']} was changed after it was saved.")
        return path

    def inside(self, name: str) -> Path:
        """A path in this session's folder, refused if a link on the way leads anywhere else."""
        folder = self.folder.resolve()
        path = (folder / name).resolve()
        if path != folder / name or not path.is_relative_to(folder):
            raise PhoneError("unsafe_session", "The session holds a link or a path that leads elsewhere.")
        return path

    def kind_folder(self, machine: str, kind: str) -> Path:
        with self._lock:
            self._start()
        for name in (machine, f"{machine}/{kind}"):
            (self.folder / name).mkdir(mode=0o700, exist_ok=True)
        return self.inside(f"{machine}/{kind}")

    def new_file(self, machine: str, kind: str, name: str) -> Path:
        """Reserve a fresh path inside this session. Never returns a path that exists."""
        if kind not in KINDS:
            raise PhoneError("internal", f"Unknown artifact kind {kind!r}.")
        folder = self.kind_folder(machine, kind)
        with self._lock:
            self._count += 1
            number = self._count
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
