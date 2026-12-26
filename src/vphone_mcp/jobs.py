"""Programs that work on a machine, each with a folder of its own: `<sessions>/jobs/<id>/`.

A creation takes long and may outlive this server, so what is needed to find it again is kept on disk. A job is
recognized by its process number together with its start time.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import PhoneError
from .redact import redact_text
from .system import System

log = logging.getLogger("vphone_mcp")

CREATE = "create"
START = "start"
STOP = "stop"

_RECORD = "job.json"
_OUTPUT = "output.log"
_CANCELLED = "cancelled"
_MAX_LOG_BYTES = 4 << 20
_TAIL_LINES = 20
_MAX_LINE = 400
_CONTROL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]")


@dataclass
class Job:
    id: str
    machine: str
    kind: str
    created: float
    folder: Path
    pid: int | None = None
    identity: str | None = None
    ended: float | None = None
    exit_code: int | None = None
    process: subprocess.Popen[bytes] | None = field(default=None, repr=False)

    @property
    def output(self) -> Path:
        return self.folder / _OUTPUT

    @property
    def cancelled(self) -> bool:
        # A file of its own: another server may be watching the same job, and its record would overwrite this.
        return (self.folder / _CANCELLED).exists()

    @property
    def is_running(self) -> bool:
        """As of the last look. `Jobs` looks before it hands out a job."""
        return self.ended is None

    def record(self) -> dict[str, Any]:
        names = ("id", "machine", "kind", "created", "pid", "identity", "ended", "exit_code")
        return {name: getattr(self, name) for name in names}


def read_log(path: Path) -> list[str]:
    """The last lines of a log, without colors and other control characters."""
    try:
        with path.open("rb") as stream:
            size = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, size - _MAX_LOG_BYTES))
            raw = stream.read(_MAX_LOG_BYTES)
    except OSError:
        return []
    text = raw.decode("utf-8", "replace").replace("\ufeff", "").replace("\r\n", "\n").replace("\r", "\n")
    return [line for line in (_CONTROL.sub("", line).rstrip() for line in text.split("\n")) if line]


def tail(lines: list[str]) -> list[str]:
    return redact_text("\n".join(line[:_MAX_LINE] for line in lines[-_TAIL_LINES:])).split("\n") if lines else []


class Jobs:
    def __init__(self, folder: Path, system: System) -> None:
        self.folder = folder
        self._system = system
        self._lock = threading.RLock()
        # Jobs of this server, with their processes. Others are read from disk.
        self._own: dict[str, Job] = {}

    def start(self, machine: str, kind: str, command: Callable[[Path], Sequence[str]]) -> Job:
        """Start a program for a machine, unless another one is still at work. `command` gets the job's folder."""
        with self._lock:
            self._require_idle(machine, kind)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            identifier = f"{stamp}-{secrets.token_hex(3)}"
            job = Job(identifier, machine, kind, time.time(), self.folder / identifier)
            try:
                self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                job.folder.mkdir(mode=0o700)
                self._save(job)
                job.process = self._system.spawn(command(job.folder), job.output)
            except OSError as error:
                job.ended = time.time()
                self._try_save(job)
                raise PhoneError("command_not_started", f"The program could not be started: {error.strerror}") from None
            job.pid = job.process.pid
            job.identity = self._system.identity(job.pid)
            self._own[job.id] = job
            self._try_save(job)
            return job

    def wait(self, job: Job, seconds: float) -> bool:
        """Whether the job ended within this time. It is never ended for taking too long."""
        deadline = time.monotonic() + seconds
        while True:
            self._look(job)
            remaining = deadline - time.monotonic()
            if not job.is_running or remaining <= 0:
                return not job.is_running
            time.sleep(min(0.1, remaining))

    def latest(self, machine: str) -> Job | None:
        return next((job for job in self._all() if job.machine == machine), None)

    def running_creation(self, machine: str) -> Job | None:
        return next((j for j in self._all() if (j.machine, j.kind) == (machine, CREATE) and j.is_running), None)

    def mark_cancelled(self, job: Job) -> None:
        try:
            (job.folder / _CANCELLED).touch()
        except OSError as error:
            raise PhoneError("save_failed", f"The cancel could not be noted: {error.strerror}") from None

    # MARK: Records

    def _require_idle(self, machine: str, kind: str) -> None:
        for job in self._all():
            if not job.is_running:
                continue
            if job.machine == machine and not (job.kind == START and kind == STOP):
                raise PhoneError(
                    "busy",
                    f"{machine} is still busy with: {job.kind}.",
                    hint="Follow it with task_status. creation_cancel can end a creation.",
                )
            if job.kind == kind == CREATE:
                raise PhoneError(
                    "busy",
                    "Another phone is being created. This server creates one at a time.",
                    hint="Wait until it is done.",
                )

    def _all(self) -> list[Job]:
        """Every known job, newest first."""
        with self._lock:
            try:
                names = sorted((p.name for p in self.folder.iterdir()), reverse=True)
            except OSError:
                names = []
            jobs = []
            for name in names:
                job = self._own.get(name) or self._load(name)
                if job is not None:
                    self._look(job)
                    jobs.append(job)
            return jobs

    def _load(self, name: str) -> Job | None:
        folder = self.folder / name
        try:
            value = json.loads((folder / _RECORD).read_text(encoding="utf-8"))
            job = Job(folder=folder, **value)
            well_formed = (
                job.id == name
                and isinstance(job.machine, str)
                and isinstance(job.kind, str)
                and isinstance(job.created, (int, float))
                and (job.pid is None or type(job.pid) is int)
            )
        except (OSError, ValueError, TypeError):
            return None
        return job if well_formed else None

    def _look(self, job: Job) -> None:
        with self._lock:
            if not job.is_running:
                return
            if job.process is not None:
                code = job.process.poll()
                if code is None:
                    return
                job.exit_code = code
            elif job.pid and job.identity and self._system.identity(job.pid) == job.identity:
                return
            job.ended = time.time()
            self._try_save(job)

    def _save(self, job: Job) -> None:
        fresh = job.folder / f"{_RECORD}.new"
        fresh.write_text(json.dumps(job.record()), encoding="utf-8")
        os.replace(fresh, job.folder / _RECORD)

    def _try_save(self, job: Job) -> None:
        try:
            self._save(job)
        except OSError:
            log.error("could not write the record of job %s", job.id)
