"""What is known about one app in one session: audits, findings and coverage.

A file that only grows, `<session>/<machine>/audits/app-<bundle ID>.jsonl`. The last row about a thing counts.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..errors import PhoneError
from ..redact import redact
from ..session import Session, read_rows
from .rules import CONTROLS, RULES, SEVERITIES

STATUSES = ("hypothesis", "confirmed", "fixed", "retracted")
COVERAGE = ("no_issue_found", "not_applicable", "not_tested", "open")
TEXT_FIELDS = (
    "title",
    "summary",
    "details",
    "impact",
    "affected",
    "fix",
    "workaround",
    "cwe",
    "cvss_vector",
    "earlier_id",
)
# What a reader of the report needs before a finding is complete.
NEEDED = ("title", "severity", "masvs", "details", "impact", "affected", "steps", "fix", "evidence")
_LOCK_SECONDS = 10
_thread_lock = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Keeps other threads and other servers with the same sessions folder out."""
    with _thread_lock, os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "r+b") as stream:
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
                    raise PhoneError("busy", "Another server is writing to this audit.", retryable=True) from None
                time.sleep(0.05)
        try:
            yield
        finally:
            release()


class Ledger:
    def __init__(self, session: Session, machine: str, bundle_id: str) -> None:
        self.session, self.machine, self.bundle_id = session, machine, bundle_id
        self.app: dict[str, Any] = {}
        self.audits: list[dict[str, Any]] = []
        self.findings: dict[str, dict[str, Any]] = {}
        self.coverage: dict[str, dict[str, Any]] = {}
        self.damaged = 0
        self._name = f"{machine}/audits/app-{bundle_id}.jsonl"
        self.load()

    @property
    def exists(self) -> bool:
        return bool(self.app or self.audits or self.findings or self.coverage)

    def load(self) -> None:
        self.app, self.audits, self.findings, self.coverage, self.damaged = {}, [], {}, {}, 0
        if not (self.session.folder / self._name).exists():
            return
        rows, self.damaged = read_rows(self.session.inside(self._name))
        for row in rows:
            kind = row.get("type")
            if kind == "app":
                self.app = row
            elif kind == "audit" and isinstance(row.get("observations"), list):
                self.audits.append(row)
            elif kind == "finding" and _is_finding(row):
                self.findings[row["id"]] = row
            elif kind == "coverage" and row.get("control") in CONTROLS and row.get("status") in COVERAGE:
                self.coverage[row["control"]] = row
            else:
                self.damaged += 1

    @contextmanager
    def writing(self) -> Iterator[None]:
        """Loads the newest state and holds the lock, so that two writers cannot use one finding number."""
        folder = self.session.kind_folder(self.machine, "audits")
        with _locked(folder / ".lock"):
            self.load()
            yield

    def append(self, kind: str, row: dict[str, Any]) -> dict[str, Any]:
        """Only inside `writing`."""
        row = {"type": kind, "time": now(), **redact(row)}
        line = json.dumps(row, ensure_ascii=False)
        path = self.session.inside(self._name)
        with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600), "a+b") as stream:
            # A row that was cut off by a crash must not swallow this one.
            if stream.seek(0, os.SEEK_END):
                stream.seek(-1, os.SEEK_END)
                if stream.read(1) != b"\n":
                    line = "\n" + line
            stream.write(line.encode("utf-8", "replace") + b"\n")
        return row

    def next_id(self) -> str:
        return f"F-{max((int(name[2:]) for name in self.findings), default=0) + 1:03d}"

    def observations(self) -> dict[str, dict[str, Any]]:
        """All leads of all audits, each as last seen."""
        return {row["id"]: row for audit in self.audits for row in audit["observations"] if _is_observation(row)}

    def newest(self) -> dict[str, dict[str, Any]]:
        rows = self.audits[-1]["observations"] if self.audits else []
        return {row["id"]: row for row in rows if _is_observation(row)}

    def unrecorded(self) -> list[dict[str, Any]]:
        used = {name for finding in self.findings.values() for name in leads_of(finding)}
        return [row for name, row in self.newest().items() if name not in used]

    def controls(self) -> list[dict[str, Any]]:
        """Each MASVS control. An audit without hits never closes one."""
        found: dict[str, list[str]] = {}
        for finding in self.findings.values():
            if finding["status"] in ("hypothesis", "confirmed") and finding.get("masvs"):
                found.setdefault(finding["masvs"], []).append(finding["id"])
        leads: dict[str, int] = {}
        for row in self.unrecorded():
            leads[row["masvs"]] = leads.get(row["masvs"], 0) + 1
        checked = set(self.audits[-1].get("controls_checked", [])) if self.audits else set()
        rows = []
        for control, title in CONTROLS.items():
            said = self.coverage.get(control, {})
            state = "has_findings" if control in found else said.get("status", "open")
            row: dict[str, Any] = {"control": control, "title": title, "state": state}
            if control in found:
                row["findings"] = found[control]
            if control in leads:
                row["leads"] = leads[control]
            if said.get("note"):
                row["note"] = said["note"]
            row["automatic_checks"] = control in checked
            rows.append(row)
        return rows


def _is_finding(row: dict[str, Any]) -> bool:
    texts = [row.get(name) for name in (*TEXT_FIELDS, "severity", "masvs")]
    return (
        bool(re.fullmatch(r"F-\d{3,6}", str(row.get("id"))))
        and row.get("status") in STATUSES
        and row.get("severity") in (None, *SEVERITIES)
        and row.get("masvs") in (None, *CONTROLS)
        and all(value is None or isinstance(value, str) for value in texts)
        and all(isinstance(row.get(name, []), list) for name in ("steps", "evidence"))
        and all(isinstance(item, dict) for item in row.get("evidence", []))
        and isinstance(row.get("cvss_score"), (int, float, type(None)))
    )


def _is_observation(row: Any) -> bool:
    return (
        isinstance(row, dict)
        and row.get("rule") in RULES
        and all(isinstance(row.get(name), str) for name in ("id", "file", "severity", "masvs", "title"))
        and row["severity"] in SEVERITIES
        and isinstance(row.get("places"), list)
        and all(isinstance(place, dict) for place in row["places"])
    )


def leads_of(finding: dict[str, Any]) -> set[str]:
    return {str(item.get("id")) for item in finding.get("evidence", []) if item.get("kind") == "lead"}


def missing_fields(finding: dict[str, Any]) -> list[str]:
    return [name for name in NEEDED if not finding.get(name)]


def compare(earlier: Ledger, later: Ledger) -> list[dict[str, Any]]:
    """What became of the findings of an earlier session. A finding that is not there again is not called fixed."""
    current = {name: f for name, f in later.findings.items() if f["status"] != "retracted"}
    before = {name: f for name, f in earlier.findings.items() if f["status"] in ("hypothesis", "confirmed", "fixed")}

    def same(old: dict[str, Any], new: dict[str, Any]) -> bool:
        title = str(old.get("title") or "").casefold()
        return bool(leads_of(old) & leads_of(new)) or bool(title) and title == str(new.get("title") or "").casefold()

    pairs: dict[str, str] = {}
    for name, finding in current.items():
        if finding.get("earlier_id") in before and finding["earlier_id"] not in pairs:
            pairs[finding["earlier_id"]] = name
    for old_name, old in before.items():
        if old_name not in pairs:
            free = (n for n, f in current.items() if n not in pairs.values() and not f.get("earlier_id"))
            match = next((n for n in free if same(old, current[n])), None)
            if match:
                pairs[old_name] = match

    rows = []
    for old_name, old in before.items():
        new = current.get(pairs.get(old_name, ""))
        if new is None:
            if old["status"] == "fixed":
                continue
            result = "Still there" if leads_of(old) & set(later.newest()) else "Not seen again"
        elif new["status"] == "fixed":
            result = "Fixed"
        elif new["status"] == "hypothesis":
            result = "Seen again, not confirmed"
        elif old["status"] == "fixed":
            result = "Back again"
        else:
            was, is_now = old.get("severity"), new.get("severity")
            change = SEVERITIES.index(is_now) - SEVERITIES.index(was) if was and is_now else 0
            result = "Less severe" if change > 0 else "More severe" if change < 0 else "Still there"
        rows.append(
            {
                "result": result,
                "title": (new or old).get("title"),
                "earlier": old_name,
                "now": new["id"] if new else None,
                "severity_before": old.get("severity"),
                "severity_now": new.get("severity") if new else None,
            }
        )
    for name, finding in current.items():
        if name not in pairs.values() and finding["status"] != "fixed":
            rows.append(
                {
                    "result": "New",
                    "title": finding.get("title"),
                    "earlier": None,
                    "now": name,
                    "severity_before": None,
                    "severity_now": finding.get("severity"),
                }
            )
    return rows
