"""What is known about one app in one session: audits, findings and coverage.

A file that only grows, `<session>/<machine>/audits/app-<bundle ID>.jsonl`. The last row about a thing counts.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from ..locks import locked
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


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Ledger:
    def __init__(self, session: Session, machine: str, bundle_id: str) -> None:
        self.session, self.machine, self.bundle_id = session, machine, bundle_id
        self.app: dict[str, Any] = {}
        self.audits: list[dict[str, Any]] = []
        self.traffic: list[dict[str, Any]] = []
        self.servers: list[dict[str, Any]] = []
        self.weaknesses: list[dict[str, Any]] = []
        self.findings: dict[str, dict[str, Any]] = {}
        self.coverage: dict[str, dict[str, Any]] = {}
        self.damaged = 0
        self._name = f"{machine}/audits/app-{bundle_id}.jsonl"
        self.load()

    @property
    def exists(self) -> bool:
        return bool(self.app or self.audits or self.traffic or self.findings or self.coverage)

    def load(self) -> None:
        self.app, self.audits, self.traffic, self.findings, self.coverage = {}, [], [], {}, {}
        self.servers, self.weaknesses = [], []
        self.damaged = 0
        if not (self.session.folder / self._name).exists():
            return
        rows, self.damaged = read_rows(self.session.inside(self._name))
        for row in rows:
            kind = row.get("type")
            if kind == "app":
                self.app = row
            elif kind == "audit" and isinstance(row.get("observations"), list):
                self.audits.append(row)
            elif kind == "traffic" and _is_traffic(row):
                self.traffic.append(row)
            elif kind in ("servers", "weaknesses") and _is_online(row, "servers" if kind == "servers" else "libraries"):
                getattr(self, kind).append(row)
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
        with locked(folder / ".lock", "Another server is writing to this audit."):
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
        audits = (*self.audits, *self.traffic, *self.servers, *self.weaknesses)
        return {row["id"]: row for audit in audits for row in audit["observations"] if _is_observation(row)}

    def _last(self) -> list[dict[str, Any]]:
        """The last one of each kind. None replaces another kind."""
        return [*self.audits[-1:], *self.traffic[-1:], *self.servers[-1:], *self.weaknesses[-1:]]

    def newest(self) -> dict[str, dict[str, Any]]:
        return {row["id"]: row for audit in self._last() for row in audit["observations"] if _is_observation(row)}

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
        checked = {control for audit in self._last() for control in audit.get("controls_checked", [])}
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


def _is_traffic(row: dict[str, Any]) -> bool:
    texts = ("blocked", "not_checked", "documents", "controls_checked")
    tables = ("hosts", "endpoints", "graphql")
    return (
        isinstance(row.get("observations"), list)
        and all(isinstance(row.get(name), list) for name in (*texts, *tables))
        and all(isinstance(item, str) for name in texts for item in row[name])
        and all(isinstance(item, dict) for name in tables for item in row[name])
    )


def _is_online(row: dict[str, Any], table: str) -> bool:
    texts = ("not_checked", "controls_checked")
    return (
        isinstance(row.get("observations"), list)
        and all(isinstance(row.get(name), list) for name in (*texts, table))
        and all(isinstance(item, str) for name in texts for item in row[name])
        and all(isinstance(item, dict) for item in row[table])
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
