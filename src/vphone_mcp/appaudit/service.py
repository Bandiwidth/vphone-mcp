"""The audit tools. Only `app_collect` talks to a phone; the others work with what the session already holds."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import secrets
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .. import __version__
from ..audit import AuditLog
from ..documents import read_document, read_plist
from ..errors import PhoneError
from ..guest_path import check_guest_path
from ..inbox import check_bundle_id
from ..permissions import KEYCHAIN_LIST
from ..phone import Phone
from ..redact import redact, redact_text
from ..session import Session
from ..tools import Tools, fit, page_rows
from . import checks, collect, database, package, program, report, stored, tokens
from .ledger import COVERAGE, STATUSES, TEXT_FIELDS, Ledger, compare, leads_of, missing_fields, now
from .rules import CONTROLS, MASVS_ATTRIBUTION, MASVS_LICENSE, MASVS_SOURCE, RULES, SEVERITIES

_MAX_PLACES = 10
_MAX_LEADS = 500
_MAX_LOG_LINES = 100_000
_MAX_FAILURES = 3
_REPLY = 24_000
_CHECKED = {
    "settings": ("MASVS-NETWORK-1", "MASVS-PLATFORM-1", "MASVS-PLATFORM-2", "MASVS-STORAGE-2", "MASVS-CODE-1"),
    "entitlements": ("MASVS-RESILIENCE-4", "MASVS-STORAGE-1", "MASVS-STORAGE-2"),
    "privacy_manifests": ("MASVS-PRIVACY-3",),
    "app_files": ("MASVS-STORAGE-1", "MASVS-CRYPTO-1", "MASVS-CRYPTO-2", "MASVS-AUTH-1"),
    "data_files": ("MASVS-STORAGE-1", "MASVS-AUTH-1"),
    "databases": ("MASVS-STORAGE-1",),
    "log_lines": ("MASVS-STORAGE-2",),
    "program": ("MASVS-STORAGE-1", "MASVS-CRYPTO-1", "MASVS-NETWORK-1", "MASVS-PLATFORM-2", "MASVS-RESILIENCE-1"),
    "package": ("MASVS-RESILIENCE-2", "MASVS-RESILIENCE-3", "MASVS-RESILIENCE-4"),
    "web_session_files": ("MASVS-STORAGE-1", "MASVS-AUTH-1"),
    "keychain_items": ("MASVS-STORAGE-1",),
}
_CVSS = re.compile(r"CVSS:(?:3\.[01]|4\.0)(?:/[A-Z]{1,3}:[A-Za-z]{1,5}){6,40}")

Row = dict[str, Any]


def _bad(message: str, hint: str | None = None) -> PhoneError:
    return PhoneError("invalid_value", message, hint=hint)


class Leads:
    """Hits of the checks, one lead for each rule and file."""

    def __init__(self) -> None:
        self.rows: dict[str, Row] = {}
        self.left_out = 0

    def add(self, hits: Iterable[checks.Hit], label: str, row: Row | None) -> None:
        for rule_id, place, quote in hits:
            rule = RULES[rule_id]
            # Stable across audits and new installs, and made only from names, never from a secret.
            key = "L-" + hashlib.sha256(f"{rule_id}\n{label}".encode("utf-8", "replace")).hexdigest()[:10]
            lead = self.rows.get(key)
            if lead is None:
                if len(self.rows) >= _MAX_LEADS:
                    self.left_out += 1
                    continue
                lead = self.rows[key] = {
                    "id": key,
                    "rule": rule_id,
                    "severity": rule.severity,
                    "masvs": rule.masvs,
                    "title": rule.title,
                    "file": label,
                    "count": 0,
                    "places": [],
                }
                if row:
                    lead["saved"] = {k: row[k] for k in ("file", "source", "sha256", "traffic") if k in row}
            lead["count"] += 1
            spot = {"place": place, "quote": quote}
            if spot not in lead["places"] and len(lead["places"]) < _MAX_PLACES:
                lead["places"].append(spot)


class Audits:
    def __init__(self, tools: Tools, audit: AuditLog | None = None) -> None:
        self.tools = tools
        self.machines = tools.machines
        self.audit = audit or AuditLog(tools.session.root / "audit.jsonl", tools.session.id)

    def session(self, machine: str, session_id: str | None) -> Session:
        self.machines.require_allowed(machine)
        current = self.tools.session
        return current if session_id in (None, current.id) else Session.open(current.root, session_id)

    def ledger(self, machine: str, bundle_id: str, session_id: str | None) -> Ledger:
        session = self.session(machine, session_id)
        ledger = Ledger(session, machine, check_bundle_id(bundle_id))
        if not ledger.exists:
            raise PhoneError(
                "nothing_collected",
                "This session knows nothing about that app.",
                hint="Call app_collect or traffic_audit first, or name an earlier session from audits_list.",
            )
        return ledger

    # MARK: Collect

    def app_collect(self, machine: str, bundle_id: str) -> Row:
        phone = self.machines.phone(machine)
        check_bundle_id(bundle_id)
        info = phone.call("apps.info", {"bundle_id": bundle_id})
        if info.get("bundle_id") != bundle_id:
            raise PhoneError("bad_reply", "The phone answered about another app.")
        bundle, data, notes = collect.app_folders(info)
        groups, group_notes = collect.shared_folders(info)
        notes += group_notes
        try:
            device = phone.call("device.info")
        except PhoneError as error:
            if error.code != "not_supported":
                raise
            device = {}
            notes.append("The phone does not tell its model and iOS version.")
        session = self.tools.session
        saved_info = session.new_file(machine, "audits", "app-info.json")
        saved_info.write_text(json.dumps(info, ensure_ascii=False, indent=1), encoding="utf-8", errors="replace")
        session.record(saved_info, machine=machine, tool="app_collect", source=f"apps.info {bundle_id}")

        stores = [path for path in (data, *(row["path"] for row in groups)) if path]
        walker = collect.Walker(phone, [*([bundle] if bundle else []), *stores])
        names: list[str] = []
        if bundle:
            walker.program = collect.program_path(walker, bundle, info)
            names, name_notes = collect.names_inside(walker, bundle)
            notes += name_notes
        paths, more_notes = collect.candidates(walker, bundle, stores)
        skipped: list[dict[str, str]] = []
        saved: list[Row] = []
        failures = 0
        for path, _size in collect.chosen(walker, paths, skipped):
            limit = collect.limit_of(walker, path)
            wanted = [path]
            # Newest changes of a database can still be in this file next to it.
            if collect.is_database(path) and isinstance(walker.file_size(path + "-wal"), int):
                wanted.append(path + "-wal")
            for name in wanted:
                try:
                    _, artifact = self.tools._pull(phone, name, limit, "app_collect")
                except PhoneError as error:
                    # The phone gives a code when only this file is the problem. Anything else can hit every file.
                    only_this = error.code.startswith("phone_") and error.code not in ("phone_error", "phone_timeout")
                    if not only_this and error.code != "file_too_large":
                        failures += 1
                        if failures >= _MAX_FAILURES:
                            raise
                    skipped.append({"path": name, "reason": error.code})
                else:
                    failures = 0
                    saved.append({"path": name, "size": artifact["size"]})

        top = walker.entries(bundle) if bundle else None
        app = {
            "bundle_id": bundle_id,
            "name": str(info.get("name") or bundle_id),
            "version": str(info.get("version") or ""),
            "bundle_path": bundle,
            "data_path": data,
            "program_path": walker.program,
            "encrypted": info.get("encrypted") if isinstance(info.get("encrypted"), bool) else None,
            "shared_folders": groups,
            "names": names,
            "keychain": self._keychain(phone, info, notes),
            "runs_in": "vphone-windows" if machine in self.machines.windows else "vphone",
            "phone": {k: device[k] for k in ("model", "ios_version", "ios_build", "jailbreak") if k in device},
            "privacy_manifest": None if top is None else "PrivacyInfo.xcprivacy" in top,
            "saved_files": len(saved),
            "skipped_files": len(skipped),
            "notes": notes + more_notes,
        }
        ledger = Ledger(session, machine, bundle_id)
        with ledger.writing():
            app = ledger.append("app", app)
        clean = redact(saved)
        kept = fit(clean, _REPLY)
        return {
            "machine": machine,
            "bundle_id": bundle_id,
            "session": session.id,
            "app": {k: app[k] for k in ("name", "version", "bundle_path", "data_path", "program_path")},
            "shared_folders": app["shared_folders"],
            "saved_files": len(saved),
            "saved_bytes": sum(row["size"] for row in saved),
            "files": kept,
            "omitted_from_reply": len(clean) - len(kept),
            "skipped": fit(redact(skipped), 8000),
            "skipped_files": len(skipped),
            "notes": app["notes"],
            "next": "app_audit checks these files. To include log lines, use the app and logs_capture before that.",
        }

    def _keychain(self, phone: Phone, info: Row, notes: list[str]) -> list[Row] | None:
        """The lock classes of the app's keychain items, only if the user allows the list. Never a name or a value."""
        if not self.machines.permissions.allows(KEYCHAIN_LIST):
            return None
        groups = stored.own_groups(info.get("entitlements"))
        if not groups:
            notes.append("The phone does not tell the app's keychain groups, so its items are not known.")
            return None
        try:
            with self.audit.action("app_collect", "secret", phone.name, bundle_id=info["bundle_id"]):
                result = phone.act("keychain.list", timeout=120)
        except PhoneError as error:
            if error.code == "audit_failed":
                raise
            notes.append(f"Keychain items: {error.message}")
            return None
        return stored.keychain_rows(page_rows(result, "items"), groups)

    # MARK: Audit

    def app_audit(self, machine: str, bundle_id: str, session_id: str | None) -> Row:
        ledger = self.ledger(machine, bundle_id, session_id)
        session, app = ledger.session, ledger.app
        if not app:
            raise PhoneError("nothing_collected", "The app's files are not saved yet.", hint="Call app_collect first.")
        newest: dict[str, Row] = {row["source"]: row for row in session.artifacts(machine)}
        leads, problems = Leads(), []
        counts = dict.fromkeys(_CHECKED, 0)
        libraries: dict[tuple[str, ...], Row] = {}
        manifests: list[Row] = []
        databases: list[Row] = []
        process = posixpath.basename(str(app.get("bundle_path") or "")).removesuffix(".app")

        def add_library(row: Row | None) -> None:
            if row and len(libraries) < 1000:
                libraries.setdefault((row["name"], row["version"], row["kind"]), row)

        def look(label: str, action: Callable[[], None]) -> None:
            try:
                action()
            except PhoneError as error:
                problems.append(f"{redact_text(label)}: {error.message}")

        def entitlements() -> None:
            row = newest.get(f"apps.info {bundle_id}")
            kind, info = read_document(session.locate(row).read_bytes()) if row else ("", None)
            values = info.get("entitlements") if kind == "json" and isinstance(info, dict) else None
            if isinstance(values, dict) and values:
                counts["entitlements"] += 1
                leads.add(checks.check_entitlements(values), "entitlements", row)

        look("entitlements", entitlements)
        about: dict[str, Row] = {}
        if app.get("names"):
            counts["package"] += 1
            leads.add(package.check_names(map(str, app["names"])), "package", None)
        if isinstance(app.get("keychain"), list):
            rows_of_keychain = [row for row in app["keychain"] if isinstance(row, dict)]
            counts["keychain_items"] = sum(n for row in rows_of_keychain if isinstance(n := row.get("items"), int))
            leads.add(stored.check_keychain(rows_of_keychain), "keychain", None)

        for source, label, in_app in _files_of(app, newest):
            row = newest[source]

            def check(row: Row = row, source: str = source, label: str = label, in_app: bool = in_app) -> None:
                nonlocal process
                path = session.locate(row)
                size = path.stat().st_size
                if not in_app and _is_sqlite(path):
                    databases.append(self._check_database(session, newest, row, label, leads))
                    counts["databases"] += 1
                    return
                if source == app.get("program_path"):
                    about["program"], hits = program.check(path)
                    counts["program"] += 1
                    leads.add(hits, label, row)
                    leads.add(package.check_loaded(about["program"]["libraries_loaded"]), label, row)
                    return
                if size > collect.MAX_FILE_BYTES:
                    raise PhoneError("file_too_large", "too large for the checks")
                data = path.read_bytes()
                inside = label.partition("/")[2]
                if in_app and label.endswith(".xcprivacy"):
                    manifest = read_plist(data)
                    if not isinstance(manifest, dict):
                        raise PhoneError("damaged", "is not a readable privacy manifest")
                    counts["privacy_manifests"] += 1
                    manifests.append({"file": label, **redact(checks.privacy_facts(manifest))})
                    leads.add(checks.check_privacy(manifest), label, row)
                    return
                if in_app and inside == package.PROFILE:
                    profile = package.read_profile(data)
                    about["profile"] = package.profile_facts(profile)
                    counts["package"] += 1
                    leads.add(package.check_profile(profile), label, row)
                    return
                if not in_app and data[:4] == b"cook":
                    counts["web_session_files"] += 1
                    leads.add(stored.check_cookies(stored.read_cookies(data)), label, row)
                    return
                kind, value = read_document(data)
                if in_app and posixpath.basename(inside) == "Info.plist":
                    if kind != "plist" or not isinstance(value, dict):
                        raise PhoneError("damaged", "is not a readable property list")
                    if inside.startswith("Frameworks/"):
                        add_library(checks.framework(value))
                        return
                    if inside == "Info.plist":
                        process = str(value.get("CFBundleExecutable") or process)
                    counts["settings"] += 1
                    leads.add(checks.check_settings(value), label, row)
                    leads.add(package.check_asked_schemes(value), label, row)
                if in_app and posixpath.basename(inside) == "Podfile.lock" and kind == "text":
                    for pod in checks.pods(value):
                        add_library(pod)
                    return
                if in_app and posixpath.basename(inside) == "package.json" and isinstance(value, dict):
                    for wanted in checks.npm_packages(value):
                        add_library(wanted)
                if kind == "binary":
                    return
                counts["app_files" if in_app else "data_files"] += 1
                if kind == "text":
                    script = label.casefold().endswith((".js", ".jsbundle", ".html"))
                    leads.add(checks.check_text(value, in_app=in_app, script=script), label, row)
                else:
                    leads.add(checks.check_values(value, in_app=in_app), label, row)
                    for outer, inner in stored.unpack(value):
                        found = checks.check_values(inner, in_app=in_app)
                        leads.add(
                            ((rule, checks.quote(f"{outer} > {at}"), text) for rule, at, text in found), label, row
                        )

            look(label, check)

        if app.get("privacy_manifest") is False and counts["settings"]:
            name = posixpath.basename(str(app["bundle_path"]))
            leads.add([("PRIVACY-NO-MANIFEST", "top of the app", "not found")], name, None)
        for row in [row for row in session.artifacts(machine) if row["tool"] == "logs_capture"]:
            look(row["file"], lambda row=row: self._check_log(session, row, process, leads, counts))

        order = {name: index for index, name in enumerate(SEVERITIES)}
        rows = redact(sorted(leads.rows.values(), key=lambda row: (order[row["severity"]], row["rule"], row["file"])))
        not_checked = self._not_checked(app, about, counts, problems, leads.left_out)
        audit = {
            "server_version": __version__,
            "app_version": app.get("version"),
            "observations": rows,
            "libraries": sorted(libraries.values(), key=lambda row: (row["kind"], row["name"].casefold())),
            "privacy_manifests": manifests,
            "databases": databases,
            "program": about.get("program"),
            "profile": about.get("profile"),
            "keychain": app.get("keychain"),
            "checked": counts,
            "controls_checked": sorted({c for name, n in counts.items() if n for c in _CHECKED[name]}),
            "not_checked": not_checked,
        }
        with ledger.writing():
            audit = ledger.append("audit", audit)
        known = {name for finding in ledger.findings.values() for name in leads_of(finding)}
        brief = [
            {k: row[k] for k in ("id", "severity", "masvs", "title", "file", "count")}
            | {"places": row["places"][:3], "recorded": row["id"] in known}
            for row in rows
        ]
        kept = fit(brief, _REPLY)
        kept_libraries = fit(audit["libraries"], 8000)
        return {
            "machine": machine,
            "bundle_id": bundle_id,
            "session": session.id,
            "leads": kept,
            "omitted_from_reply": len(brief) - len(kept),
            "libraries": kept_libraries,
            "libraries_total": len(libraries),
            "privacy_manifests": fit(audit["privacy_manifests"], 6000),
            "databases": fit(audit["databases"], 8000),
            "program": audit["program"]
            and {name: value[:40] if isinstance(value, list) else value for name, value in audit["program"].items()},
            "profile": audit["profile"],
            "keychain": fit(audit["keychain"] or [], 4000),
            "checked": counts,
            "not_checked": not_checked[:50],
            "note": "These are leads, not findings. Check each one, then record what matters with finding_record. "
            "No lead does not mean that the app is safe.",
        }

    def _check_database(self, session: Session, newest: dict[str, Row], row: Row, label: str, leads: Leads) -> Row:
        found = self._look_into(session, newest, row, None, 0)
        hits: list[checks.Hit] = []
        for column in found["sensitive_columns"]:
            if column["filled_rows"]:
                place = checks.quote(f"{column['table']}.{column['column']}")
                hits.append(("STORAGE-SECRET-IN-DATABASE", place, f"filled in {column['filled_rows']} rows"))
        hits += [
            ("STORAGE-SECRET-IN-DATABASE", checks.quote(f"{table}.{column}"), checks.MARK)
            for table, column in found["token_columns"]
        ]
        leads.add(hits, label, row)
        return redact(
            {
                "path": row["source"],
                "tables": [f"{t['name']} ({t.get('rows', '?')} rows)" for t in found["tables"][:50]],
                "includes_wal": found["includes_wal"],
            }
        )

    @staticmethod
    def _check_log(session: Session, row: Row, process: str, leads: Leads, counts: dict[str, int]) -> None:
        def hits() -> Iterator[checks.Hit]:
            with session.locate(row).open(encoding="utf-8", errors="replace") as stream:
                for number, line in enumerate(stream, 1):
                    if number > _MAX_LOG_LINES:
                        return
                    try:
                        entry = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    name = posixpath.basename(str(entry.get("process") or "")) if isinstance(entry, dict) else ""
                    if not process or name != process:
                        continue
                    counts["log_lines"] += 1
                    text = str(entry.get("message") or "")[:20_000]
                    yield from checks.check_log_line(text, f"{row['file']}, line {number}")

        leads.add(hits(), "system log", row)

    @staticmethod
    def _not_checked(
        app: Row, about: dict[str, Row], counts: dict[str, int], problems: list[str], left_out: int
    ) -> list[str]:
        out = ["Network traffic: traffic_audit checks it"]
        if (about.get("program") or {}).get("state") == "readable":
            out.append("What the app's program does: only its text and the names it uses were read, not its code")
        elif about.get("program") or app.get("encrypted"):
            out.append(
                "The app's program: it is encrypted, as in apps from the App Store, so its text and code cannot be read"
            )
        else:
            out.append("The app's program: not saved or not readable")
        inside = [str(name) for name in app.get("names") or []]
        if others := sum(name.startswith(("Frameworks/", "PlugIns/")) and name.count("/") == 1 for name in inside):
            out.append(f"The programs of {others} libraries and extensions in the app: only their names were looked at")
        if not app.get("shared_folders"):
            out.append("Folders the app shares with other apps: the phone named none")
        if app.get("keychain") is None:
            out.append("Keychain items: their list is off in the settings, or the phone did not give it")
        elif not counts["keychain_items"]:
            out.append("Keychain items: the phone listed none with a lock class for this app")
        if "profile" not in about:
            out.append("Signing profile: none saved. Apps from the App Store have none")
        for name, text in (
            ("settings", "The app's settings (Info.plist): not saved or not readable"),
            ("entitlements", "Entitlements: the phone gave none"),
            ("databases", "Databases: none saved"),
            ("log_lines", "Log lines: none captured from this app"),
            ("web_session_files", "Cookie files: none saved"),
        ):
            if not counts[name]:
                out.append(text)
        if app.get("skipped_files"):
            out.append(f"{app['skipped_files']} files that were found but not saved")
        out += [str(note) for note in app.get("notes", [])]
        if left_out:
            out.append(f"Results beyond the limit of {_MAX_LEADS}")
        return out + problems[:200]

    def stored_tokens(self, ledger: Ledger) -> tuple[dict[str, tuple[str, str, Row]], list[str]]:
        """Values in the app's saved files that could be tokens, each with where it is, and what could not be read."""
        session = ledger.session
        newest = {row["source"]: row for row in session.artifacts(ledger.machine)}
        found: dict[str, tuple[str, str, Row]] = {}
        problems = []
        for source, label, in_app in _files_of(ledger.app, newest):
            if in_app:
                continue
            row = newest[source]
            try:
                for place, value in self._values_of(session, newest, row):
                    if len(found) >= tokens.MAX_VALUES:
                        return found, [*problems, "Stored values beyond the limit of the comparison with the traffic"]
                    found.setdefault(value, (label, place, row))
            except PhoneError as error:
                problems.append(f"{redact_text(label)}, for the comparison with the traffic: {error.message}")
        return found, problems

    def _values_of(self, session: Session, newest: dict[str, Row], row: Row) -> Iterator[tuple[str, str]]:
        path = session.locate(row)
        if _is_sqlite(path):
            with self._opened(session, newest, row) as (connection, _):
                yield from tokens.in_database(connection, database.overview(connection)["tables"])
            return
        if path.stat().st_size > collect.MAX_FILE_BYTES:
            raise PhoneError("file_too_large", "too large for the checks")
        data = path.read_bytes()
        if data[:4] == b"cook":
            yield from tokens.in_cookies(stored.read_cookies(data))
            return
        kind, value = read_document(data)
        if kind == "text":
            yield from (("text", found) for found in tokens.in_text(value))
        elif kind != "binary":
            yield from tokens.in_value(value)

    def program_search(
        self, machine: str, bundle_id: str, text: str, offset: int, limit: int, session_id: str | None
    ) -> Row:
        ledger = self.ledger(machine, bundle_id, session_id)
        session = ledger.session
        source = ledger.app.get("program_path")
        rows = [row for row in session.artifacts(machine) if source and row["source"] == source]
        if not rows:
            raise PhoneError(
                "not_saved", "The app's program is not saved in the session.", hint="app_collect saves it if it can."
            )
        encrypted, found, more = program.search(session.locate(rows[-1]), text, offset, limit)
        kept = fit(found, _REPLY)
        reply = {"machine": machine, "bundle_id": bundle_id, "session": session.id, "texts": kept}
        if more or len(kept) < len(found):
            reply["next_offset"] = offset + len(kept)
        if encrypted:
            reply["encrypted"] = "The program is encrypted. Its own text cannot be read, so no result means nothing."
        return reply

    # MARK: Databases

    def database_read(self, machine: str, path: str, sql: str | None, limit: int, session_id: str | None) -> Row:
        session = self.session(machine, session_id)
        clean = check_guest_path(path)
        newest = {row["source"]: row for row in session.artifacts(machine)}
        row = newest.get(clean)
        if row is None:
            raise PhoneError(
                "not_saved",
                "That file is not saved in the session.",
                hint="Save it with file_pull or app_collect. Give its path on the phone here.",
            )
        found = self._look_into(session, newest, row, sql, limit)
        head = {"machine": machine, "path": clean, "session": session.id, "includes_wal": found["includes_wal"]}
        if sql is None:
            tables = redact(found["tables"])
            kept = fit(tables, _REPLY)
            return head | {
                "tables": kept,
                "more_tables": found["more_tables"] or len(kept) < len(tables),
                "sensitive_columns": fit(redact(found["sensitive_columns"]), 8000),
            }
        rows = redact(found["rows"])
        kept = fit(rows, _REPLY)
        return head | {
            "rows": kept,
            "more_rows": found["more_rows"] or len(kept) < len(rows),
            "note": "Columns with telling names, such as password or token, are read as empty.",
        }

    @staticmethod
    @contextmanager
    def _opened(session: Session, newest: dict[str, Row], row: Row) -> Iterator[tuple[Any, bool]]:
        """A connection to a copy of a saved database, and whether its WAL file is part of it."""
        path = session.locate(row)
        if not _is_sqlite(path):
            raise PhoneError("not_a_database", "This file is not a readable SQLite database. It may be encrypted.")
        if path.stat().st_size > database.MAX_DATABASE_BYTES:
            raise PhoneError("file_too_large", f"The limit is {database.MAX_DATABASE_BYTES >> 20} MB.")
        wal_row = newest.get(row["source"] + "-wal")
        # One that was saved before the database belongs to an older state of it.
        wal = session.locate(wal_row) if wal_row and _number(wal_row) > _number(row) else None
        workspace = session.kind_folder(row["machine"], "audits") / f".work-{secrets.token_hex(6)}"
        with database.opened(path, wal, workspace) as connection:
            yield connection, wal is not None

    @classmethod
    def _look_into(cls, session: Session, newest: dict[str, Row], row: Row, sql: str | None, limit: int) -> Row:
        with cls._opened(session, newest, row) as (connection, has_wal):
            if sql is not None:
                found = database.query(connection, sql, limit)
            else:
                found = database.overview(connection)
                found["token_columns"] = list(database.token_columns(connection, found["tables"]))
        return found | {"includes_wal": has_wal}

    # MARK: Findings and coverage

    def finding_record(
        self,
        machine: str,
        bundle_id: str,
        finding_id: str | None,
        status: str | None,
        severity: str | None,
        masvs: str | None,
        cvss_score: float | None,
        steps: list[str] | None,
        evidence: list[str] | None,
        texts: dict[str, str | None],
        session_id: str | None,
    ) -> Row:
        ledger = self.ledger(machine, bundle_id, session_id)
        given: Row = {name: value for name, value in texts.items() if value is not None}
        if set(given) - set(TEXT_FIELDS):
            raise PhoneError("internal", "Unknown field of a finding.")
        if status is not None and status not in STATUSES or severity is not None and severity not in SEVERITIES:
            raise _bad("Unknown status or severity.")
        if masvs is not None and masvs not in CONTROLS:
            raise _bad("There is no such MASVS control.", "audit_status lists them, for example MASVS-STORAGE-1.")
        if given.get("cwe") and not re.fullmatch(r"CWE-\d{1,5}", given["cwe"]):
            raise _bad("Give the CWE as CWE-312.")
        if given.get("cvss_vector") and not _CVSS.fullmatch(given["cvss_vector"]):
            raise _bad("The CVSS vector must start with CVSS:3.1/ or CVSS:4.0/ and list its metrics.")
        if given.get("earlier_id") and not re.fullmatch(r"F-\d{3,6}", given["earlier_id"]):
            raise _bad("earlier_id is the number of a finding in the earlier session, such as F-001.")
        given |= {
            name: value
            for name, value in {
                "status": status,
                "severity": severity,
                "masvs": masvs,
                "cvss_score": cvss_score,
                "steps": steps,
            }.items()
            if value is not None
        }
        with ledger.writing():
            old = ledger.findings.get(finding_id) if finding_id else None
            if finding_id and old is None:
                raise PhoneError("finding_not_found", "There is no such finding.", hint="audit_status lists them.")
            if evidence is not None:
                given["evidence"] = [self._evidence(ledger, item) for item in dict.fromkeys(evidence)]
            finding = {k: v for k, v in (old or {}).items() if k not in ("type", "time")}
            finding |= {"id": finding_id or ledger.next_id(), "created": finding.get("created") or now()} | given
            finding.setdefault("status", "hypothesis")
            self._fill(finding)
            if not finding.get("title"):
                raise _bad("A finding needs a title, or a lead as evidence.")
            if finding["status"] == "confirmed" and not finding.get("evidence"):
                raise _bad("A confirmed finding needs evidence.", "Name a lead or a file saved in this session.")
            finding = ledger.append("finding", finding)
        return {
            "session": ledger.session.id,
            "finding": _brief(finding),
            "missing": missing_fields(finding),
            "created": old is None,
        }

    @staticmethod
    def _fill(finding: Row) -> None:
        """Empty fields get the fixed wording of the first lead's rule."""
        rule = next((RULES[e["rule"]] for e in finding.get("evidence", []) if e.get("rule") in RULES), None)
        if rule is None:
            return
        for name in ("title", "severity", "masvs", "details", "impact", "fix"):
            if finding.get(name) is None:
                finding[name] = getattr(rule, name)
        if finding.get("affected") is None:
            finding["affected"] = ", ".join(e["label"] for e in finding["evidence"] if e.get("label"))[:1000]

    @staticmethod
    def _evidence(ledger: Ledger, item: str) -> Row:
        """A lead's ID, or a saved file by its path on the phone or in the session folder."""
        lead = ledger.observations().get(item)
        if lead:
            saved = lead.get("saved") if isinstance(lead.get("saved"), dict) else {}
            places = [str(p.get("place")) for p in lead["places"]]
            return {"kind": "lead", "id": item, "rule": lead["rule"], "label": lead["file"], "places": places, **saved}
        session = ledger.session
        name = item.replace("\\", "/")
        folder = session.folder.resolve().as_posix() + "/"
        if name.casefold().startswith(folder.casefold()):
            name = name[len(folder) :]
        try:
            on_phone = check_guest_path(item)
        except PhoneError:
            on_phone = None
        rows = [r for r in session.artifacts(ledger.machine) if r["file"] == name or r["source"] == on_phone]
        if not rows:
            raise PhoneError(
                "evidence_not_found",
                "That is neither a lead of this app nor a file saved from this machine in this session.",
                hint="Save the file first, or use a lead ID from app_audit or traffic_audit.",
            )
        session.locate(rows[-1])
        return {"kind": "file", **{k: rows[-1][k] for k in ("file", "source", "sha256") if k in rows[-1]}}

    def coverage_set(
        self, machine: str, bundle_id: str, control: str, status: str, note: str | None, session_id: str | None
    ) -> Row:
        ledger = self.ledger(machine, bundle_id, session_id)
        if control not in CONTROLS or status not in COVERAGE:
            raise _bad("Unknown MASVS control or status.")
        if status in ("no_issue_found", "not_applicable") and not (note and note.strip()):
            raise _bad("Say in the note what was tested, or why the control does not apply.")
        with ledger.writing():
            ledger.append("coverage", {"control": control, "status": status, "note": note or ""})
            ledger.load()
        row = next(row for row in ledger.controls() if row["control"] == control)
        return {
            "session": ledger.session.id,
            "control": redact(row),
            "control_attribution": f"{MASVS_ATTRIBUTION} Source {MASVS_SOURCE} License {MASVS_LICENSE}",
        }

    def audit_status(self, machine: str, bundle_id: str, finding_id: str | None, session_id: str | None) -> Row:
        ledger = self.ledger(machine, bundle_id, session_id)
        head = {"machine": machine, "bundle_id": bundle_id, "session": ledger.session.id}
        if finding_id:
            finding = ledger.findings.get(finding_id)
            if finding is None:
                raise PhoneError("finding_not_found", "There is no such finding.")
            return head | {"finding": redact(finding), "missing": missing_fields(finding)}
        controls = ledger.controls()
        findings = [_brief(f) | {"missing": missing_fields(f)} for f in ledger.findings.values()]
        leads = [{k: r[k] for k in ("id", "severity", "title", "file")} for r in ledger.unrecorded()]
        kept, kept_leads = fit(redact(findings), _REPLY), fit(redact(leads), 12_000)
        reply = head | {
            "app": redact({k: ledger.app.get(k) for k in ("name", "version", "time")}),
            "audits": len(ledger.audits),
            "last_audit": ledger.audits[-1].get("time") if ledger.audits else None,
            "last_traffic_audit": ledger.traffic[-1].get("time") if ledger.traffic else None,
            "last_server_check": ledger.servers[-1].get("time") if ledger.servers else None,
            "last_library_check": ledger.weaknesses[-1].get("time") if ledger.weaknesses else None,
            "blocked_hosts": redact(ledger.traffic[-1].get("blocked", [])[:50]) if ledger.traffic else [],
            "findings": kept,
            "findings_total": len(findings),
            "leads_not_recorded": kept_leads,
            "leads_not_recorded_total": len(leads),
            "controls": [redact({k: v for k, v in row.items() if k != "title"}) for row in controls],
            "controls_open": sum(row["state"] in ("open", "not_tested") for row in controls),
        }
        if ledger.damaged:
            reply["warning"] = f"{ledger.damaged} damaged lines in the audit file were skipped."
        return reply

    def audits_list(self) -> Row:
        root, rows, unreadable = self.tools.session.root, [], 0
        for folder in sorted(root.iterdir(), reverse=True) if root.is_dir() else ():
            try:
                session = Session.open(root, folder.name)
            except PhoneError as error:
                unreadable += error.code != "session_not_found"
                continue
            for machine in self.machines.allowed:
                files = sorted((session.folder / machine / "audits").glob("app-*.jsonl"))
                for file in files:
                    try:
                        ledger = Ledger(session, machine, check_bundle_id(file.stem[4:]))
                    except (PhoneError, OSError):
                        unreadable += 1
                        continue
                    if ledger.exists:
                        rows.append(
                            {
                                "session": session.id,
                                "this_session": session.id == self.tools.session.id,
                                "machine": machine,
                                "bundle_id": ledger.bundle_id,
                                "app_version": redact(ledger.app.get("version")),
                                "audits": len(ledger.audits),
                                "traffic_audits": len(ledger.traffic),
                                "findings": len(ledger.findings),
                            }
                        )
            if len(rows) >= 100:
                break
        return {"audits": fit(rows[:100]), "unreadable": unreadable}

    # MARK: Report

    def report_write(
        self,
        machine: str,
        bundle_id: str,
        title: str | None,
        summary: str | None,
        confirmed_only: bool,
        earlier_session: str | None,
        session_id: str | None,
    ) -> Row:
        ledger = self.ledger(machine, bundle_id, session_id)
        session = ledger.session
        comparison = None
        if earlier_session:
            if earlier_session == session.id:
                raise _bad("The earlier session is the same as this one.")
            earlier = self.ledger(machine, bundle_id, earlier_session)
            rows = compare(earlier, ledger)
            if confirmed_only:
                sure = {n for n, f in ledger.findings.items() if f["status"] in ("confirmed", "fixed")}
                before = {n for n, f in earlier.findings.items() if f["status"] in ("confirmed", "fixed")}
                rows = [r for r in rows if r["now"] in sure or r["now"] is None and r["earlier"] in before]
            comparison = {"session": earlier.session.id, "version": earlier.app.get("version"), "rows": rows}

        changed = []
        for finding in ledger.findings.values():
            for item in finding.get("evidence", []):
                if finding["status"] != "retracted" and item.get("file"):
                    try:
                        session.locate({**item, "machine": machine})
                    except PhoneError as error:
                        changed.append(f"{finding['id']}: {error.message}")
        if changed:
            raise PhoneError(
                "evidence_changed",
                "Evidence of these findings is missing or was changed: " + " ".join(changed[:10]),
                hint="Save the files again and update the findings.",
            )

        app = ledger.app or {"bundle_id": bundle_id}
        content = report.build(
            title=redact_text(title or f"Security audit of {app.get('name') or bundle_id}"),
            summary=redact_text(summary or ""),
            machine=machine,
            session=session.id,
            created=now(),
            server_version=__version__,
            app=redact(app),
            audit=redact(ledger.audits[-1]) if ledger.audits else None,
            traffic=redact(ledger.traffic[-1]) if ledger.traffic else None,
            servers=redact(ledger.servers[-1]) if ledger.servers else None,
            weaknesses=redact(ledger.weaknesses[-1]) if ledger.weaknesses else None,
            findings=redact(list(ledger.findings.values())),
            leads=redact(ledger.unrecorded()),
            controls=redact(ledger.controls()),
            comparison=redact(comparison),
            confirmed_only=confirmed_only,
        )
        files = {}
        for kind, suffix, render in (
            ("markdown", "md", report.to_markdown),
            ("html", "html", report.to_html),
            ("sarif", "sarif", report.to_sarif),
        ):
            path = session.new_file(machine, "reports", f"{bundle_id[-60:]}.{suffix}")
            path.write_text(render(content), encoding="utf-8", errors="replace", newline="\n")
            files[kind] = session.record(path, machine=machine, tool="report_write", source=f"report {bundle_id}")
        incomplete = {f["id"]: missing for f in content["findings"] if (missing := missing_fields(f))}
        return {
            "session": session.id,
            "files": files,
            "findings_in_report": len(content["findings"]),
            "leads_in_report": len(content["leads"]),
            "left_out": content["left_out"],
            "incomplete_findings": incomplete,
            "controls_open": sum(row["state"] in ("open", "not_tested") for row in content["controls"]),
            "compared": len(comparison["rows"]) if comparison else None,
            "note": "Likely secrets are hidden, but not every one is recognized. Read the report before you share it.",
        }


def _brief(finding: Row) -> Row:
    row = {k: finding.get(k) for k in ("id", "status", "severity", "masvs", "title", "affected")}
    return row | {"evidence": len(finding.get("evidence") or [])}


def _number(row: Row) -> int:
    """Files of a session are numbered in the order they were saved."""
    return int(posixpath.basename(row["file"]).split("-")[0])


def _is_sqlite(path: Path) -> bool:
    with path.open("rb") as stream:
        return stream.read(16) == database.HEADER


def _files_of(app: Row, newest: dict[str, Row]) -> Iterator[tuple[str, str, bool]]:
    """The saved files of an app, with a name that stays the same when the app is installed again."""
    shared = [row for row in app.get("shared_folders") or [] if isinstance(row, dict)]
    bundle, data = app.get("bundle_path"), app.get("data_path")
    roots = [(bundle, posixpath.basename(str(bundle)), True), (data, "Data", False)]
    roots += [(row.get("path"), f"Shared {row.get('group')}", False) for row in shared]
    for root, name, in_app in roots:
        if not isinstance(root, str) or not root:
            continue
        for source in sorted(newest):
            if source.startswith(root + "/") and not source.endswith("-wal"):
                yield source, name + source[len(root) :], in_app
