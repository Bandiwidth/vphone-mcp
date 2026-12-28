"""The tools that look at recorded traffic. They work on saved files only, on every computer, and send nothing."""

from __future__ import annotations

import json
import posixpath
import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from ..appaudit.ledger import Ledger, leads_of
from ..appaudit.rules import SEVERITIES
from ..appaudit.service import Audits, Leads
from ..errors import PhoneError
from ..inbox import Inbox, check_bundle_id
from ..permissions import TRAFFIC_EXPORT
from ..redact import redact, redact_text
from ..session import Session
from ..tools import fit
from . import checks, graphql, har, schema
from .capture import TOOL as CAPTURED
from .capture import Captures
from .clean import clean_body, clean_headers, clean_text, clean_url
from .privacy import Privacy
from .store import Exchange, Notice, har_entries, is_own_format, read

IMPORTED = "traffic_import"
AUDITED = "traffic_audit"
EXPORTED = "traffic_export"
_MAX_IMPORT = 300 << 20
_MAX_DOCUMENTS = 10
_MAX_OPERATIONS = 200
_REPLY = 24_000
_HOST = re.compile(
    r"(?:\*\.)?[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*|[0-9a-f:]{3,45}"
)
_REFERENCE = re.compile(r"(\d{4,9}):(\d{1,9})")
_STATUS = re.compile(r"[1-5](?:\d\d|xx)|none")
_AROUND = 80

Row = dict[str, Any]


@dataclass(frozen=True)
class Source:
    """One file with traffic. The row is None while it is still being written."""

    path: Path
    name: str
    row: Row | None

    @property
    def number(self) -> int:
        return int(posixpath.basename(self.name).split("-")[0])


@dataclass
class HostFacts:
    requests: int = 0
    unencrypted: int = 0
    failed: int = 0
    refused_by_phone: int = 0
    refused_by_proxy: int = 0
    silent: int = 0
    other: int = 0
    methods: set[str] = field(default_factory=set)

    @property
    def state(self) -> str:
        if self.refused_by_phone:
            return "partly blocked" if self.requests else "blocked"
        if self.requests:
            return "readable"
        return "server not trusted" if self.refused_by_proxy else "no readable request"


def matches(host: str, wanted: list[str]) -> bool:
    return any(host == name or name.startswith("*.") and host.endswith(name[1:]) for name in wanted)


def _check_hosts(hosts: list[str]) -> list[str]:
    clean = list(dict.fromkeys(host.strip().rstrip(".").lower() for host in hosts))
    for host in clean:
        # "*.com" would take in the traffic of nearly every other app.
        if not _HOST.fullmatch(host) or host.startswith("*.") and host.count(".") < 2:
            raise PhoneError(
                "invalid_value",
                "Give the app's own hosts, such as api.example.com or *.example.com.",
                hint="traffic_list shows the hosts that were recorded.",
            )
    if not clean:
        raise PhoneError("invalid_value", "Name at least one host of the app.")
    return clean


class Traffic:
    def __init__(self, audits: Audits, captures: Captures, inbox: Inbox) -> None:
        self._audits, self._captures, self._inbox = audits, captures, inbox
        self._machines = audits.machines

    # MARK: Files

    def _sources(self, session: Session, machine: str, file: str | None) -> list[Source]:
        rows = [row for row in session.artifacts(machine) if row["tool"] in (CAPTURED, IMPORTED)]
        found = [Source(session.folder / row["file"], row["file"], row) for row in rows]
        capture = None if machine in self._machines.windows else self._captures.store.load(machine)
        if capture and capture.session == session.id and capture.file not in {row["file"] for row in rows}:
            path = session.inside(capture.file)
            if path.is_file():
                found.append(Source(path, capture.file, None))
        if file is not None:
            wanted = file.replace("\\", "/")
            found = [s for s in found if wanted in (s.name, posixpath.basename(s.name), f"{s.number:04d}")]
        if not found:
            raise PhoneError(
                "no_traffic",
                "This session has no such recorded traffic of the machine.",
                hint="Record it with capture_start on a Mac, or read a HAR file with traffic_import.",
            )
        return sorted(found, key=lambda source: source.number)

    @staticmethod
    def _items(session: Session, sources: list[Source]) -> Iterator[Exchange | Notice]:
        for source in sources:
            path = session.locate(source.row) if source.row else source.path
            yield from read(path, source.number)

    def traffic_import(self, machine: str, file: str) -> Row:
        self._machines.require_allowed(machine)
        source = self._inbox.file(file)
        if source.stat().st_size > _MAX_IMPORT:
            raise PhoneError("file_too_large", f"The limit is {_MAX_IMPORT >> 20} MB.")
        own = is_own_format(source)
        if not own:
            har_entries(source)
        session = self._audits.tools.session
        path = session.new_file(machine, "traffic", "import.jsonl" if own else "import.har")
        shutil.copyfile(source, path)
        name = source.relative_to(self._inbox.folder.resolve()).as_posix()
        saved = session.record(path, machine=machine, tool=IMPORTED, source=f"inbox {name}")
        requests = damaged = 0
        for item in read(path, 1):
            requests += isinstance(item, Exchange)
            damaged += isinstance(item, Notice) and item.kind == "damaged"
        return {
            "machine": machine,
            "session": session.id,
            "file": path.relative_to(session.folder.resolve()).as_posix(),
            "size": saved["size"],
            "requests": requests,
            "unreadable_entries": damaged,
            "note": "The copy holds passwords and tokens as they are: do not open or print it.",
            "next": "traffic_list shows the hosts and requests.",
        }

    def traffic_export(self, machine: str, hosts: list[str], file: str | None, session_id: str | None) -> Row:
        """The only way out for raw traffic, so it has a permission of its own and a line in the audit log."""
        self._machines.permissions.require(TRAFFIC_EXPORT)
        session = self._audits.session(machine, session_id)
        wanted = _check_hosts(hosts)
        sources = self._sources(session, machine, file)
        if any(source.row is None for source in sources):
            raise PhoneError("capture_open", "The traffic is still being recorded.", hint="Call capture_stop first.")
        with self._audits.audit.action(EXPORTED, "secret", machine, hosts=wanted, from_session=session.id):
            path = session.new_file(machine, "traffic", "export-with-secrets.har")
            items = self._items(session, sources)
            count = har.write(path, (x for x in items if isinstance(x, Exchange) and matches(x.host, wanted)))
            if not count:
                path.unlink()
                raise PhoneError(
                    "no_traffic",
                    "Nothing was recorded for these hosts.",
                    hint="traffic_list shows the hosts that were recorded.",
                )
            saved = session.record(path, machine=machine, tool=EXPORTED, source="recorded traffic")
        return {
            "machine": machine,
            "session": session.id,
            "requests": count,
            "file": saved["path"],
            "size": saved["size"],
            "warning": har.WARNING,
        }

    # MARK: Looking

    @staticmethod
    def _hosts(items: Iterator[Exchange | Notice]) -> tuple[dict[str, HostFacts], dict[str, int]]:
        hosts: dict[str, HostFacts] = {}
        problems = {"full": 0, "damaged": 0}
        for item in items:
            if isinstance(item, Exchange):
                facts = hosts.setdefault(item.host, HostFacts())
                facts.requests += 1
                facts.unencrypted += not item.is_encrypted
                facts.failed += item.status is None
                facts.methods.add(item.method)
            elif item.kind in problems:
                problems[item.kind] += 1
            elif item.host:
                facts = hosts.setdefault(item.host, HostFacts())
                name = item.kind if item.kind != "refused" else f"refused_by_{item.by}"
                if name in ("refused_by_phone", "refused_by_proxy", "silent", "other"):
                    setattr(facts, name, getattr(facts, name) + 1)
        return hosts, problems

    @staticmethod
    def _host_rows(hosts: dict[str, HostFacts]) -> list[Row]:
        rows = []
        for host, facts in sorted(hosts.items(), key=lambda pair: (-pair[1].requests, pair[0])):
            row: Row = {"host": redact_text(host), "state": facts.state, "requests": facts.requests}
            row |= {"methods": sorted(facts.methods)} if facts.methods else {}
            counts = ("unencrypted", "failed", "refused_by_phone", "refused_by_proxy", "silent", "other")
            rows.append(row | {name: value for name in counts if (value := getattr(facts, name))})
        return rows

    def traffic_list(
        self,
        machine: str,
        view: str,
        host: str | None,
        text: str | None,
        file: str | None,
        offset: int,
        limit: int,
        session_id: str | None,
        look_in: str = "rows",
        method: str | None = None,
        status: str | None = None,
    ) -> Row:
        session = self._audits.session(machine, session_id)
        if status and not _STATUS.fullmatch(status):
            raise PhoneError(
                "invalid_value", "Give a status such as 404 or 4xx, or none for requests without an answer."
            )
        if view == "hosts" and (method or status or look_in != "rows"):
            raise PhoneError("invalid_value", "The view hosts takes only host and text. Use the view requests.")
        if look_in != "rows" and not text:
            raise PhoneError("invalid_value", "Say in text what to look for.")
        sources = self._sources(session, machine, file)
        wanted = _check_hosts([host]) if host else None
        reply: Row = {
            "machine": machine,
            "session": session.id,
            "files": [{"file": s.name, "recording": s.row is None} for s in sources][:50],
        }
        items = self._items(session, sources)
        if view == "hosts":
            facts, problems = self._hosts(items)
            rows = [row for row in self._host_rows(facts) if not wanted or matches(row["host"], wanted)]
            if any(row["state"] in ("blocked", "partly blocked") for row in rows):
                reply["blocked"] = (
                    "The phone refused the capture's certificate for these hosts. Most likely the app pins the "
                    "server's certificate. That traffic was not seen, so nothing is known about it. Many of Apple's "
                    "own services do this, too."
                )
            reply |= {name: count for name, count in problems.items() if count}
        else:
            found = (
                x
                for x in items
                if isinstance(x, Exchange)
                and (not wanted or matches(x.host, wanted))
                and (not method or x.method == method.upper())
                and (not status or _has_status(x, status))
            )
            if view == "endpoints":
                if text and look_in != "rows":
                    found = (x for x in found if _places(x, text, look_in))
                apis = schema.describe(found)
                rows = [row for name in sorted(apis) for row in apis[name].rows()]
            elif text and look_in != "rows":
                pairs = ((x, _places(x, text, look_in)) for x in found)
                rows = [self._request_row(x) | {"found": places[:3]} for x, places in pairs if places]
            else:
                rows = [self._request_row(exchange) for exchange in found]
        if text and look_in == "rows":
            # Compared with what is shown, so that a search cannot be used to guess a hidden value.
            rows = [row for row in rows if text.casefold() in json.dumps(row, ensure_ascii=False).casefold()]
        page = fit(rows[offset : offset + limit], _REPLY)
        reply |= {view: page, "total": len(rows)}
        if offset + len(page) < len(rows):
            reply["next_offset"] = offset + len(page)
        return reply

    @staticmethod
    def _request_row(exchange: Exchange) -> Row:
        row: Row = {
            "request": exchange.reference,
            "method": exchange.method,
            "url": clean_url(exchange.url)[:500],
            "status": exchange.status,
            "type": redact_text(exchange.response.kind[:80]) or None,
            "size": exchange.response.body.size,
        }
        if exchange.websocket:
            row["websocket_messages"] = exchange.websocket.get("count")
        if exchange.error:
            row["error"] = redact_text(str(exchange.error)[:200])
        return row

    def traffic_read(self, machine: str, request: str, max_chars: int, session_id: str | None) -> Row:
        session = self._audits.session(machine, session_id)
        match = _REFERENCE.fullmatch(request)
        if not match:
            raise PhoneError("invalid_value", "A request is named like 0003:12. traffic_list shows the names.")
        sources = self._sources(session, machine, match[1])
        found = (x for x in self._items(session, sources) if isinstance(x, Exchange) and x.reference == request)
        exchange = next(found, None)
        if exchange is None:
            raise PhoneError("request_not_found", "There is no such request.", hint="traffic_list shows them.")
        reply = {
            "machine": machine,
            "session": session.id,
            **self._request_row(exchange),
            "url": clean_url(exchange.url)[:4000],
            "http": redact_text(str(exchange.http or "")) or None,
            "tls": redact_text(str(exchange.tls or "")) or None,
            "milliseconds": exchange.ms,
            "sent": self._message(exchange.request, max_chars // 2),
            "answer": self._message(exchange.response, max_chars) if exchange.status is not None else None,
        }
        if facts := checks.token_facts(exchange):
            reply["web_tokens"] = facts
        if operations := graphql.operations(exchange):
            reply["graphql"] = operations[:20]
        if exchange.websocket:
            messages = exchange.websocket.get("messages")
            rows = [
                {
                    "from": str(m.get("from")),
                    "text": clean_text(str(m.get("text") or m.get("left_out") or "binary"))[:500],
                }
                for m in (messages if isinstance(messages, list) else [])
                if isinstance(m, dict)
            ]
            reply["websocket"] = fit(rows, 8000)
        return reply

    @staticmethod
    def _message(message: Any, max_chars: int) -> Row:
        row: Row = {"headers": fit([line[:1000] for line in clean_headers(message.headers)], 8000)}
        # Hidden before it is cut, so that half a secret is still recognized.
        body = clean_body(message)
        if body is None:
            if message.body.left_out:
                row["body_left_out"] = message.body.left_out[:80]
        elif body:
            row["body"] = body[:max_chars]
            if len(body) > max_chars or message.body.cut:
                row["body_is_cut"] = True
        return row

    def traffic_websockets(
        self,
        machine: str,
        hosts: list[str],
        file: str | None,
        session_id: str | None,
        offset: int,
        limit: int,
    ) -> Row:
        """Summarize handshake evidence without exposing headers, credentials or message contents."""
        session = self._audits.session(machine, session_id)
        wanted = _check_hosts(hosts)
        sources = self._sources(session, machine, file)
        page: list[Row] = []
        total = 0
        incomplete = False
        for item in self._items(session, sources):
            if isinstance(item, Notice):
                incomplete |= item.kind in {"damaged", "full"} and (not item.host or matches(item.host, wanted))
                continue
            if not matches(item.host, wanted):
                continue
            row = _websocket_summary(item)
            if row is not None:
                if offset <= total < offset + limit:
                    page.append(row)
                total += 1
        reply = {
            "machine": machine,
            "session": session.id,
            "handshakes": page,
            "total": total,
            "capture_incomplete": incomplete or any(source.row is None for source in sources),
        }
        if offset + len(page) < total:
            reply["next_offset"] = offset + len(page)
        return reply

    # MARK: Audit

    def traffic_audit(
        self, machine: str, bundle_id: str, hosts: list[str], file: str | None, session_id: str | None
    ) -> Row:
        session = self._audits.session(machine, session_id)
        ledger = Ledger(session, machine, check_bundle_id(bundle_id))
        wanted = _check_hosts(hosts)
        sources = self._sources(session, machine, file)
        if any(source.row is None for source in sources):
            raise PhoneError("capture_open", "The traffic is still being recorded.", hint="Call capture_stop first.")

        leads, facts = Leads(), {}
        privacy = Privacy()
        # Only what this session saved from the app. The keychain's values are not part of that.
        values, trouble_with_files = self._audits.stored_tokens(ledger) if ledger.app else ({}, [])
        problems = {"full": 0, "damaged": 0}
        apis: dict[str, schema.Api] = {}
        operations: dict[tuple[str, str, str], Row] = {}
        left_out = cut = seen = 0
        own = False
        # One file after the other, so that each lead names the file it came from.
        for source in sources:
            exchanges: list[Exchange] = []
            items = (x for x in self._items(session, [source]) if isinstance(x, Exchange) or _in_scope(x, wanted))
            rows: list[Exchange | Notice] = []
            for item in items:
                if isinstance(item, Exchange):
                    if not matches(item.host, wanted):
                        left_out += 1
                        privacy.note_other(item.host)
                        continue
                    seen += 1
                    own |= item.is_own
                    cut += item.request.body.cut or item.response.body.cut
                    apis.setdefault(item.host, schema.Api()).add(item)
                    self._note_operations(operations, item)
                    for rule, label, place, quote in (*checks.check(item), *privacy.check(item)):
                        leads.add([(rule, place, quote)], label, _saved(source))
                    for value, where in checks.sent_secrets(item) if values else ():
                        if value in values:
                            label, place, row = values[value]
                            used = f"{place}, used in request {item.reference}, {where}"
                            leads.add([("STORAGE-TOKEN-IN-USE", used, schema.endpoint(item))], label, row)
                    # Without its bodies, which are not needed any more.
                    exchanges.append(checks.without_bodies(item))
                rows.append(item)
            for rule, label, place, quote in checks.host_hits(exchanges):
                leads.add([(rule, place, quote)], label, _saved(source))
            found, trouble = self._hosts(iter(rows))
            for name, count in trouble.items():
                problems[name] += count
            for host, more in found.items():
                _merge(facts.setdefault(host, HostFacts()), more)
        if not facts:
            raise PhoneError(
                "no_traffic",
                "Nothing was recorded for these hosts.",
                hint="traffic_list shows the hosts that were recorded.",
            )
        self._drop_answered(leads, apis, facts)
        manifests = ledger.audits[-1].get("privacy_manifests") if ledger.audits else None
        manifests = [row for row in manifests if isinstance(row, dict)] if isinstance(manifests, list) else []
        for rule, label, place, quote in privacy.compare(manifests) if manifests else ():
            leads.add([(rule, place, quote)], label, None)

        order = {name: index for index, name in enumerate(SEVERITIES)}
        rows = redact(sorted(leads.rows.values(), key=lambda row: (order[row["severity"]], row["rule"], row["file"])))
        host_rows = self._host_rows(facts)
        blocked = [row["host"] for row in host_rows if row["state"] in ("blocked", "partly blocked")]
        not_checked = self._not_checked(host_rows, problems, cut, leads.left_out)
        if not ledger.audits:
            not_checked.append("The traffic against the app's privacy file: app_audit must read that file first")
        elif not manifests:
            not_checked.append("The traffic against the app's privacy file: none was found")
        if not ledger.app:
            not_checked.append("Whether stored tokens are in the traffic: app_collect must save the app's files first")
        else:
            not_checked.append("Whether tokens in the keychain are in the traffic: only files were compared")
        if privacy.others:
            names = ", ".join(sorted(privacy.others)[:20])
            not_checked.append(
                f"Known trackers that were not named as hosts of the app, and may be of another: {names}"
            )
        not_checked += trouble_with_files[:50]
        documents = self._describe(session, machine, apis, not_checked)
        endpoints = [row for host in sorted(apis) for row in apis[host].rows()]
        controls = {"MASVS-NETWORK-1", "MASVS-AUTH-1", "MASVS-STORAGE-2", "MASVS-PRIVACY-1"} if seen else set()
        controls |= {"MASVS-PRIVACY-2"} if seen else set()
        controls |= {"MASVS-PRIVACY-3"} if seen and manifests else set()
        controls |= {"MASVS-STORAGE-1"} if seen and values else set()
        if own or blocked:
            controls.add("MASVS-NETWORK-2")
        entry = {
            "server_version": __version__,
            "wanted": wanted,
            "files": [source.name for source in sources],
            "requests": seen,
            "observations": rows,
            "hosts": host_rows,
            "blocked": blocked,
            "endpoints": endpoints[:1000],
            "graphql": list(operations.values())[:_MAX_OPERATIONS],
            "trackers": list(privacy.trackers.values()),
            "documents": documents,
            "controls_checked": sorted(controls),
            "not_checked": not_checked,
        }
        with ledger.writing():
            entry = ledger.append("traffic", entry)
        known = {name for finding in ledger.findings.values() for name in leads_of(finding)}
        brief = [
            {k: row[k] for k in ("id", "severity", "masvs", "title", "file", "count")}
            | {"places": row["places"][:3], "recorded": row["id"] in known}
            for row in rows
        ]
        kept, kept_endpoints = fit(brief, _REPLY), fit(entry["endpoints"], 8000)
        reply = {
            "machine": machine,
            "bundle_id": bundle_id,
            "session": session.id,
            "requests": seen,
            "requests_to_other_hosts": left_out,
            "hosts": fit(entry["hosts"], 6000),
            "leads": kept,
            "omitted_from_reply": len(brief) - len(kept),
            "endpoints": kept_endpoints,
            "endpoints_total": len(endpoints),
            "graphql": fit(entry["graphql"], 4000),
            "trackers": fit(entry["trackers"], 4000),
            "trackers_of_unnamed_hosts": fit([{"host": h, "service": s} for h, s in privacy.others.items()], 4000),
            "stored_values_compared": len(values),
            "openapi_files": documents,
            "not_checked": not_checked[:50],
            "note": "These are leads, not findings. Open the requests with traffic_read, then record what matters with "
            "finding_record. This replaces an earlier traffic_audit of the app, so name all of its hosts at once.",
        }
        if blocked:
            reply["blocked"] = (
                f"The phone refused the capture's certificate for {', '.join(blocked)}. Most likely the app pins it. "
                "That traffic was not checked. Do not call it safe."
            )
        return reply

    @staticmethod
    def _note_operations(operations: dict[tuple[str, str, str], Row], exchange: Exchange) -> None:
        for row in graphql.operations(exchange):
            key = (exchange.host, row["kind"], row["name"])
            if key not in operations and len(operations) >= _MAX_OPERATIONS:
                continue
            known = operations.setdefault(
                key, {"host": exchange.host, "kind": row["kind"], "name": row["name"], "calls": 0, "depth": 0}
            )
            known["calls"] += 1
            known["depth"] = max(known["depth"], row["depth"])

    @staticmethod
    def _drop_answered(leads: Leads, apis: dict[str, schema.Api], hosts: dict[str, HostFacts]) -> None:
        """What one file shows about a host can be wrong for all files together."""
        for key, lead in list(leads.rows.items()):
            host = lead["file"]
            has_header = lead["rule"] == "HDR-NO-HSTS" and host in apis and apis[host].has_hsts
            pins = lead["rule"] == "NET-NO-PINNING" and host in hosts and hosts[host].refused_by_phone
            if has_header or pins:
                del leads.rows[key]

    @staticmethod
    def _not_checked(hosts: list[Row], problems: dict[str, int], cut: int, left_out: int) -> list[str]:
        out = ["What a server does with changed or repeated requests: traffic was only recorded, nothing was sent"]
        for row in hosts:
            name, state = row["host"], row["state"]
            if state == "blocked":
                out.append(f"Traffic to {name}: blocked, most likely because the app pins the server's certificate")
            elif state == "partly blocked":
                out.append(
                    f"Traffic to {name}: partly blocked, most likely by certificate pinning in a part of the app"
                )
            elif state == "server not trusted":
                out.append(f"Traffic to {name}: the server's own certificate was not trusted, so it was cut off")
            elif state == "no readable request":
                out.append(f"Traffic to {name}: connections without a readable web request")
            if row["requests"] and (row.get("silent") or row.get("other")):
                out.append(f"Some connections to {name}: no readable web request")
        if cut:
            out.append(f"The end of {cut} long requests or answers")
        if problems["full"]:
            out.append("Traffic after the recording reached its size limit")
        if problems["damaged"]:
            out.append(f"{problems['damaged']} entries that could not be read")
        if left_out:
            out.append("Some results of the traffic checks beyond the limit")
        return out

    @staticmethod
    def _describe(session: Session, machine: str, apis: dict[str, schema.Api], not_checked: list[str]) -> list[str]:
        """One OpenAPI file for each host, those with most requests first."""
        files = []
        ordered = sorted(apis, key=lambda host: (-apis[host].calls, host))
        for host in ordered[:_MAX_DOCUMENTS]:
            path = session.new_file(machine, "audits", f"openapi-{host}.json")
            text = json.dumps(apis[host].document(host), ensure_ascii=False, indent=2)
            path.write_text(text + "\n", encoding="utf-8", errors="replace", newline="\n")
            session.record(path, machine=machine, tool=AUDITED, source=f"openapi {host}")
            files.append(path.relative_to(session.folder.resolve()).as_posix())
        if len(ordered) > _MAX_DOCUMENTS:
            not_checked.append(f"OpenAPI files for {len(ordered) - _MAX_DOCUMENTS} hosts with fewer requests")
        return files


def _websocket_summary(exchange: Exchange) -> Row | None:
    request, response = exchange.request, exchange.response
    upgrade = request.value("upgrade").strip().lower() == "websocket"
    connect = exchange.method == "CONNECT" and request.value(":protocol").strip().lower() == "websocket"
    if not (upgrade or connect or exchange.websocket is not None or exchange.url.scheme in {"ws", "wss"}):
        return None
    messages = exchange.websocket.get("count") if exchange.websocket else None
    if type(messages) is not int or messages < 0:
        messages = None
    status = exchange.status
    if messages:
        outcome = "frames_recorded"
    elif status is None:
        outcome = "no_response"
    elif upgrade and status == 101 and response.value("upgrade").strip().lower() == "websocket":
        outcome = "upgrade_recorded"
    elif connect and 200 <= status < 300:
        outcome = "connect_accepted"
    elif status >= 400:
        outcome = "http_error"
    else:
        outcome = "handshake_unverified"
    return {
        "request": exchange.reference,
        "host": exchange.host,
        "status": status,
        "outcome": outcome,
        "encrypted_url": exchange.is_encrypted,
        "origin_present": bool(request.values("origin")),
        "authorization_present": bool(request.values("authorization")),
        "cookie_present": bool(request.values("cookie")),
        "subprotocol_reported": bool(response.values("sec-websocket-protocol")),
        "recorded_messages": messages,
    }


def _has_status(exchange: Exchange, wanted: str) -> bool:
    if exchange.status is None or wanted == "none":
        return exchange.status is None and wanted == "none"
    return str(exchange.status) == wanted or wanted.endswith("xx") and str(exchange.status)[0] == wanted[0]


def _places(exchange: Exchange, text: str, look_in: str) -> list[Row]:
    """Where a text stands in a request. Only looks at what traffic_read would show, so it cannot guess a secret."""
    wanted, out = text.casefold(), []
    for part, message in (("sent", exchange.request), ("answer", exchange.response)):
        shown = [(f"{part}, header", line) for line in clean_headers(message.headers)] if look_in != "bodies" else []
        if look_in != "headers" and (body := clean_body(message)):
            shown.append((f"{part}, body", body))
        for place, line in shown:
            # Lower case can have another length than the text, so the place is looked up in the text itself first.
            index = line.find(text) if text in line else line.casefold().find(wanted)
            if index >= 0:
                start = max(0, index - _AROUND)
                out.append({"place": place, "text": line[start : index + len(text) + _AROUND]})
    return out


def _in_scope(notice: Notice, wanted: list[str]) -> bool:
    return not notice.host or matches(notice.host, wanted)


def _saved(source: Source) -> Row:
    return {**(source.row or {}), "traffic": True}


def _merge(facts: HostFacts, more: HostFacts) -> None:
    for name in ("requests", "unencrypted", "failed", "refused_by_phone", "refused_by_proxy", "silent", "other"):
        setattr(facts, name, getattr(facts, name) + getattr(more, name))
    facts.methods |= more.methods
