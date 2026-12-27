"""The two tools that contact servers by themselves. Each has its own setting, and each contact is in the audit log."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from .. import __version__
from ..appaudit.ledger import Ledger, leads_of
from ..appaudit.rules import SEVERITIES
from ..appaudit.service import Audits, Leads
from ..errors import PhoneError
from ..permissions import LIBRARY_CHECK, SERVER_CHECK
from ..redact import redact
from ..tools import fit
from . import servers, weaknesses
from .web import Web

_TIER = "outside"
_CONTROLS = {
    "tls": ("MASVS-NETWORK-1",),
    "links": ("MASVS-PLATFORM-1",),
    "sign_in": ("MASVS-AUTH-1",),
}

Row = dict[str, Any]


class Online:
    def __init__(self, audits: Audits, web: Callable[[Callable[[str], bool]], Web] = Web) -> None:
        self._audits, self._web = audits, web
        self._permissions = audits.machines.permissions

    @staticmethod
    def _entitlements(ledger: Ledger) -> Row:
        rows = ledger.session.artifacts(ledger.machine)
        row = next((r for r in reversed(rows) if r["source"] == f"apps.info {ledger.bundle_id}"), None)
        try:
            info = json.loads(ledger.session.locate(row).read_bytes()) if row else {}
        except (ValueError, RecursionError):
            info = {}
        rights = info.get("entitlements") if isinstance(info, dict) else None
        return rights if isinstance(rights, dict) else {}

    @staticmethod
    def _finish(ledger: Ledger, kind: str, leads: Leads, entry: Row) -> tuple[Row, list[Row]]:
        order = {name: index for index, name in enumerate(SEVERITIES)}
        rows = redact(sorted(leads.rows.values(), key=lambda row: (order[row["severity"]], row["rule"], row["file"])))
        with ledger.writing():
            entry = ledger.append(kind, {"server_version": __version__, "observations": rows, **entry})
        known = {name for finding in ledger.findings.values() for name in leads_of(finding)}
        brief = [
            {k: row[k] for k in ("id", "severity", "masvs", "title", "file", "count")}
            | {"places": row["places"][:3], "recorded": row["id"] in known}
            for row in rows
        ]
        return entry, brief

    # MARK: Servers

    def server_check(self, machine: str, bundle_id: str, hosts: list[str], session_id: str | None) -> Row:
        self._permissions.require(SERVER_CHECK)
        ledger = self._audits.ledger(machine, bundle_id, session_id)
        wanted = list(dict.fromkeys(host.strip().rstrip(".").lower() for host in hosts))
        if not wanted:
            raise PhoneError("invalid_value", "Name at least one server of the app.")
        # All or nothing, so that a wrong list does not contact a part of it.
        if refused := [host for host in wanted if not self._permissions.allows_host(host)]:
            raise PhoneError(
                "host_not_allowed",
                f"The user has not allowed {', '.join(refused)[:500]}. Nothing was contacted.",
                hint="Only the user can add a host, in VPHONE_MCP_CHECK_HOSTS. Do not look for a way around it.",
            )
        web = self._web(self._permissions.allows_host)
        rights = self._entitlements(ledger)
        domains = servers.linked_domains(rights)
        leads, rows, done = Leads(), [], set()
        not_checked = ["What a server does with other requests: only TLS and public settings were read"]
        for name, developer in domains.items():
            if developer:
                leads.add([("LINK-DEVELOPER-MODE", "associated-domains", name)], "entitlements", None)
        for host in wanted:
            with self._audits.audit.action("server_check", _TIER, machine, bundle_id=bundle_id, host=host) as result:
                row = self._one(web, host, bundle_id, rights, domains, leads, not_checked)
                if row["state"] != "checked":
                    result["outcome"] = row["state"]
            rows.append(row)
            done |= {name for name in _CONTROLS if name in row}
        if left := sorted(
            name for name in domains if not any(servers.is_linked(host, {name: False}) for host in wanted)
        ):
            not_checked.append(f"Sites whose links the app opens, but that were not named: {', '.join(left[:20])}")
        if not ledger.app:
            not_checked.append("Whether these sites belong to the app: app_collect must read its rights first")
        entry, brief = self._finish(
            ledger,
            "servers",
            leads,
            {
                "servers": rows,
                "controls_checked": sorted({c for name in done for c in _CONTROLS[name]}),
                "not_checked": not_checked,
            },
        )
        return {
            "machine": machine,
            "bundle_id": bundle_id,
            "session": ledger.session.id,
            "servers": entry["servers"],
            "leads": fit(brief),
            "not_checked": entry["not_checked"],
            "note": "These are leads, not findings. A server can answer this computer differently than a phone. "
            "This replaces an earlier server_check of the app, so name all of its hosts at once.",
        }

    @staticmethod
    def _one(
        web: Web, host: str, bundle_id: str, rights: Row, domains: dict[str, bool], leads: Leads, not_checked: list[str]
    ) -> Row:
        row: Row = {"host": host, "state": "checked"}
        try:
            found = web.handshake(host)
        except PhoneError as error:
            if error.code == "not_trusted":
                leads.add([("TLS-NOT-TRUSTED", "certificate", error.message)], host, None)
            not_checked.append(f"{host}: not checked further. {error.message}")
            return row | {"state": error.code}
        old = web.accepts_old(host)
        row["tls"] = servers.tls_facts(found, old)
        leads.add(servers.check_tls(found, old), host, None)
        if old is None:
            not_checked.append(f"Whether {host} accepts TLS 1.0 or 1.1: this computer could not find out")

        def look(what: str, path: str) -> Any:
            try:
                return web.request(host, path, servers.MAX_FILE)
            except PhoneError as error:
                not_checked.append(f"{what} of {host}: {error.message}")
                return None

        if not servers.is_linked(host, domains):
            not_checked.append(f"The file for universal links of {host}: the app does not name this site")
        elif answer := look("The file for universal links", servers.LINK_FILE):
            app_id = rights.get("application-identifier")
            row["links"], hits = servers.check_links(answer, bundle_id, app_id if isinstance(app_id, str) else None)
            leads.add(hits, host, None)
        for path in servers.SIGN_IN_FILES:
            answer = look("The sign-in settings", path)
            if answer is None:
                break
            if result := servers.check_sign_in(answer, host, path):
                row["sign_in"], hits = result
                leads.add(hits, host, None)
                break
        else:
            not_checked.append(f"The sign-in settings of {host}: none are published at the usual addresses")
        return row

    # MARK: Libraries

    def library_check(self, machine: str, bundle_id: str, session_id: str | None) -> Row:
        self._permissions.require(LIBRARY_CHECK)
        ledger = self._audits.ledger(machine, bundle_id, session_id)
        if not ledger.audits:
            raise PhoneError("nothing_audited", "The app's libraries are not known yet.", hint="Call app_audit first.")
        listed = ledger.audits[-1].get("libraries")
        known = [row for row in listed if isinstance(row, dict)] if isinstance(listed, list) else []
        good, others = weaknesses.split(known)
        not_checked = ["Libraries that are built into the program: only those with a name in the app's files are known"]
        if pods := others.pop("CocoaPods", 0):
            not_checked.append(f"{pods} CocoaPods: not checked, because the list used here does not cover CocoaPods")
        if rest := sum(others.values()):
            not_checked.append(
                f"{rest} other libraries: not checked, because their names do not fit the list used here"
            )
        if len(good) > weaknesses.MAX_LIBRARIES:
            not_checked.append(f"{len(good) - weaknesses.MAX_LIBRARIES} libraries beyond the limit")
            good = good[: weaknesses.MAX_LIBRARIES]
        leads, rows = Leads(), []
        if good:
            target = {"bundle_id": bundle_id, "host": weaknesses.HOST, "libraries": len(good)}
            with self._audits.audit.action("library_check", _TIER, machine, **target):
                web = self._web(lambda host: host == weaknesses.HOST)
                rows, partly = weaknesses.look_up(web, good)
                texts, without = weaknesses.details(web, rows)
            if partly:
                not_checked.append("Some libraries have more known weaknesses than are listed")
            if without:
                not_checked.append(f"{without} known weaknesses are listed without a description")
            for row in rows:
                label = f"{row['kind']} {row['name']} {row['version']}"
                hits = [("LIB-KNOWN-WEAKNESS", name, texts.get(name) or "no description") for name in row["known"]]
                leads.add(hits, label, None)
        entry, brief = self._finish(
            ledger,
            "weaknesses",
            leads,
            {
                "libraries": rows,
                "source": weaknesses.HOST,
                "controls_checked": ["MASVS-CODE-3"] if rows else [],
                "not_checked": not_checked,
            },
        )
        kept = fit(entry["libraries"], 12_000)
        return {
            "machine": machine,
            "bundle_id": bundle_id,
            "session": ledger.session.id,
            "sent_to": weaknesses.HOST if good else None,
            "libraries": kept,
            "libraries_total": len(rows),
            "leads": fit(brief),
            "not_checked": entry["not_checked"],
            "note": "These are leads. The version in the app can be newer than the one its files ask for, and the app "
            "may not use the weak part. No result does not mean that a library is safe.",
        }
