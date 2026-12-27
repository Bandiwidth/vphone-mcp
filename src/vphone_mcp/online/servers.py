"""What an app's servers say about themselves: TLS, the file for universal links, and the settings for sign-in.

Everything here reads an answer that was already fetched. An address in an answer is shown, never followed.
"""

from __future__ import annotations

import json
import ssl
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from ..appaudit.checks import Hit, quote
from ..traffic.checks import server_options
from .web import Answer, Handshake

LINK_FILE = "/.well-known/apple-app-site-association"
SIGN_IN_FILES = ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")
# Apple's own limit for the file is 128 KB.
MAX_FILE = 128 << 10
_SOON = 14 * 86400
_MAX_ROWS = 200
# With names of our own, because the ledger hides everything under a name like token or authorization.
_ENDPOINTS = {
    "authorization_endpoint": "sign_in_page",
    "token_endpoint": "code_exchange",
    "userinfo_endpoint": "user_info",
    "jwks_uri": "public_keys",
    "revocation_endpoint": "sign_out",
    "registration_endpoint": "registration",
}


def _object(answer: Answer) -> dict[str, Any] | None:
    try:
        value = json.loads(answer.body)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _rows(value: Any) -> list[Any]:
    return value[:_MAX_ROWS] if isinstance(value, list) else []


# MARK: TLS


def tls_facts(found: Handshake, old: bool | None) -> dict[str, Any]:
    return {
        "version": quote(found.version),
        "cipher": quote(found.cipher),
        "certificate_ends": quote(found.certificate.get("notAfter") or ""),
        "accepts_old_versions": {True: "yes", False: "no", None: "not known"}[old],
    }


def check_tls(found: Handshake, old: bool | None, now: float | None = None) -> Iterator[Hit]:
    if old:
        yield "TLS-OLD-VERSION", "handshake", "TLS 1.0 or 1.1 was accepted"
    try:
        end = ssl.cert_time_to_seconds(str(found.certificate.get("notAfter")))
    except ValueError:
        return
    if end - (time.time() if now is None else now) < _SOON:
        yield "TLS-CERTIFICATE-ENDS", "certificate", quote(found.certificate["notAfter"])


# MARK: Universal links


def linked_domains(entitlements: Any) -> dict[str, bool]:
    """The hosts an app opens links of, and whether it asks for the mode that skips Apple's check."""
    names = entitlements.get("com.apple.developer.associated-domains") if isinstance(entitlements, dict) else None
    out: dict[str, bool] = {}
    for name in _rows(names):
        service, _, rest = str(name).partition(":")
        host, _, mode = rest.partition("?")
        if service == "applinks" and host:
            out[host.lower()] = out.get(host.lower(), False) or "mode=developer" in mode
    return out


def is_linked(host: str, domains: dict[str, bool]) -> bool:
    return any(host == name or name.startswith("*.") and host.endswith(name[1:]) for name in domains)


def _link_rows(value: dict[str, Any]) -> list[dict[str, Any]]:
    links = value.get("applinks")
    details = links.get("details") if isinstance(links, dict) else None
    if isinstance(details, dict):
        # The oldest form has the app IDs as names.
        details = [{"appID": name, **row} for name, row in details.items() if isinstance(row, dict)]
    return [row for row in _rows(details) if isinstance(row, dict)]


def _takes_all(row: dict[str, Any]) -> bool:
    components = [c for c in _rows(row.get("components")) if isinstance(c, dict)]
    # An entry with exclude before it can still keep some pages out, so this is only a lead.
    everything = any(
        c.get("/") in ("*", "/*") and not c.get("exclude") and set(c) <= {"/", "comment"} for c in components
    )
    return everything or any(path in ("*", "/*") for path in _rows(row.get("paths")))


def check_links(answer: Answer, bundle_id: str, app_id: str | None) -> tuple[dict[str, Any], list[Hit]]:
    """The file that lets an app open a site's links. Only for a site the app names itself."""
    facts: dict[str, Any] = {"status": answer.status}
    if answer.status != 200:
        moved = 300 <= answer.status < 400
        why = "a redirect, which iOS does not follow" if moved else f"status {answer.status}"
        return facts, [("LINK-FILE-UNUSABLE", LINK_FILE, why)]
    value = None if answer.cut else _object(answer)
    if value is None:
        return facts, [("LINK-FILE-UNUSABLE", LINK_FILE, "too large" if answer.cut else "not readable as JSON")]
    rows = _link_rows(value)
    named = [(str(name), row) for row in rows for name in [row.get("appID"), *_rows(row.get("appIDs"))] if name]
    mine = [row for name, row in named if name == app_id or name.partition(".")[2] == bundle_id]
    facts |= {"apps_named": len({name for name, _ in named}), "names_this_app": bool(mine)}
    hits: list[Hit] = []
    if not mine:
        hits.append(("LINK-APP-NOT-NAMED", LINK_FILE, quote(bundle_id)))
    if any(_takes_all(row) for row in mine):
        hits.append(("LINK-ALL-PAGES", LINK_FILE, "*"))
    return facts, hits


# MARK: Sign-in


def check_sign_in(answer: Answer, host: str, path: str) -> tuple[dict[str, Any], list[Hit]] | None:
    """The published settings of a sign-in server, or None when this is no such server."""
    value = _object(answer) if answer.status == 200 and not answer.cut else None
    if value is None or not isinstance(value.get("issuer"), str):
        return None
    facts: dict[str, Any] = {"file": path, "issuer": quote(value["issuer"])}
    hits: list[Hit] = [(rule, f"{path}, {place}", found) for rule, place, found in server_options(value)]
    try:
        issuer = urlsplit(value["issuer"])
        fits = issuer.scheme == "https" and issuer.hostname == host
    except ValueError:
        fits = False
    if not fits:
        hits.append(("OAUTH-ISSUER-DIFFERS", f"{path}, issuer", facts["issuer"]))
    for name, ours in _ENDPOINTS.items():
        address = value.get(name)
        if isinstance(address, str):
            facts[ours] = quote(address)
            if address.lower().startswith("http:"):
                hits.append(("OAUTH-PLAIN-ENDPOINT", f"{path}, {name}", quote(address)))
    if "S256" not in _rows(value.get("code_challenge_methods_supported")):
        hits.append(("OAUTH-NO-S256", f"{path}, code_challenge_methods_supported", "S256 is not named"))
    return facts, hits
