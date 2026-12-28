"""Turns one audit into Markdown, HTML and SARIF.

Everything that is not fixed wording comes from an app, a log or the model. It is made harmless for each format, so
it cannot add headings, links, images or scripts to a report.
"""

from __future__ import annotations

import html
import json
import re
import unicodedata
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote as percent_encode

from .rules import MASVS_ATTRIBUTION, MASVS_LICENSE, MASVS_SOURCE, RULES, SEVERITIES

_STATUS = {
    "hypothesis": "Not confirmed",
    "confirmed": "Confirmed",
    "fixed": "Fixed",
    "retracted": "Retracted",
}
_STATE = {
    "has_findings": "Has findings",
    "no_issue_found": "No issue found",
    "not_applicable": "Does not apply",
    "not_tested": "Not tested",
    "open": "Open",
}
_NOT_DESCRIBED = "Not described."
_SCOPE = (
    "The automatic checks read files, settings, log lines and the text in the app's program. They do not run the app, "
    "and they do not look at the program's code or its network traffic. A check without a result does not prove that "
    "the app is safe."
)
_SCOPE_WITH_TRAFFIC = (
    "The automatic checks read files, settings, log lines, the text in the app's program and recorded network traffic. "
    "They do not look at the program's code. Requests were only recorded, never changed or repeated. A check without a "
    "result does not prove that the app is safe."
)
_SCOPE_SERVERS = (
    "The servers below were also asked directly, from the computer that ran this check, for their TLS versions and for "
    "settings they publish. Nothing else was sent to them."
)
_SERVER_STATE = {
    "checked": "Checked",
    "not_trusted": "Certificate not trusted",
    "private_address": "Not contacted, address is not public",
    "server_unreachable": "Not reached",
}
_LIBRARY = ("name", "version", "kind")
_MAX_ENDPOINTS = 200


def plain(value: Any) -> str:
    """Text without characters that are invisible or change the reading direction."""
    text = str(value if value is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    kept = (c if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else " " for c in text)
    return "".join(kept).strip()


def one_line(value: Any) -> str:
    return re.sub(r"\s+", " ", plain(value))


def _by_severity(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    order = {name: index for index, name in enumerate(SEVERITIES)}
    return sorted(rows, key=lambda row: (order.get(row.get("severity") or "", len(order)), str(row.get("id"))))


def build(
    *,
    title: str,
    summary: str,
    machine: str,
    session: str,
    created: str,
    server_version: str,
    app: dict[str, Any],
    audit: dict[str, Any] | None,
    traffic: dict[str, Any] | None = None,
    servers: dict[str, Any] | None = None,
    weaknesses: dict[str, Any] | None = None,
    findings: list[dict[str, Any]],
    leads: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    comparison: dict[str, Any] | None,
    confirmed_only: bool,
) -> dict[str, Any]:
    """The report's content, the same for every format."""
    shown = [f for f in findings if f["status"] in ("confirmed", "fixed")]
    unconfirmed = [f for f in findings if f["status"] == "hypothesis"]
    if not confirmed_only:
        shown += unconfirmed
    return {
        "title": title,
        "summary": summary,
        "machine": machine,
        "session": session,
        "created": created,
        "server_version": server_version,
        "app": app,
        "audit": audit or {},
        "traffic": traffic or {},
        "servers": servers or {},
        "weaknesses": weaknesses or {},
        "findings": _by_severity(shown),
        "leads": [] if confirmed_only else _by_severity(leads),
        "left_out": {"unconfirmed": len(unconfirmed), "leads": len(leads)} if confirmed_only else None,
        "controls": controls,
        "comparison": comparison,
    }


# MARK: The report as a list of blocks, for Markdown and HTML

# A span of text: ("text", prose) or ("code", text from an app).
Span = tuple[str, Any]


def _facts(rows: list[tuple[str, Any]], kind: str = "text") -> list[list[Span]]:
    return [[("text", name), (kind, value)] for name, value in rows if value not in (None, "", [])]


def _time(value: Any) -> str:
    try:
        return datetime.fromisoformat(str(value)).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return ""


def _phone(app: dict[str, Any]) -> str:
    phone = app.get("phone") if isinstance(app.get("phone"), dict) else {}
    parts = [phone.get("model"), f"iOS {phone['ios_version']}" if phone.get("ios_version") else None]
    if phone.get("ios_build"):
        parts.append(f"({phone['ios_build']})")
    return " ".join(str(part) for part in parts if part)


def _jailbreak(app: dict[str, Any]) -> str | None:
    phone = app.get("phone") if isinstance(app.get("phone"), dict) else {}
    state = phone.get("jailbreak")
    installed = state.get("installed") if isinstance(state, dict) else state
    return {True: "Yes", False: "No"}.get(installed) if isinstance(installed, bool) else None


def _blocks(report: dict[str, Any]) -> list[tuple[str, Any]]:
    app, audit, findings = report["app"], report["audit"], report["findings"]
    out: list[tuple[str, Any]] = [("h1", report["title"])]
    tested = " ".join(str(app[k]) for k in ("name", "version") if app.get(k))
    out.append(
        (
            "table",
            (
                ["", ""],
                _facts([("App", tested), ("Bundle ID", app.get("bundle_id"))], "code")
                + _facts(
                    [
                        ("Files saved", _time(app.get("time"))),
                        ("Last checked", _time(audit.get("time"))),
                        ("Traffic checked", _time(report["traffic"].get("time"))),
                        ("Servers checked", _time(report["servers"].get("time"))),
                        ("Libraries looked up", _time(report["weaknesses"].get("time"))),
                        ("Phone", _phone(app)),
                        ("Jailbreak", _jailbreak(app)),
                        ("Runs in", app.get("runs_in")),
                        ("Report written", _time(report["created"])),
                        ("Written with", f"vphone-mcp {report['server_version']}"),
                    ]
                )
                + _facts([("Machine", report["machine"]), ("Session", report["session"])], "code"),
            ),
        )
    )
    out.append(("h2", "Summary"))
    if report["summary"]:
        out.append(("prose", report["summary"]))
    open_findings = [f for f in findings if f["status"] in ("confirmed", "hypothesis")]
    counts = [
        [("text", name), ("text", sum(f.get("severity") == name for f in open_findings))]
        for name in SEVERITIES
        if any(f.get("severity") == name for f in open_findings)
    ]
    unrated = sum(not f.get("severity") for f in open_findings)
    if unrated:
        counts.append([("text", "No severity given"), ("text", unrated)])
    if counts:
        out.append(("table", (["Severity", "Open findings"], counts)))
    else:
        out.append(("fixed", "This report has no open findings."))
    unproven = sum(f["status"] == "hypothesis" for f in open_findings)
    if unproven:
        out.append(("fixed", f"Not confirmed yet: {unproven} of {len(open_findings)} open findings."))
    left = report["left_out"]
    if left and (left["unconfirmed"] or left["leads"]):
        out.append(
            (
                "fixed",
                f"Left out, because only confirmed findings were asked for: {left['unconfirmed']} unconfirmed "
                f"findings and {left['leads']} results of automatic checks that nobody recorded as a finding.",
            )
        )
    out.append(("fixed", _SCOPE_WITH_TRAFFIC if report["traffic"] else _SCOPE))
    if report["servers"]:
        out.append(("fixed", _SCOPE_SERVERS))

    if report["comparison"]:
        out += _comparison_blocks(report["comparison"])
    out.append(("h2", "Findings"))
    if not findings:
        out.append(("fixed", "None."))
    for finding in findings:
        out += _finding_blocks(finding)
    if report["leads"]:
        out.append(("h2", "Automatic results nobody has recorded as a finding"))
        out.append(("fixed", "These are leads. Each needs a person to decide whether it matters."))
        rows = [
            [("text", row["severity"]), ("text", RULES[row["rule"]].title), ("code", row["file"]), ("code", row["id"])]
            for row in report["leads"]
        ]
        out.append(("table", (["Severity", "Result", "File or request", "ID"], rows)))
    out += _program_blocks(audit)
    out += _traffic_blocks(report["traffic"])
    out += _server_blocks(report["servers"])
    out += _coverage_blocks(report)
    out += _library_blocks(audit, report["weaknesses"])
    return out


def _server_blocks(servers: dict[str, Any]) -> list[tuple[str, Any]]:
    if not servers:
        return []
    rows = []
    for row in servers["servers"]:
        tls = row.get("tls") if isinstance(row.get("tls"), dict) else {}
        state = str(row.get("state"))
        rows.append(
            [
                ("code", row.get("host")),
                ("text", _SERVER_STATE.get(state, "Not checked")),
                ("text", tls.get("version")),
                ("text", str(tls.get("accepts_old_versions") or "").capitalize()),
                ("text", tls.get("certificate_ends")),
            ]
        )
    header = ["Host", "State", "TLS", "Accepts TLS 1.0 or 1.1", "Certificate ends"]
    return [("h2", "The app's servers"), ("table", (header, rows))]


def _library_blocks(audit: dict[str, Any], weaknesses: dict[str, Any]) -> list[tuple[str, Any]]:
    libraries = [row for row in audit.get("libraries", []) if isinstance(row, dict)]
    if not libraries:
        return []
    known = {
        tuple(row.get(name) for name in _LIBRARY): row["known"]
        for row in weaknesses.get("libraries", [])
        if isinstance(row.get("known"), list)
    }

    def looked_up(row: dict[str, Any]) -> str:
        found = known.get(tuple(row.get(name) for name in _LIBRARY))
        return "Not checked" if found is None else ", ".join(map(str, found[:20])) or "None listed"

    if known:
        about = (
            "Taken from the app's files. Some were compared with the OSV list of known weaknesses. That list does not "
            "cover CocoaPods, and a library without an entry can still have weaknesses."
        )
    else:
        about = "Taken from the app's files. They were not compared with a list of known weaknesses."
    rows = [[*(("code", row.get(name)) for name in _LIBRARY), ("text", looked_up(row))] for row in libraries]
    header = ["Name", "Version", "Kind", "Known weaknesses"]
    return [("h2", "Libraries in the app"), ("fixed", about), ("table", (header, rows))]


def _program_blocks(audit: dict[str, Any]) -> list[tuple[str, Any]]:
    program = audit.get("program") if isinstance(audit.get("program"), dict) else {}
    profile = audit.get("profile") if isinstance(audit.get("profile"), dict) else {}
    keychain = [row for row in audit.get("keychain") or [] if isinstance(row, dict)]
    out: list[tuple[str, Any]] = []
    if program:
        out += [("h2", "The app's program"), ("table", (["", ""], _facts(_program_rows(program), "code")))]
        if program.get("state") == "encrypted":
            out.append(
                (
                    "fixed",
                    "The program is encrypted, as in apps from the App Store. Its text could not be read, so nothing "
                    "is known about it.",
                )
            )
        else:
            out.append(("fixed", "This comes from names and text in the program. It does not show what the app does."))
    if profile:
        rows = [(name, profile.get(key)) for name, key in _PROFILE_ROWS]
        out += [("h3", "Signing profile"), ("table", (["", ""], _facts(rows, "code")))]
    if keychain:
        rows = [[("code", row.get(name)) for name in ("group", "class", "lock", "items")] for row in keychain]
        out += [("h3", "Keychain items"), ("table", (["Group", "Class", "Readable", "Items"], rows))]
    return out


_PROFILE_ROWS = (("Kind", "kind"), ("Name", "name"), ("Team", "team"), ("Expires", "expires"), ("Devices", "devices"))


def _program_rows(program: dict[str, Any]) -> list[tuple[str, Any]]:
    def listed(name: str) -> str:
        values = program.get(name)
        return ", ".join(map(str, values[:20])) if isinstance(values, list) else ""

    return [
        ("State", program.get("state")),
        ("Architecture", program.get("architecture")),
        ("Oldest iOS", program.get("minimum_ios")),
        ("Built with SDK", program.get("sdk")),
        ("Names that fit a jailbreak check", listed("jailbreak_marks") or "None seen"),
        ("Names of analysis tools", listed("analysis_tool_marks") or "None seen"),
        ("Names of protection products", listed("protection_marks") or "None seen"),
    ]


def _traffic_blocks(traffic: dict[str, Any]) -> list[tuple[str, Any]]:
    if not traffic:
        return []
    out: list[tuple[str, Any]] = [("h2", "Network traffic")]
    if traffic["blocked"]:
        out.append(
            (
                "fixed",
                "The phone refused the capture's certificate for the hosts marked as blocked. Most likely the app pins "
                "the server's certificate there. That traffic was not seen, so this report says nothing about it.",
            )
        )
    hosts = [
        [("code", row.get("host")), ("text", str(row.get("state")).capitalize()), ("text", str(row.get("requests")))]
        for row in traffic["hosts"]
    ]
    out.append(("table", (["Host", "State", "Requests"], hosts)))
    if endpoints := traffic["endpoints"]:
        rows = [
            [
                ("code", row.get("endpoint")),
                ("text", str(row.get("calls"))),
                ("text", ", ".join(map(str, row["statuses"])) if isinstance(row.get("statuses"), dict) else ""),
                ("text", ", ".join(map(str, row["sign_in"])) if isinstance(row.get("sign_in"), list) else "None seen"),
            ]
            for row in endpoints[:_MAX_ENDPOINTS]
        ]
        out += [("h3", "Endpoints"), ("table", (["Endpoint", "Calls", "Statuses", "Sign-in"], rows))]
        if len(endpoints) > _MAX_ENDPOINTS:
            out.append(("fixed", f"{len(endpoints) - _MAX_ENDPOINTS} more endpoints are not listed here."))
    if traffic["graphql"]:
        rows = [
            [("code", row.get("name")), *(("text", str(row.get(name))) for name in ("kind", "calls", "depth"))]
            for row in traffic["graphql"]
        ]
        out += [("h3", "GraphQL operations"), ("table", (["Name", "Kind", "Calls", "Depth"], rows))]
    trackers = [row for row in traffic.get("trackers") or [] if isinstance(row, dict)]
    if trackers:
        rows = [
            [
                ("code", row.get("host")),
                ("text", row.get("service")),
                ("text", str(row.get("requests"))),
                ("text", {True: "Yes", False: "No"}.get(row.get("declared"), "Not compared")),
            ]
            for row in trackers
        ]
        out += [
            ("h3", "Known tracking and analytics services"),
            ("table", (["Host", "Service", "Requests", "In a privacy file"], rows)),
        ]
    if traffic["documents"]:
        out.append(("fixed", "Descriptions of the API in OpenAPI form, without values, are in the session folder:"))
        out.append(("table", (["File"], [[("code", name)] for name in traffic["documents"]])))
    return out


def _comparison_blocks(comparison: dict[str, Any]) -> list[tuple[str, Any]]:
    rows = [
        [
            ("text", row["result"]),
            ("text", row.get("title") or "Untitled"),
            ("text", " ".join(filter(None, (row["earlier"], row["severity_before"]))) or "-"),
            ("text", " ".join(filter(None, (row["now"], row["severity_now"]))) or "-"),
        ]
        for row in comparison["rows"]
    ]
    version = comparison.get("version")
    return [
        ("h2", "Compared with an earlier audit"),
        (
            "table",
            (["", ""], _facts([("Earlier session", comparison["session"]), ("App version then", version)], "code")),
        ),
        ("table", (["Result", "Finding", "Then", "Now"], rows)) if rows else ("fixed", "Neither has findings."),
        ("fixed", "Not seen again does not mean fixed. Fixed is only said where someone checked and recorded it."),
    ]


def _finding_blocks(finding: dict[str, Any]) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = [("h3", f"{finding['id']}: {finding.get('title') or 'Untitled'}")]
    score = finding.get("cvss_score")
    out.append(
        (
            "table",
            (
                ["", ""],
                _facts(
                    [
                        ("Status", _STATUS[finding["status"]]),
                        ("Severity", finding.get("severity") or "Not given"),
                        ("MASVS", finding.get("masvs")),
                        ("CWE", finding.get("cwe")),
                        ("CVSS score", None if score is None else str(score)),
                    ]
                )
                + _facts([("CVSS vector", finding.get("cvss_vector")), ("Affected", finding.get("affected"))], "code"),
            ),
        )
    )
    if finding.get("summary"):
        out.append(("prose", finding["summary"]))
    for name, heading in (("details", "Details"), ("impact", "Impact")):
        out += [("h4", heading), ("prose", finding.get(name) or _NOT_DESCRIBED)]
    out.append(("h4", "Steps to reproduce"))
    steps = finding.get("steps") or []
    out.append(("steps", steps) if steps else ("fixed", _NOT_DESCRIBED))
    out += [("h4", "Fix"), ("prose", finding.get("fix") or _NOT_DESCRIBED)]
    if finding.get("workaround"):
        out += [("h4", "Until then"), ("prose", finding["workaround"])]
    out.append(("h4", "Evidence"))
    evidence = finding.get("evidence") or []
    rows = []
    for item in evidence:
        places = "; ".join(one_line(p) for p in item.get("places", [])[:10])
        rows.append([("code", item.get("source")), ("code", places), ("code", item.get("file")), *_sha(item)])
    header = ["From", "Where", "Saved as", "SHA-256"]
    out.append(("table", (header, rows)) if rows else ("fixed", "None."))
    return out


def _sha(item: dict[str, Any]) -> list[Span]:
    return [("code", item.get("sha256"))]


def _coverage_blocks(report: dict[str, Any]) -> list[tuple[str, Any]]:
    rows = [
        [
            ("text", row["control"]),
            ("text", row["title"]),
            ("text", _STATE[row["state"]]),
            ("text", "Some" if row["automatic_checks"] else "None"),
            ("text", " ".join(filter(None, (", ".join(row.get("findings", [])), row.get("note"))))),
        ]
        for row in report["controls"]
    ]
    out: list[tuple[str, Any]] = [
        ("h2", "What was covered"),
        ("fixed", MASVS_ATTRIBUTION),
        ("spans", [("text", "Source"), ("code", MASVS_SOURCE), ("text", "License"), ("code", MASVS_LICENSE)]),
        ("fixed", "Open means that nobody has said yet whether a control is met."),
        ("table", (["Control", "Requirement", "State", "Automatic checks", "Notes"], rows)),
    ]
    not_checked = [str(text) for text in report["audit"].get("not_checked", [])]
    if traffic := report["traffic"]:
        not_checked = [text for text in not_checked if not text.startswith("Network traffic")] + traffic["not_checked"]
        if not report["audit"]:
            not_checked.insert(0, "The app's files, settings and log lines")
    for name, text in (
        ("servers", "The app's servers, such as the TLS versions they accept: server_check was not used"),
        ("weaknesses", "Known weaknesses of the libraries: library_check was not used"),
    ):
        not_checked += report[name]["not_checked"] if report[name] else [text]
    if not_checked:
        out += [("h3", "Not checked"), ("list", not_checked)]
    return out


# MARK: Markdown

_MARKDOWN = re.compile(r"([\\`*_\[\]<>#|~&@$])")


def _md_text(value: Any) -> str:
    """Every sign with a meaning is escaped, and bare web addresses are broken so that they do not become links."""
    text = _MARKDOWN.sub(r"\\\1", one_line(value))
    text = re.sub(r"(?i)(https?|ftp):", r"\1\\:", text)
    text = re.sub(r"(?i)(www)\.", r"\1\\.", text)
    # Signs that start a list or a heading at the beginning of a line.
    text = re.sub(r"^([-+=])", r"\\\1", text)
    return re.sub(r"^(\d{1,9})([.)])", r"\1\\\2", text)


def _md_code(value: Any) -> str:
    text = one_line(value)
    if not text:
        return ""
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _md_span(span: Span) -> str:
    kind, value = span
    return _md_code(value) if kind == "code" else _md_text(value)


def _md_cell(span: Span) -> str:
    # In a table, a bar ends the cell even inside code. Prose has its bars escaped already.
    text = _md_span(span)
    return text.replace("|", r"\|") if span[0] == "code" else text


def _paragraphs(text: Any) -> list[str]:
    return [part for part in re.split(r"\n\s*\n", plain(text)) if part.strip()]


def to_markdown(report: dict[str, Any]) -> str:
    out: list[str] = []
    for kind, value in _blocks(report):
        if kind in ("h1", "h2", "h3", "h4"):
            out.append("#" * int(kind[1]) + " " + _md_text(value))
        elif kind == "fixed":
            out.append(value)
        elif kind == "spans":
            out.append(" ".join(_md_span(span) for span in value))
        elif kind == "prose":
            out += ["  \n".join(_md_text(line) for line in p.split("\n") if line.strip()) for p in _paragraphs(value)]
        elif kind == "steps":
            out.append("\n".join(f"{number}. {_md_text(step)}" for number, step in enumerate(value, 1)))
        elif kind == "list":
            out.append("\n".join(f"- {_md_text(item)}" for item in value))
        else:
            header, rows = value
            lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
            lines += ["| " + " | ".join(_md_cell(cell) for cell in row) + " |" for row in rows]
            out.append("\n".join(lines))
    return "\n\n".join(out) + "\n"


# MARK: HTML

_STYLE = """
body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1c1c1e;background:#fff}
h1{font-size:1.8rem}h2{margin-top:2.5rem;border-bottom:1px solid #d1d1d6;padding-bottom:.3rem}
h3{margin-top:2rem}h4{margin-bottom:.2rem}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.92rem}
th,td{border:1px solid #d1d1d6;padding:.4rem .6rem;text-align:left;vertical-align:top;overflow-wrap:break-word}
th{background:#f2f2f7}code{font:.9em ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
@media print{body{max-width:none;margin:0}h3{break-after:avoid}}
"""


def _html(value: Any) -> str:
    return html.escape(plain(value), quote=True)


def _html_span(span: Span) -> str:
    kind, value = span
    text = html.escape(one_line(value), quote=True)
    return f"<code>{text}</code>" if kind == "code" and text else text


def to_html(report: dict[str, Any]) -> str:
    out: list[str] = []
    for kind, value in _blocks(report):
        if kind in ("h1", "h2", "h3", "h4"):
            out.append(f"<{kind}>{html.escape(one_line(value), quote=True)}</{kind}>")
        elif kind == "fixed":
            out.append(f"<p>{_html(value)}</p>")
        elif kind == "spans":
            out.append("<p>" + " ".join(_html_span(span) for span in value) + "</p>")
        elif kind == "prose":
            out += [f"<p>{_html(part).replace(chr(10), '<br>')}</p>" for part in _paragraphs(value)]
        elif kind in ("steps", "list"):
            tag = "ol" if kind == "steps" else "ul"
            out.append(f"<{tag}>{''.join(f'<li>{_html(item)}</li>' for item in value)}</{tag}>")
        else:
            header, rows = value
            head = "".join(f"<th>{_html(name)}</th>" for name in header) if any(header) else ""
            body = "".join("<tr>" + "".join(f"<td>{_html_span(cell)}</td>" for cell in row) + "</tr>" for row in rows)
            out.append(f"<table>{f'<thead><tr>{head}</tr></thead>' if head else ''}<tbody>{body}</tbody></table>")
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html.escape(one_line(report['title']), quote=True)}</title>\n<style>{_STYLE}</style>\n"
        "</head>\n<body>\n" + "\n".join(out) + "\n</body>\n</html>\n"
    )


# MARK: SARIF 2.1.0

_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}
_LINE = re.compile(r"(?:^| )line (\d{1,9})(?:, character (\d{1,9}))?")


def _sarif_text(value: Any) -> str:
    # SARIF viewers turn [text](address) into links and {0} into arguments.
    return plain(value).translate(str.maketrans("[]{}", "()()")) or "Not described."


def _sarif_locations(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in evidence:
        # The label of a log or of the entitlements is not the name of a file.
        label = item.get("label") or ""
        # Neither is an endpoint, although it has slashes.
        name = one_line(label if "/" in label and not item.get("traffic") else item.get("file") or label)
        if not name:
            continue
        physical: dict[str, Any] = {"artifactLocation": {"uri": percent_encode(name.replace("\\", "/"), safe="/")}}
        line = next((m for place in item.get("places", []) if (m := _LINE.search(str(place)))), None)
        if line:
            physical["region"] = {"startLine": int(line[1])}
            if line[2]:
                physical["region"]["startColumn"] = int(line[2])
        out.append({"physicalLocation": physical})
    return out[:50]


def to_sarif(report: dict[str, Any]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    rows = [(finding, finding.get("evidence") or []) for finding in report["findings"]]
    rows += [
        (
            row | {"status": "lead"},
            [{**(row.get("saved") or {}), "label": row["file"], "places": [p.get("place") for p in row["places"]]}],
        )
        for row in report["leads"]
    ]
    for row, evidence in rows:
        title = row.get("title") or "Untitled"
        lead = next((RULES[r] for r in [row.get("rule"), *(e.get("rule") for e in evidence)] if r in RULES), None)
        rule_id = lead.id if lead else row.get("masvs") or "RECORDED-BY-HAND"
        if rule_id not in rules:
            text = lead.title if lead else "Recorded by hand"
            rules[rule_id] = {"id": rule_id, "shortDescription": {"text": text}}
            if lead:
                rules[rule_id] |= {"fullDescription": {"text": lead.details}, "help": {"text": lead.fix}}
        detail = row.get("summary") or row.get("details") or (lead.details if lead else None)
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": list(rules).index(rule_id),
            "level": "none" if row["status"] == "fixed" else _LEVEL.get(row.get("severity") or "", "warning"),
            "kind": "pass" if row["status"] == "fixed" else "review" if row["status"] == "lead" else "fail",
            "message": {"text": _sarif_text(f"{title}. {detail}" if detail else title)},
            "partialFingerprints": {"vphoneMcpId/v1": str(row["id"])},
            "properties": {
                "status": row["status"],
                "severity": row.get("severity"),
                "masvs": row.get("masvs"),
                "cwe": row.get("cwe"),
            },
        }
        # The format allows a level other than "none" only for results of the kind "fail".
        if result["kind"] != "fail":
            result["level"] = "none"
        if locations := _sarif_locations(evidence):
            result["locations"] = locations
        results.append(result)
    app = report["app"]
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vphone-mcp",
                        "version": report["server_version"],
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": f"vphone-mcp/{percent_encode(str(app.get('bundle_id')), safe='')}/"},
                "properties": {
                    "app": one_line(app.get("bundle_id")),
                    "appVersion": one_line(app.get("version")),
                    "session": report["session"],
                    "confirmedOnly": report["left_out"] is not None,
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"
