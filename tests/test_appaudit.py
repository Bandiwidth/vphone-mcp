"""The audit tools, from an app on the fake phone to the finished report."""

from __future__ import annotations

import json
import plistlib
import re
import sqlite3
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from vphone_mcp.appaudit import collect, database, report
from vphone_mcp.appaudit.ledger import Ledger
from vphone_mcp.appaudit.service import Audits
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_BUNDLE, DEMO_DATA, DEMO_SHARED, FakeGuest
from vphone_mcp.machines import Machines
from vphone_mcp.session import Session
from vphone_mcp.tools import Tools

APP = "com.example.demonotes"
DB = f"{DEMO_DATA}/Library/Application Support/accounts.sqlite"
DEMO_SECRETS = ("not-a-real", "not.a.real")
HOSTILE = (
    "# Fake heading\n\n<script>alert(1)</script> <img src=x onerror=alert(1)> [click](javascript:alert(1)) "
    "![i](https://evil.example/i.png) https://evil.example www.evil.example | cell | `tick` {0} \u202egnp.exe\x1b[31m\n"
    "---\n1. list\n- list\n\n```\nfence\n"
)


@pytest.fixture
def audits(tools: Tools) -> Audits:
    return Audits(tools)


def code_of(action, *args) -> str:
    with pytest.raises(PhoneError) as caught:
        action(*args)
    return caught.value.code


def record(audits: Audits, *, finding=None, status=None, evidence=None, steps=None, session=None, **texts) -> dict:
    severity, masvs = texts.pop("severity", None), texts.pop("masvs", None)
    score = texts.pop("cvss_score", None)
    return audits.finding_record(
        "alpha", APP, finding, status, severity, masvs, score, steps, evidence, texts, session
    )["finding"]


def write(audits: Audits, *, confirmed_only=False, earlier=None, session=None, title=None, summary=None) -> dict:
    result = audits.report_write("alpha", APP, title, summary, confirmed_only, earlier, session)
    return {kind: Path(file["path"]).read_text(encoding="utf-8") for kind, file in result["files"].items()} | {
        "result": result
    }


def lead(result: dict, title: str) -> str:
    return next(row["id"] for row in result["leads"] if row["title"].startswith(title))


def later(audits: Audits, machines: Machines) -> Audits:
    """The same server after a restart, with a new session in the same folder."""
    return Audits(Tools(machines, Session(audits.tools.session.root)))


# MARK: The whole way


def test_from_saved_files_to_report(audits: Audits, tools: Tools, guest: FakeGuest):
    collected = audits.app_collect("alpha", APP)
    assert collected["saved_files"] == 15 and collected["skipped"] == [] and collected["notes"] == []
    tools.logs_capture("alpha", 1, None, None, 100, None, None, None)
    asked = len(guest.requests)
    result = audits.app_audit("alpha", APP, None)
    assert {row["title"] for row in result["leads"]} >= {
        "App Transport Security is off for all domains",
        "The app can be debugged",
        "The app stores secrets in a database",
        "The app contains values that look like secrets",
        "The app writes secrets to the system log",
        "A required reason API is declared without a reason",
    }
    assert result["libraries"] == [
        {"name": "DemoKit", "version": "5.4.0", "kind": "CocoaPods"},
        {"name": "left-pad", "version": "1.1.0", "kind": "npm"},
    ]
    assert any("notes.sqlite" in text for text in result["not_checked"])

    database_view = audits.database_read("alpha", DB, "SELECT * FROM accounts", 10, None)
    assert database_view["rows"] == [{"id": 1, "email": "demo@example.com", "session_token": None}]
    finding = record(
        audits, evidence=[lead(result, "The app stores secrets in a data")], status="confirmed", steps=["Open it"]
    )
    assert finding["id"] == "F-001" and finding["severity"] == "Medium"
    covered = audits.coverage_set("alpha", APP, "MASVS-CODE-2", "no_issue_found", "It asks for updates.", None)
    status = audits.audit_status("alpha", APP, None, None)
    assert status["findings"][0]["missing"] == [] and status["leads_not_recorded_total"] == len(result["leads"]) - 1
    files = write(audits, summary="One problem was confirmed.")
    # Nothing after the collection and the log needed the phone.
    assert len(guest.requests) == asked

    for kind in ("markdown", "html", "sarif"):
        assert "The app stores secrets in a database" in files[kind]
    assert "One problem was confirmed." in files["html"] and "It asks for updates" in files["markdown"]
    assert "2.1.0" in files["markdown"] and "27.0.1" in files["markdown"]
    for output in (files["markdown"], files["html"], covered["control_attribution"]):
        assert "The OWASP Foundation" in output
        assert "https://creativecommons.org/licenses/by-sa/4.0/" in output
    everything = json.dumps([collected, result, database_view, finding, covered, status, files])
    index = "".join(p.read_text(encoding="utf-8") for p in tools.session.folder.glob("alpha/audits/*.jsonl"))
    for text in (everything, index):
        assert not [secret for secret in DEMO_SECRETS if secret in text]
        assert "corellium" not in text.casefold()
    assert not list(tools.session.folder.rglob(".work-*"))
    listed = audits.audits_list()["audits"]
    assert [(row["machine"], row["bundle_id"], row["findings"]) for row in listed] == [("alpha", APP, 1)]


def test_sarif_follows_the_format(audits: Audits):
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    record(audits, evidence=[lead(result, "A script")], status="confirmed")
    record(audits, title="By hand", severity="High", masvs="MASVS-AUTH-2")
    document = json.loads(write(audits)["sarif"])
    run = document["runs"][0]
    names = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert document["version"] == "2.1.0" and len(names) == len(set(names))
    for row in run["results"]:
        assert names[row["ruleIndex"]] == row["ruleId"]
        assert row["kind"] == "fail" or row["level"] == "none"
    script = next(row for row in run["results"] if row["ruleId"] == "CRYPTO-WEAK-CIPHER")
    assert script["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "DemoNotes.app/main.jsbundle"},
                "region": {"startLine": 1, "startColumn": 13},
            }
        }
    ]
    by_hand = next(row for row in run["results"] if row["ruleId"] == "MASVS-AUTH-2")
    assert by_hand["level"] == "error" and by_hand["properties"]["status"] == "hypothesis"
    assert not any("Demo Notes.app" in row for row in names)


# MARK: Collecting


def test_planted_links_are_not_followed(audits: Audits, guest: FakeGuest):
    secret = b'{"password": "hunter2secret"}'
    guest.files[f"{DEMO_DATA}/Library/linked/x.json"] = secret
    guest.links[f"{DEMO_DATA}/Library/linked"] = "/private/var/Keychains"
    guest.files[f"{DEMO_DATA}/Documents/file.json"] = secret
    guest.links[f"{DEMO_DATA}/Documents/file.json"] = "/private/var/Keychains/a.json"
    result = audits.app_collect("alpha", APP)
    reasons = {row["path"].rsplit("/", 1)[-1]: row["reason"] for row in result["skipped"]}
    assert "folder is a link" in reasons["x.json"] and "a link" in reasons["file.json"]
    pulled = [r["path"] for r in guest.requests if r["t"] == "pull"]
    assert pulled and not [path for path in pulled if path.endswith(("x.json", "file.json"))]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("bundle_path", "/private/var/mobile/Library/SMS"),
        ("bundle_path", "/private/var/../etc.app"),
        ("data_path", "/private/var/Keychains"),
        ("data_path", "/private/var/mobile/Library"),
        ("data_path", None),
    ],
)
def test_wrong_app_folders_are_left_alone(audits: Audits, guest: FakeGuest, name: str, value):
    app = next(app for app in guest.apps if app["bundle_id"] == APP)
    app[name] = value
    result = audits.app_collect("alpha", APP)
    assert result["app"][name] is None and name in result["notes"][0]
    roots = (DEMO_SHARED, DEMO_BUNDLE if name == "data_path" else DEMO_DATA)
    assert all(row["path"].startswith(roots) for row in result["files"]) and result["files"]


def test_limits_keep_the_important_files(audits: Audits, guest: FakeGuest, monkeypatch: pytest.MonkeyPatch):
    for number in range(20):
        guest.files[f"{DEMO_BUNDLE}/a{number:02d}.txt"] = b"x"
    guest.files[f"{DEMO_BUNDLE}/appconfig.json"] = b"x" * 2000
    monkeypatch.setattr(collect, "MAX_FILES", 5)
    monkeypatch.setattr(collect, "MAX_FILE_BYTES", 1000)
    result = audits.app_collect("alpha", APP)
    names = [row["path"].rsplit("/", 1)[-1] for row in result["files"]]
    assert len(names) == 5 and names[:2] == ["Info.plist", "PrivacyInfo.xcprivacy"]
    reasons = {row["path"].rsplit("/", 1)[-1]: row["reason"] for row in result["skipped"]}
    assert reasons["appconfig.json"].startswith("larger") and reasons["a01.txt"] == "more than 5 files"
    assert any("found but not saved" in text for text in audits.app_audit("alpha", APP, None)["not_checked"])


def test_wal_of_an_older_database_is_not_used(audits: Audits, tools: Tools, guest: FakeGuest, tmp_path: Path):
    live = tmp_path / "live.db"
    connection = sqlite3.connect(live)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("CREATE TABLE t (a)")
    connection.execute("INSERT INTO t VALUES (1)")
    connection.commit()
    path = f"{DEMO_DATA}/Library/live.db"
    guest.files[path], guest.files[path + "-wal"] = live.read_bytes(), (tmp_path / "live.db-wal").read_bytes()
    connection.close()
    audits.app_collect("alpha", APP)
    found = audits.database_read("alpha", path, "SELECT a FROM t", 5, None)
    assert found["rows"] == [{"a": 1}] and found["includes_wal"]
    tools.file_pull("alpha", path)
    assert audits.database_read("alpha", path, None, 5, None)["includes_wal"] is False


def test_an_unreachable_phone_ends_the_collection(audits: Audits, guest: FakeGuest):
    guest.method_faults["files.read"] = "garbage"
    with pytest.raises(PhoneError):
        audits.app_collect("alpha", APP)
    assert code_of(audits.app_audit, "alpha", APP, None) == "nothing_collected"


# MARK: Findings and coverage


def test_findings_need_what_they_claim(audits: Audits, tools: Tools):
    assert code_of(record_code := lambda: record(audits, title="x")) == "nothing_collected"
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    assert record_code()["status"] == "hypothesis"
    for wrong in (
        {"title": "x", "status": "confirmed"},
        {"title": ""},
        {"title": "x", "masvs": "MASVS-NETWORK-9"},
        {"title": "x", "cwe": "312"},
        {"title": "x", "cvss_vector": "high"},
        {"title": "x", "earlier_id": "../F-001"},
        {"title": "x", "severity": "Terrible"},
    ):
        assert code_of(lambda wrong=wrong: record(audits, **wrong)) == "invalid_value"
    for evidence in ("L-0000000000", "alpha/files/../../../x", str(Path(sys.executable)), "/etc/passwd"):
        assert code_of(lambda e=evidence: record(audits, title="x", evidence=[e])) == "evidence_not_found"
    assert code_of(lambda: record(audits, finding="F-099", title="x")) == "finding_not_found"

    shot = tools.screenshot("alpha", False)[0]["artifact"]["path"]
    finding = record(audits, title="Seen", status="confirmed", evidence=[shot, f"{DEMO_BUNDLE}/Info.plist", DB])
    assert finding["evidence"] == 3 and finding["id"] == "F-002"
    # A change keeps every other field.
    first = lead(result, "The app can be")
    record(audits, evidence=[first], impact="Mine", cvss_score=5.5)
    record(audits, finding="F-003", status="fixed", severity="Low")
    full = audits.audit_status("alpha", APP, "F-003", None)["finding"]
    assert (full["impact"], full["severity"], full["status"], full["cvss_score"]) == ("Mine", "Low", "fixed", 5.5)
    assert full["masvs"] == "MASVS-RESILIENCE-4" and full["evidence"][0]["id"] == first


def test_secrets_in_notes_are_not_stored(audits: Audits, tools: Tools):
    audits.app_collect("alpha", APP)
    leak = "Signed in with password=hunter2secret"
    record(audits, title=leak, details=leak, steps=[leak])
    audits.coverage_set("alpha", APP, "MASVS-AUTH-1", "no_issue_found", leak, None)
    ledger = (tools.session.folder / "alpha" / "audits" / f"app-{APP}.jsonl").read_text(encoding="utf-8")
    assert "hunter2secret" not in ledger and ledger.count("[REDACTED]") == 4
    assert "hunter2secret" not in json.dumps(write(audits, title=leak, summary=leak))


def test_an_audit_never_closes_a_control(audits: Audits):
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)

    def state(control: str) -> dict:
        rows = audits.audit_status("alpha", APP, None, None)["controls"]
        assert len(rows) == 24
        return next(row for row in rows if row["control"] == control)

    assert {row["state"] for row in audits.audit_status("alpha", APP, None, None)["controls"]} == {"open"}
    assert state("MASVS-STORAGE-1")["automatic_checks"] and state("MASVS-STORAGE-1")["leads"]
    for missing in (None, " "):
        assert code_of(audits.coverage_set, "alpha", APP, "MASVS-CODE-4", "no_issue_found", missing, None)
    audits.coverage_set("alpha", APP, "MASVS-CODE-4", "no_issue_found", "Tried 20 inputs", None)
    assert state("MASVS-CODE-4")["state"] == "no_issue_found"
    record(audits, title="A problem", masvs="MASVS-CODE-4")
    assert state("MASVS-CODE-4")["state"] == "has_findings"
    record(audits, finding="F-001", status="retracted")
    assert state("MASVS-CODE-4")["state"] == "no_issue_found"
    audits.coverage_set("alpha", APP, "MASVS-CODE-4", "open", None, None)
    assert state("MASVS-CODE-4")["state"] == "open"


def test_damaged_audit_file(audits: Audits, tools: Tools):
    audits.app_collect("alpha", APP)
    record(audits, title="First")
    path = tools.session.folder / "alpha" / "audits" / f"app-{APP}.jsonl"
    with path.open("ab") as stream:
        stream.write(
            b'{"type": "finding", "id": "F-9", "status": "confirmed"}\n[1]\n{"type": "coverage"}\n{"type": "fin'
        )
    status = audits.audit_status("alpha", APP, None, None)
    assert status["findings_total"] == 1 and "4 damaged" in status["warning"]
    assert record(audits, title="Second")["id"] == "F-002"
    assert audits.audit_status("alpha", APP, None, None)["findings_total"] == 2


# MARK: Sessions


def test_machines_outside_the_allowlist_are_refused(audits: Audits, guest: FakeGuest):
    for name in ("secret-phone", "../alpha", ""):
        for call in (
            (audits.app_collect, name, APP),
            (audits.app_audit, name, APP, None),
            (audits.database_read, name, "/x", None, 5, None),
            (audits.audit_status, name, APP, None, None),
            (audits.finding_record, name, APP, None, None, None, None, None, None, None, {"title": "x"}, None),
            (audits.coverage_set, name, APP, "MASVS-CODE-1", "open", None, None),
            (audits.report_write, name, APP, None, None, False, None, None),
        ):
            assert code_of(*call) == "machine_not_allowed"
    assert guest.requests == [] and not audits.tools.session.folder.exists()
    assert audits.audits_list() == {"audits": [], "unreadable": 0}


def test_audits_of_other_machines_are_not_listed(audits: Audits):
    audits.app_collect("alpha", APP)
    folder = audits.tools.session.folder
    (folder / "alpha").rename(folder / "secret-phone")
    assert audits.audits_list()["audits"] == []


@pytest.mark.parametrize("name", ["", "..", "../x", "20260101T000000Z-abcdef", "audit.jsonl", "C:\\Windows"])
def test_only_real_sessions_open(audits: Audits, name: str):
    audits.app_collect("alpha", APP)
    assert code_of(audits.app_audit, "alpha", APP, name) == "session_not_found"


def test_strange_sessions_are_refused(audits: Audits, tmp_path: Path):
    root = audits.tools.session.root
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "session.json").write_text('{"format": "vphone-mcp-session/1"}', encoding="utf-8")
    root.mkdir(exist_ok=True)
    link, other = root / "20260101T000000Z-aaaaaa", root / "20260101T000000Z-bbbbbb"
    make_link(link, outside)
    other.mkdir()
    (other / "session.json").write_text('{"format": "something-else/1"}', encoding="utf-8")
    assert code_of(Session.open, root, link.name) == "unsafe_session"
    assert code_of(Session.open, root, other.name) == "unknown_format"
    assert audits.audits_list() == {"audits": [], "unreadable": 2}


def make_link(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_index_cannot_point_out_of_the_session(audits: Audits, tools: Tools, tmp_path: Path):
    audits.app_collect("alpha", APP)
    outside = tmp_path / "outside.txt"
    outside.write_text("private", encoding="utf-8")
    index = tools.session.folder / "artifacts.jsonl"
    for name in ("../../outside.txt", str(outside), "alpha/../../../outside.txt", "session.json"):
        row = {"machine": "alpha", "tool": "x", "source": DB, "file": name}
        with index.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row) + "\n")
        assert code_of(audits.database_read, "alpha", DB, None, 5, None) in ("unsafe_session", "evidence_missing")
    make_link(tools.session.folder / "alpha" / "linked", tmp_path)
    with index.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row | {"file": "alpha/linked/outside.txt"}) + "\n")
    assert code_of(audits.database_read, "alpha", DB, None, 5, None) == "unsafe_session"


def test_changed_evidence_is_noticed(audits: Audits, tools: Tools):
    audits.app_collect("alpha", APP)
    record(audits, title="x", evidence=[DB])
    saved = next(tools.session.folder.glob("alpha/files/*accounts.sqlite"))
    saved.write_bytes(saved.read_bytes() + b"x")
    assert code_of(audits.database_read, "alpha", DB, None, 5, None) == "evidence_changed"
    assert code_of(lambda: write(audits)) == "evidence_changed"
    assert any("changed after" in text for text in audits.app_audit("alpha", APP, None)["not_checked"])


# MARK: Comparing


def test_comparison_with_an_earlier_session(audits: Audits, machines: Machines, guest: FakeGuest):
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    old = audits.tools.session.id
    titles = {
        "still": "App Transport",
        "less": "The app can be",
        "gone": "A script",
        "unrecorded": "The app stores secrets in a data",
        "fixed": "The app registers",
        "unsure": "The app's Documents",
    }
    for start in titles.values():
        record(audits, evidence=[lead(result, start)], status="confirmed")

    # The same app, installed again in another folder, without the script.
    new_bundle = DEMO_BUNDLE.replace("DEMO-0001", "DEMO-0002")
    guest.files = {k.replace(DEMO_BUNDLE, new_bundle): v for k, v in guest.files.items() if "jsbundle" not in k}
    app = next(app for app in guest.apps if app["bundle_id"] == APP)
    app |= {"bundle_path": new_bundle, "version": "2.2.0"}
    now = later(audits, machines)
    now.app_collect("alpha", APP)
    again = now.app_audit("alpha", APP, None)
    record(now, evidence=[lead(again, titles["still"])], status="confirmed")
    record(now, evidence=[lead(again, titles["less"])], status="confirmed", severity="Low")
    record(now, title="Shorter name", status="fixed", earlier_id="F-005")
    record(now, evidence=[lead(again, titles["unsure"])])
    record(now, title="Another", severity="Low")
    rows = {r["earlier"] or "new": r["result"] for r in comparison(now, old, machines)}
    assert rows == {
        "F-001": "Still there",
        "F-002": "Less severe",
        "F-003": "Not seen again",
        "F-004": "Still there",
        "F-005": "Fixed",
        "F-006": "Seen again, not confirmed",
        "new": "New",
    }
    files = write(now, earlier=old)
    assert "Not seen again does not mean fixed" in files["markdown"] and old in files["html"]
    assert "2.1.0" in files["html"] and "2.2.0" in files["html"]
    assert code_of(lambda: write(now, earlier=now.tools.session.id)) == "invalid_value"
    assert [row["session"] for row in now.audits_list()["audits"]].count(old) == 1


def comparison(now: Audits, old: str, machines: Machines) -> list[dict]:
    from vphone_mcp.appaudit.ledger import compare

    return compare(now.ledger("alpha", APP, old), now.ledger("alpha", APP, None))


def test_an_earlier_session_can_go_on(audits: Audits, machines: Machines):
    audits.app_collect("alpha", APP)
    old = audits.tools.session.id
    now = later(audits, machines)
    assert code_of(now.app_audit, "alpha", APP, None) == "nothing_collected"
    result = now.app_audit("alpha", APP, old)
    assert record(now, evidence=[lead(result, "The app can be")], session=old)["id"] == "F-001"
    files = write(now, session=old)
    path = Path(files["result"]["files"]["html"]["path"])
    assert path.is_relative_to(audits.tools.session.folder.resolve())
    numbers = [p.name.split("-")[0] for p in audits.tools.session.folder.glob("alpha/*/[0-9]*")]
    assert len(numbers) == len(set(numbers))
    assert not now.tools.session.folder.exists()


# MARK: Reports


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: set[str] = set()
        self.attributes: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.tags.add(tag)
        self.attributes |= {name for name, _ in attrs}


def test_hostile_text_stays_text(audits: Audits, guest: FakeGuest):
    name = "x`|<img src=x>](http:"
    guest.files[f"{DEMO_BUNDLE}/{name}.json"] = json.dumps({HOSTILE: {"api_key": "hunter2secret99"}}).encode()
    app = next(app for app in guest.apps if app["bundle_id"] == APP)
    app |= {"name": HOSTILE, "version": HOSTILE}
    info = plistlib.loads(guest.files[f"{DEMO_BUNDLE}/Info.plist"])
    info["CFBundleURLTypes"] = [{"CFBundleURLSchemes": [HOSTILE]}]
    guest.files[f"{DEMO_BUNDLE}/Info.plist"] = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    hostile_lead = next(row["id"] for row in result["leads"] if "x`" in row["file"])
    texts = dict.fromkeys(("title", "summary", "details", "impact", "fix", "workaround", "affected"), HOSTILE)
    record(audits, evidence=[hostile_lead], status="confirmed", steps=[HOSTILE, "- x"], **texts)
    audits.coverage_set("alpha", APP, "MASVS-CODE-4", "no_issue_found", HOSTILE, None)
    files = write(audits, title=HOSTILE, summary=HOSTILE)
    for kind in ("markdown", "html", "sarif"):
        assert "hunter2secret99" not in files[kind]
        assert not re.search("[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", files[kind])

    page = Page()
    page.feed(files["html"])
    allowed = "html head meta title style body h1 h2 h3 h4 p br table thead tbody tr th td code ol ul li"
    assert page.tags <= set(allowed.split())
    assert page.attributes <= {"lang", "charset", "http-equiv", "content", "name"}
    assert "default-src 'none'" in files["html"]

    # Outside of code spans, no sign that Markdown acts on is left without a backslash.
    prose = re.sub(r"(?<!\\)(`+)(?!`).*?(?<!`)\1(?!`)", "", files["markdown"])
    assert not re.search(r"(?<!\\)[<>\[\]`~]", prose)
    assert not re.search(r"https?:|www\.", prose)
    headings = [line for line in files["markdown"].splitlines() if re.match(r"\s*#", line)]
    assert (
        not [line for line in headings if line.startswith("# Fake")] and len([h for h in headings if h[1] == " "]) == 1
    )
    assert not [line for line in files["markdown"].splitlines() if re.match(r"\s*(-{3,}|={3,}|`{3,})", line)]
    for block in files["markdown"].split("\n\n"):
        if block.startswith("|"):
            assert len({len(re.findall(r"(?<!\\)\|", line)) for line in block.splitlines()}) == 1, block

    for row in json.loads(files["sarif"])["runs"][0]["results"]:
        assert not set("[]{}") & set(row["message"]["text"])
        for location in row.get("locations", []):
            uri = location["physicalLocation"]["artifactLocation"]["uri"]
            assert re.fullmatch(r"[A-Za-z0-9._~%/-]+", uri) and not uri.startswith("/")


def test_confirmed_only(audits: Audits):
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    record(audits, evidence=[lead(result, "The app can be")], status="confirmed")
    record(audits, title="Only a guess")
    record(audits, title="Wrong idea", status="retracted")
    files = write(audits, confirmed_only=True)
    for kind in ("markdown", "html", "sarif"):
        assert "The app can be debugged" in files[kind]
        assert "Only a guess" not in files[kind] and "Wrong idea" not in files[kind]
    assert files["result"]["left_out"] == {"unconfirmed": 1, "leads": len(result["leads"]) - 1}
    assert "Left out" in files["markdown"] and len(json.loads(files["sarif"])["runs"][0]["results"]) == 1
    files = write(audits)
    assert "Only a guess" in files["markdown"] and "Not confirmed yet: 1 of 2" in files["markdown"]
    assert "Wrong idea" not in files["markdown"] and files["result"]["incomplete_findings"]["F-002"]


def test_a_report_without_findings_does_not_say_safe(audits: Audits, guest: FakeGuest):
    guest.files = {f"{DEMO_BUNDLE}/Info.plist": plistlib.dumps({"CFBundleExecutable": "DemoNotes"})}
    guest.overrides["apps.info"] = lambda _: {"bundle_id": APP, "name": "Demo", "bundle_path": DEMO_BUNDLE}
    audits.app_collect("alpha", APP)
    result = audits.app_audit("alpha", APP, None)
    assert [row["title"] for row in result["leads"]] == ["The app has no privacy manifest of its own"]
    text = write(audits)["markdown"]
    assert "does not prove that the app is safe" in text and text.count("| Open |") == 24
    assert "Entitlements: the phone gave none" in text


def test_code_spans_survive_backticks():
    for text in ("a", "`", "``a`", "a|b", " x "):
        span = report._md_code(text)
        fence = re.match(r"`+", span)[0]
        assert span.endswith(fence) and fence not in re.findall(r"`+", text)


def test_two_servers_do_not_share_a_number(audits: Audits, machines: Machines):
    from concurrent.futures import ThreadPoolExecutor

    audits.app_collect("alpha", APP)
    others = [later(audits, machines) for _ in range(4)]
    session = audits.tools.session.id
    with ThreadPoolExecutor(8) as pool:
        ids = list(pool.map(lambda n: record(others[n % 4], title=f"t{n}", session=session)["id"], range(24)))
    assert len(set(ids)) == 24
    assert len(Ledger(audits.tools.session, "alpha", APP).findings) == 24


def test_database_errors(audits: Audits, tools: Tools, monkeypatch: pytest.MonkeyPatch):
    assert code_of(audits.database_read, "alpha", DB, None, 5, None) == "not_saved"
    tools.file_pull("alpha", f"{DEMO_BUNDLE}/config.json")
    assert code_of(audits.database_read, "alpha", f"{DEMO_BUNDLE}/config.json", None, 5, None) == "not_a_database"
    assert code_of(audits.database_read, "alpha", "/var/Keychains/keychain-2.db", None, 5, None) == "path_denied"
    tools.file_pull("alpha", DB)
    monkeypatch.setattr(database, "MAX_DATABASE_BYTES", 10)
    assert code_of(audits.database_read, "alpha", DB, None, 5, None) == "file_too_large"
