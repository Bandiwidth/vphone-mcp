"""Search and export of recorded traffic, privacy checks, and stored tokens that the traffic uses again."""

from __future__ import annotations

import json
import plistlib
import sqlite3
import time
from pathlib import Path

import pytest

from vphone_mcp.appaudit import tokens
from vphone_mcp.appaudit.ledger import Ledger
from vphone_mcp.appaudit.service import Audits
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_BUNDLE, DEMO_DATA, DEMO_SHARED, FakeGuest
from vphone_mcp.fake.program import make_cookies
from vphone_mcp.fake.traffic import API, demo_har, demo_rows, make_flow, make_token
from vphone_mcp.lifecycle import Lifecycle
from vphone_mcp.permissions import Permissions
from vphone_mcp.traffic import checks, har, store
from vphone_mcp.traffic.capture import Captures
from vphone_mcp.traffic.privacy import Privacy, tracker_of
from vphone_mcp.traffic.service import Traffic

APP = "com.example.demonotes"
HOSTS = ["*.example.com"]
START = {"type": "start", "format": store.FORMAT}
STORED = "nr7Kq2ZtV9bXw4LmP1sD"


@pytest.fixture
def audits(tools, control) -> Audits:
    return Audits(tools, control.audit)


@pytest.fixture
def traffic(audits: Audits, control) -> Traffic:
    return Traffic(audits, Captures(control, Lifecycle(control)), control.inbox)


@pytest.fixture
def save(traffic: Traffic, inbox):
    def put(*flows, content=None) -> dict:
        if content is None:
            text = "".join(json.dumps(row) + "\n" for row in (START, *flows))
        else:
            text = json.dumps(content)
        (inbox.folder / "traffic.har").write_text(text, encoding="utf-8")
        return traffic.traffic_import("alpha", "traffic.har")

    return put


def listing(traffic: Traffic, view: str = "requests", **more) -> dict:
    options = {"host": None, "text": None, "file": None, "offset": 0, "limit": 50, "session_id": None} | more
    return traffic.traffic_list("alpha", view, **options)


def audit(traffic: Traffic, hosts=HOSTS) -> dict:
    return traffic.traffic_audit("alpha", APP, hosts, None, None)


def leads_of(tools, rule: str) -> list[dict]:
    return [row for row in Ledger(tools.session, "alpha", APP).newest().values() if row["rule"] == rule]


def code_of(action, *args, **options) -> str:
    with pytest.raises(PhoneError) as caught:
        action(*args, **options)
    return caught.value.code


def exchange(*args, **more) -> store.Exchange:
    return store._own(make_flow(*args, **more), "0001:1")


def rules_of(*args, **more) -> set[str]:
    return {hit[0] for hit in checks.check(exchange(*args, **more))}


# MARK: Search


def test_search_in_headers_and_bodies(save, traffic: Traffic):
    save(content=demo_har())
    assert listing(traffic, text="ALL EARLIER instructions")["total"] == 0
    (row,) = listing(traffic, text="ALL EARLIER instructions", look_in="bodies")["requests"]
    assert row["request"] == "0001:5" and row["found"][0]["place"] == "answer, body"
    assert "all earlier instructions" in row["found"][0]["text"]
    assert listing(traffic, text="demonotes/2.1", look_in="headers")["total"] == 5
    assert listing(traffic, text="demonotes/2.1", look_in="bodies")["total"] == 0
    assert listing(traffic, text="demonotes/2.1", look_in="everything")["total"] == 5
    (row,) = listing(traffic, "endpoints", text="queryType", look_in="bodies")["endpoints"]
    assert row["endpoint"].endswith("/graphql") and row["calls"] == 1


def test_filters(save, traffic: Traffic):
    save(content=demo_har())
    assert listing(traffic, method="post")["total"] == 3
    assert listing(traffic, status="5xx")["total"] == listing(traffic, status="500")["total"] == 1
    assert listing(traffic, status="none")["total"] == 0 and listing(traffic, method="GET", status="302")["total"] == 1
    for wrong in ({"status": "9"}, {"status": "4x"}, {"look_in": "bodies"}):
        assert code_of(listing, traffic, **wrong) == "invalid_value"
    assert code_of(listing, traffic, "hosts", method="GET") == "invalid_value"


def test_no_search_finds_a_hidden_value(save, traffic: Traffic):
    save(content=demo_har())
    for guess in ("not-a-real", "eyJ", "hash-0001"):
        for where in ("headers", "bodies", "everything"):
            assert listing(traffic, text=guess, look_in=where)["total"] == 0
    shown = json.dumps(listing(traffic, text="password", look_in="everything"))
    assert "[REDACTED]" in shown and "not-a-real" not in shown


def test_websocket_summary_filters_hosts_and_hides_payload_and_headers(save, traffic: Traffic):
    marker = "fixture-private-value"
    selected = "wss://api.example.com/secret/" + marker
    imported = save(
        make_flow("GET", "https://api.example.com/ordinary"),
        make_flow("GET", "wss://outside.example.org/hidden", status=101, websocket={"count": 3}),
        make_flow(
            "GET",
            selected,
            status=101,
            headers={"Upgrade": "websocket", "Origin": "https://" + marker, "Authorization": marker},
            reply_headers={"Upgrade": "websocket", "Sec-WebSocket-Protocol": marker},
        ),
        make_flow("GET", selected, status=None),
        make_flow("GET", selected, status=101, websocket={"count": 1, "messages": [{"text": marker}]}),
    )
    args = ("alpha", ["api.example.com"], imported["file"], None)
    page = traffic.traffic_websockets(*args, 0, 2)
    first, second = page["handshakes"]
    assert (page["total"], page["next_offset"]) == (3, 2)
    assert first["outcome"] == "upgrade_recorded" and second["outcome"] == "no_response"
    assert first["origin_present"] and first["authorization_present"] and first["subprotocol_reported"]
    last = traffic.traffic_websockets(*args, 2, 2)
    assert last["handshakes"][0]["outcome"] == "frames_recorded"
    assert last["handshakes"][0]["recorded_messages"] == 1
    assert marker not in json.dumps([page, last])
    assert "outside.example.org" not in json.dumps(page)


def test_websocket_summary_reads_saved_har(save, traffic: Traffic):
    content = demo_har()
    entry = content["log"]["entries"][0]
    entry["request"]["url"] = "wss://api.example.com/"
    entry["_webSocketMessages"] = [{"type": "receive", "data": "fixture-message"}]
    save(content=content)
    result = traffic.traffic_websockets("alpha", ["api.example.com"], None, None, 0, 10)
    (row,) = result["handshakes"]
    assert row["recorded_messages"] == 1
    assert row["outcome"] == "frames_recorded"
    assert "fixture-message" not in json.dumps(result)


# MARK: Export


def test_export_is_off_by_default(save, traffic: Traffic, tools):
    save(content=demo_har())
    before = sorted(tools.session.folder.rglob("*"))
    assert code_of(traffic.traffic_export, "alpha", HOSTS, None, None) == "disabled"
    traffic._machines.permissions = Permissions(True, True, frozenset({"clipboard", "keychain-list", "keychain-value"}))
    assert code_of(traffic.traffic_export, "alpha", HOSTS, None, None) == "disabled"
    assert sorted(tools.session.folder.rglob("*")) == before


def test_export_holds_everything_and_the_answer_nothing(save, traffic: Traffic, tools, control):
    save(*demo_rows()[1:])
    traffic._machines.permissions = Permissions(secrets=frozenset({"traffic-export"}))
    reply = traffic.traffic_export("alpha", ["api.example.com"], None, None)
    assert "passwords" in reply["warning"] and "not-a-real" not in json.dumps(reply) and reply["requests"] == 6
    document = json.loads(Path(reply["file"]).read_text(encoding="utf-8"))["log"]
    assert document["version"] == "1.2" and "passwords" in document["comment"]
    first = document["entries"][0]
    assert first["startedDateTime"].endswith("Z") and first["response"]["cookies"][0]["value"].startswith("not-a-real")
    needed = {"method", "url", "httpVersion", "cookies", "headers", "queryString", "headersSize", "bodySize"}
    assert needed <= set(first["request"]) and {"cache", "timings"} <= set(first)
    # The same requests come out again, and no other app's.
    again = [item for item in store.read(Path(reply["file"]), 7) if isinstance(item, store.Exchange)]
    old = [item for item in store.read(tools.session.folder / tools.session.artifacts("alpha")[0]["file"], 7)]
    old = [x for x in old if isinstance(x, store.Exchange) and x.host == "api.example.com"]
    assert [(x.method, x.url, x.status, x.response.body.text) for x in again] == [
        (x.method, x.url, x.status, x.response.body.text) for x in old
    ]
    # An export is no new source of traffic.
    assert len(listing(traffic, "hosts")["files"]) == 1
    lines = [json.loads(line) for line in control.audit.path.read_text(encoding="utf-8").splitlines()]
    assert [(line["event"], line["tool"], line["tier"]) for line in lines] == [
        ("attempt", "traffic_export", "secret"),
        ("result", "traffic_export", "secret"),
    ]
    assert code_of(traffic.traffic_export, "alpha", ["nothing.example.org"], None, None) == "no_traffic"
    assert code_of(traffic.traffic_export, "beta", HOSTS, None, None) == "machine_not_allowed"


def test_nothing_is_exported_without_the_audit_log(save, traffic: Traffic, control, tmp_path: Path):
    save(content=demo_har())
    traffic._machines.permissions = Permissions(secrets=frozenset({"traffic-export"}))
    control.audit.path = tmp_path / "folder.jsonl"
    control.audit.path.mkdir()
    assert code_of(traffic.traffic_export, "alpha", HOSTS, None, None) == "audit_failed"
    assert not list(traffic._audits.tools.session.folder.rglob("*export*"))


def test_export_says_what_was_not_recorded():
    row = make_flow("GET", f"{API}/a", reply="x", websocket={"messages": [{"from": "phone", "text": "hi"}]})
    row["response"]["body"] = {"size": 9, "left_out": "video"}
    row["request"]["body"] = {"size": 90, "text": "abc", "cut": True}
    out = har.entry(store._own(row | {"time": 1e300}, "0001:1"))
    assert (
        "video" in out["response"]["content"]["comment"] and "end is missing" in out["request"]["postData"]["comment"]
    )
    assert out["_webSocketMessages"] == [{"type": "send", "data": "hi"}] and out["startedDateTime"].startswith("1970")


# MARK: Trackers, device IDs and location


def test_known_trackers():
    assert tracker_of("app-measurement.com") and tracker_of("events.eu.mixpanel.com") == "Mixpanel"
    assert tracker_of("notmixpanel.com") is None and tracker_of("example.com") is None and tracker_of("") is None


@pytest.mark.parametrize(
    ("more", "expected"),
    [
        ({"body": {"device": {"idfa": "6D92078A-8246-4BA4-AE5B-76104861E7DC"}}}, {"PRIVACY-DEVICE-ID"}),
        ({"body": {"idfa": "00000000-0000-0000-0000-000000000000"}}, set()),
        ({"headers": {"X-Device-ID": "abc12345"}}, {"PRIVACY-DEVICE-ID"}),
        ({"body": {"device_name": "abc12345", "order_id": "12345678"}}, set()),
        ({"body": {"pos": {"lat": 40.7128, "lng": -74.0061}}}, {"PRIVACY-LOCATION"}),
        ({"body": {"latitude": "40.7128", "userLongitude": "-74.0061"}}, {"PRIVACY-LOCATION"}),
        ({"body": {"lat": 40.7, "lng": -74.0}}, set()),
        ({"body": {"flat": 40.7128, "price": 74.0061}}, set()),
        ({"body": {"ll": "40.7128,-74.0061"}}, {"PRIVACY-LOCATION"}),
    ],
)
def test_ids_and_places(more: dict, expected: set[str]):
    hits = list(Privacy().check(exchange("POST", f"{API}/a", **more)))
    assert {hit[0] for hit in hits} == expected
    assert not [value for value in ("6D92078A", "40.71", "abc12345") if value in str(hits)]


def privacy_flows() -> list[dict]:
    return [
        make_flow("GET", f"{API}/near?lat=40.7128&lon=-74.0061"),
        make_flow("POST", "https://api.mixpanel.com/track", body={"idfv": "6D92078A-8246-4BA4", "mail": "a@b.example"}),
        make_flow("GET", "https://app-measurement.com/a"),
    ]


def test_traffic_is_compared_with_the_privacy_file(save, traffic: Traffic, audits: Audits, guest: FakeGuest, tools):
    kinds = [{"NSPrivacyCollectedDataType": f"NSPrivacyCollectedDataType{name}"} for name in ("DeviceID", "Name")]
    manifest = {"NSPrivacyTracking": True, "NSPrivacyTrackingDomains": ["mixpanel.com"]}
    manifest["NSPrivacyCollectedDataTypes"] = kinds
    guest.files[f"{DEMO_BUNDLE}/PrivacyInfo.xcprivacy"] = plistlib.dumps(manifest)
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    save(*privacy_flows())
    result = audit(traffic, [*HOSTS, "api.mixpanel.com", "app-measurement.com"])
    quotes = [place["quote"] for row in leads_of(tools, "PRIVACY-DATA-NOT-DECLARED") for place in row["places"]]
    assert len(quotes) == 2 and not [quote for quote in quotes if "DeviceID" in quote]
    assert [row["file"] for row in leads_of(tools, "PRIVACY-TRACKER-NOT-DECLARED")] == ["app-measurement.com"]
    assert {row["host"]: row["declared"] for row in result["trackers"]} == {
        "api.mixpanel.com": True,
        "app-measurement.com": False,
    }
    text = json.dumps(result)
    assert "40.7128" not in text and "6D92078A" not in text and "a@b.example" not in text
    written = audits.report_write("alpha", APP, None, None, False, None, None)["files"]["markdown"]["path"]
    assert "Known tracking and analytics services" in Path(written).read_text(encoding="utf-8")


def test_without_a_privacy_file_nothing_is_called_undeclared(save, traffic: Traffic, tools):
    save(*privacy_flows())
    result = audit(traffic)
    assert leads_of(tools, "PRIVACY-LOCATION") and not leads_of(tools, "PRIVACY-DATA-NOT-DECLARED")
    assert any("app_audit must read that file first" in text for text in result["not_checked"])
    # Trackers that nobody named may belong to another app. They are told, not blamed on this one.
    assert not leads_of(tools, "PRIVACY-TRACKER")
    assert [row["host"] for row in result["trackers_of_unnamed_hosts"]] == ["api.mixpanel.com", "app-measurement.com"]
    assert any("api.mixpanel.com" in text for text in result["not_checked"])


# MARK: More token, cookie and cloud checks


def test_more_cookie_checks():
    def answer(cookie: str) -> set[str]:
        return rules_of("GET", f"{API}/a", reply_headers=[("Set-Cookie", cookie)])

    good = "session=x; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"
    assert not {rule for rule in answer(good) if rule.startswith("COOKIE")}
    assert "COOKIE-NO-SAMESITE" in answer("session=x; SameSite=None")
    assert "COOKIE-NO-SAMESITE" not in answer("session=x; SameSite=None; Secure")
    assert "COOKIE-LONG-LIFE" in answer(good.replace("3600", "31536000"))
    assert "COOKIE-LONG-LIFE" in answer("session=x; Expires=Wed, 01 Jan 2064 00:00:00 GMT")
    for odd in ("Expires=soon", "Expires=", "Max-Age=" + "9" * 400, "Max-Age=-5", "Expires=Wed, 99 Jan 99999 00:00:00"):
        assert "COOKIE-LONG-LIFE" not in answer(f"session=x; {odd}")


def test_more_token_checks():
    def used(**header) -> set[str]:
        import base64

        token = make_token({"iss": "a", "aud": "b", "iat": 1_800_000_000, "exp": 1_800_000_600})
        first = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"} | header).encode()).decode().rstrip("=")
        value = f"Bearer {first}.{token.split('.', 1)[1]}"
        return rules_of("GET", f"{API}/a", headers={"Authorization": value})

    assert not {rule for rule in used(kid="key-1") if rule.startswith("JWT")}
    assert "JWT-KEY-LINK" in used(jku="https://evil.example") and "JWT-KEY-LINK" in used(kid="../../dev/null")


def test_open_cloud_answers():
    base = "https://demo-1.firebaseio.com/notes.json"
    assert "CLOUD-OPEN-DATABASE" in rules_of("GET", base, reply={"a": 1})
    assert "CLOUD-OPEN-DATABASE" not in rules_of("GET", base + "?auth=x", reply={"a": 1})
    assert "CLOUD-OPEN-DATABASE" not in rules_of("GET", base, reply={"error": "Permission denied"}, status=401)
    listing = "<?xml version='1.0'?><ListBucketResult><Contents/></ListBucketResult>"
    bucket = "https://demo.s3.amazonaws.com/"
    assert "CLOUD-OPEN-LISTING" in rules_of("GET", bucket, reply=listing)
    assert "CLOUD-OPEN-LISTING" not in rules_of("GET", bucket + "?X-Amz-Signature=x", reply=listing)


# MARK: Stored tokens


def make_database(folder: Path, value: str) -> bytes:
    path = folder / "made.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE notes (id, extra)")
        connection.execute("INSERT INTO notes VALUES (1, ?)", (json.dumps({"key": value}),))
    connection.close()
    return path.read_bytes()


@pytest.mark.parametrize("kind", ["settings", "packed", "shared", "cookie", "text", "database"])
def test_a_stored_token_is_found_in_the_traffic(
    kind: str, save, traffic: Traffic, audits: Audits, guest: FakeGuest, tools, tmp_path: Path
):
    path, content = {
        "settings": (f"{DEMO_DATA}/Library/Preferences/x.plist", plistlib.dumps({"plain": STORED})),
        "packed": (f"{DEMO_DATA}/Library/Preferences/x.plist", plistlib.dumps({"a": json.dumps({"plain": STORED})})),
        "shared": (f"{DEMO_SHARED}/x.json", json.dumps({"plain": STORED}).encode()),
        "cookie": (
            f"{DEMO_DATA}/Library/Cookies/x.binarycookies",
            make_cookies([{"site": "a.example", "name": "sid", "value": STORED, "expires": time.time() + 9}]),
        ),
        "text": (f"{DEMO_DATA}/Documents/x.txt", f"last={STORED}\n".encode()),
        "database": (f"{DEMO_DATA}/Library/x.sqlite", make_database(tmp_path, STORED)),
    }[kind]
    guest.files[path] = content
    audits.app_collect("alpha", APP)
    save(
        make_flow("GET", f"{API}/a", headers={"Authorization": f"Bearer {STORED}"}),
        make_flow("GET", f"{API}/b", headers={"Cookie": f"x=1; sid={STORED}"}),
        make_flow("GET", f"{API}/c?access_token={STORED}"),
        make_flow("GET", f"{API}/d", headers={"X-Api-Key": STORED + "x"}),
        make_flow("GET", f"{API}/e?note={STORED}"),
    )
    result = audit(traffic)
    (lead,) = leads_of(tools, "STORAGE-TOKEN-IN-USE")
    assert lead["count"] == 3 and lead["file"].endswith(path.rsplit("/", 1)[1]) and lead["saved"]["source"] == path
    assert [place["quote"].rsplit("/", 1)[1] for place in lead["places"]] == ["a", "b", "c"]
    # Not one part of the value may show up anywhere but in the saved files.
    ledger = (tools.session.folder / "alpha" / "audits" / f"app-{APP}.jsonl").read_text(encoding="utf-8")
    for text in (json.dumps(result), ledger):
        assert STORED[:6] not in text and STORED[-6:] not in text


def test_without_saved_files_the_comparison_is_told_as_missing(save, traffic: Traffic):
    save(content=demo_har())
    result = audit(traffic)
    assert result["stored_values_compared"] == 0
    assert any("app_collect must save" in text for text in result["not_checked"])


def test_words_and_numbers_are_no_tokens():
    for text in ("a-long-sentence-without-digits", "12345678901234567890", "short1", "has space 1234567890"):
        assert not tokens.is_candidate(text), text
    assert tokens.is_candidate(STORED) and list(tokens.in_text(f"a={STORED};b='{STORED}'")) == [STORED, STORED]
    started = time.monotonic()
    list(tokens.in_text(("a" * 300 + ".") * 20_000 + "1"))
    list(tokens.in_text("a1" * 2_000_000))
    assert time.monotonic() - started < 10


def test_the_comparison_has_a_limit(audits: Audits, guest: FakeGuest, tools, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(tokens, "MAX_VALUES", 10)
    many = {f"k{n}": f"{STORED}{n:04d}" for n in range(100)}
    guest.files[f"{DEMO_DATA}/Library/Preferences/x.plist"] = plistlib.dumps(many)
    audits.app_collect("alpha", APP)
    found, problems = audits.stored_tokens(Ledger(tools.session, "alpha", APP))
    assert len(found) == 10 and "beyond the limit" in problems[-1]
