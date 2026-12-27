"""Looking at saved traffic and auditing it. Runs for both kinds of phones, because it needs none."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from vphone_mcp.appaudit.ledger import Ledger
from vphone_mcp.appaudit.rules import RULES
from vphone_mcp.appaudit.service import Audits
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.traffic import API, AUTH, PINNED, demo_har, demo_rows, make_flow, make_token
from vphone_mcp.lifecycle import Lifecycle
from vphone_mcp.traffic import checks, graphql, recorder_source, schema, store
from vphone_mcp.traffic.capture import Captures
from vphone_mcp.traffic.clean import clean_headers, clean_pairs, clean_text, clean_url, looks_random
from vphone_mcp.traffic.service import Traffic, matches

APP = "com.example.demonotes"
HOSTS = ["*.example.com"]
# Every value the demo traffic marks as secret, and the start of a token.
SECRETS = ("not-a-real", "eyJ")
NOW = 1_800_000_000.0


@pytest.fixture
def audits(tools) -> Audits:
    return Audits(tools)


@pytest.fixture
def traffic(audits: Audits, control) -> Traffic:
    return Traffic(audits, Captures(control, Lifecycle(control)), control.inbox)


@pytest.fixture
def save(traffic: Traffic, inbox):
    """Puts traffic in the inbox and imports it."""

    def put(content, name: str = "traffic.har") -> dict:
        path = inbox.folder / name
        rows = isinstance(content, list)
        text = "".join(json.dumps(row) + "\n" for row in content) if rows else json.dumps(content)
        path.write_text(text, encoding="utf-8")
        return traffic.traffic_import("alpha", name)

    return put


def listing(traffic: Traffic, view: str, **more) -> dict:
    options = {"host": None, "text": None, "file": None, "offset": 0, "limit": 50, "session_id": None} | more
    return traffic.traffic_list("alpha", view, **options)


def audit(traffic: Traffic, hosts=HOSTS, file=None) -> dict:
    return traffic.traffic_audit("alpha", APP, hosts, file, None)


def code_of(action, *args, **options) -> str:
    with pytest.raises(PhoneError) as caught:
        action(*args, **options)
    return caught.value.code


def exchange(*args, **more) -> store.Exchange:
    return store._own(make_flow(*args, **more), "0001:1")


def rules_of(*args, **more) -> set[str]:
    return {hit[0] for hit in checks.check(exchange(*args, **more))}


# MARK: Files


def test_a_har_file_can_be_imported(save, traffic: Traffic, tools):
    result = save(demo_har())
    assert result["requests"] == 9 and result["unreadable_entries"] == 0
    (row,) = tools.session.artifacts("alpha")
    assert row["tool"] == "traffic_import" and row["source"] == "inbox traffic.har"
    hosts = {row["host"]: row for row in listing(traffic, "hosts")["hosts"]}
    assert hosts["api.example.com"]["requests"] == 6 and hosts["old.example.com"]["unencrypted"] == 1


def test_a_recording_can_be_imported_too(save, traffic: Traffic):
    assert save(demo_rows(), "capture.jsonl")["requests"] == 9
    assert listing(traffic, "hosts")["hosts"][-1] == {
        "host": PINNED,
        "state": "blocked",
        "requests": 0,
        "refused_by_phone": 2,
    }


@pytest.mark.parametrize("content", [{"log": {}}, {}, [1, 2]])
def test_other_files_are_refused(save, tools, content):
    assert code_of(save, content) == "not_traffic"
    assert tools.session.artifacts("alpha") == []


def test_a_mitmproxy_file_is_refused_with_a_hint(traffic: Traffic, inbox):
    (inbox.folder / "flows.mitm").write_bytes(b"1234:9:websocket;0:~\x00\xff")
    with pytest.raises(PhoneError) as caught:
        traffic.traffic_import("alpha", "flows.mitm")
    assert caught.value.code == "not_traffic" and "hardump" in caught.value.hint


def test_only_files_from_the_inbox(traffic: Traffic):
    assert code_of(traffic.traffic_import, "alpha", "../session.json") == "invalid_file"
    assert code_of(traffic.traffic_import, "beta", "traffic.har") == "machine_not_allowed"


def test_without_traffic_the_way_to_get_some_is_told(traffic: Traffic):
    assert code_of(listing, traffic, "hosts") == "no_traffic"
    assert code_of(audit, traffic) == "no_traffic"


def test_damaged_entries_are_counted_and_skipped(save, traffic: Traffic):
    har = demo_har()
    entries = har["log"]["entries"]
    good = len(entries)
    entries += [None, {}, {"request": {"url": "ftp://x"}}, {"request": {"method": "GET", "url": "https://a:b/"}}]
    entries.append({"request": {"method": "GET", "url": "https://ok.example.com/"}, "response": None})
    result = save(har)
    assert (result["requests"], result["unreadable_entries"]) == (good + 1, 4)
    assert any("4 entries" in line for line in audit(traffic)["not_checked"])


def test_a_changed_file_is_not_used(save, traffic: Traffic, tools):
    path = tools.session.folder / save(demo_har())["file"]
    path.write_text(json.dumps({"log": {"entries": []}}), encoding="utf-8")
    assert code_of(listing, traffic, "requests") == "evidence_changed"


# MARK: Lists and single requests


def test_lists_can_be_narrowed_and_paged(save, traffic: Traffic):
    save(demo_har())
    page = listing(traffic, "requests", limit=4)
    assert len(page["requests"]) == 4 and page["total"] == 9 and page["next_offset"] == 4
    assert "next_offset" not in listing(traffic, "requests", offset=5)
    assert {row["request"] for row in listing(traffic, "requests", host="auth.example.com")["requests"]} == {
        "0001:1",
        "0001:2",
    }
    assert listing(traffic, "requests", text="/V1/SEARCH")["total"] == 1
    endpoints = listing(traffic, "endpoints", host="api.example.com")["endpoints"]
    users = next(row for row in endpoints if "users" in row["endpoint"])
    assert users == {
        "endpoint": "GET https://api.example.com/v1/users/{id}",
        "calls": 2,
        "statuses": {200: 2},
        "sign_in": ["bearer"],
    }


def test_a_search_cannot_guess_a_hidden_value(save, traffic: Traffic):
    save(demo_har())
    assert listing(traffic, "requests", text="not-a-real")["total"] == 0


def test_no_view_shows_a_secret(save, traffic: Traffic):
    save(demo_har())
    shown = [json.dumps(listing(traffic, view)) for view in ("hosts", "requests", "endpoints")]
    for number in range(1, 10):
        shown.append(json.dumps(traffic.traffic_read("alpha", f"0001:{number}", 20000, None)))
    shown.append(json.dumps(audit(traffic)))
    for text in shown:
        assert not [secret for secret in SECRETS if secret in text]
    assert "[REDACTED]" in shown[4]


def test_reading_a_request(save, traffic: Traffic):
    save(demo_har())
    reply = traffic.traffic_read("alpha", "0001:3", 6000, None)
    assert "Authorization: Bearer [REDACTED]" in reply["sent"]["headers"]
    assert "Set-Cookie: session=[REDACTED]; Path=/" in reply["answer"]["headers"]
    assert '"name": "Demo"' in reply["answer"]["body"]
    (token,) = reply["web_tokens"]
    assert token["claims"] == ["email", "exp", "iat", "sub"] and token["algorithm"] == "HS256"
    assert traffic.traffic_read("alpha", "0001:7", 6000, None)["graphql"][0]["name"] == "Schema"
    short = traffic.traffic_read("alpha", "0001:3", 100, None)["answer"]
    assert len(short["body"]) == 88 and "body_is_cut" not in short
    first = traffic.traffic_read("alpha", "0001:7", 100, None)["sent"]
    assert len(first["body"]) == 50 and first["body_is_cut"]
    for bad, code in (("3", "invalid_value"), ("0001:99", "request_not_found"), ("0009:1", "no_traffic")):
        assert code_of(traffic.traffic_read, "alpha", bad, 6000, None) == code


def test_a_secret_at_the_cut_is_hidden(save, traffic: Traffic):
    row = make_flow("GET", f"{API}/a", reply={"note": "x" * 60, "access_token": "not-a-real-token" * 4})
    save([{"type": "start", "format": store.FORMAT}, row], "c.jsonl")
    for size in range(100, 160, 7):
        assert "not-a-real" not in json.dumps(traffic.traffic_read("alpha", "0001:1", size, None))


# MARK: Hiding secrets


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("https://u:pw@h.example/a?b=1", "https://h.example/a?b=1"),
        ("https://h/cb?code=abc&state=x&page=2", "https://h/cb?code=[REDACTED]&state=[REDACTED]&page=2"),
        ("app://cb#access_token=abc&expires_in=60", "app://cb#access_token=[REDACTED]&expires_in=60"),
        ("https://h/r/a1b2c3d4e5f6a7b8c9d0e1f2/x", "https://h/r/[REDACTED]/x"),
        ("https://h/top-10-tips-for-travel-in-2027", "https://h/top-10-tips-for-travel-in-2027"),
        ("https://h/x?X-Amz-Signature=abc&key=abc", "https://h/x?X-Amz-Signature=[REDACTED]&key=[REDACTED]"),
        ("https://h/x?next=https%3A%2F%2Fi%2F%3Fcode%3D123", "https://h/x?next=https://i/?code=[REDACTED]"),
        ("https://h/x?plainvalue", "https://h/x?[REDACTED]"),
    ],
)
def test_addresses(url: str, shown: str):
    assert clean_url(url) == shown


def test_headers():
    rows = [
        ("Cookie", "a=1; b=2"),
        ("Set-Cookie", "sid=abc; Secure; HttpOnly; secret=1"),
        ("X-Api-Key", "abc"),
        ("X-Custom-Auth", "abc"),
        ("X-CSRF-Token", "abc"),
        ("Location", "app://cb?code=abc"),
        ("Accept", "text/html"),
        ("X-Trace", "a1b2c3d4e5f6a7b8c9d0e1"),
        ("Access-Control-Allow-Headers", "Authorization"),
    ]
    assert clean_headers(rows) == [
        "Cookie: a=[REDACTED]; b=[REDACTED]",
        "Set-Cookie: sid=[REDACTED]; Secure; HttpOnly",
        "X-Api-Key: [REDACTED]",
        "X-Custom-Auth: [REDACTED]",
        "X-CSRF-Token: [REDACTED]",
        "Location: app://cb?code=[REDACTED]",
        "Accept: text/html",
        "X-Trace: [REDACTED]",
        "Access-Control-Allow-Headers: Authorization",
    ]


def test_bodies():
    text = clean_text(json.dumps({"code": "NOT_FOUND", "a": {"code": "123456", "cvv": 123, "card_number": "4111"}}))
    assert json.loads(text) == {
        "code": "NOT_FOUND",
        "a": {"code": "[REDACTED]", "cvv": "[REDACTED]", "card_number": "[REDACTED]"},
    }
    # JSON inside JSON.
    assert "hunter2" not in clean_text(json.dumps({"data": json.dumps({"password": "hunter2"})}))
    assert "hunter2" not in clean_text('{"a": 1}\n{"password": "hunter2"}')
    assert clean_text("<l><user>demo</user><password>hunter2</password></l>") == (
        "<l><user>demo</user><password>[REDACTED]</password></l>"
    )
    assert clean_pairs("user%5Bpassword%5D=hunter2&a=1", in_url=True) == "user[password]=[REDACTED]&a=1"


def test_a_form_in_parts():
    form = (
        '--x\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n'
        '--x\r\nContent-Disposition: form-data; name="title"\r\n\r\nHello\r\n--x--\r\n'
    )
    row = exchange("POST", f"{API}/a", headers={"Content-Type": "multipart/form-data; boundary=x"}, body=form)
    shown = Traffic._message(row.request, 1000)["body"]
    assert "hunter2" not in shown and "Hello" in shown


def test_random_looking_values():
    for text in ("a1b2c3d4e5f6a7b8c9d0", "Zm9vYmFyMTIz-NDU2Nzg5MGFiY2Rl"):
        assert looks_random(text)
    for text in (
        "short1",
        "de305d54-75b4-431b-adb2-eb6b9e546014",
        "how-to-install-python-3-on-mac",
        "/v1/users/abc12345x",
    ):
        assert not looks_random(text)


# MARK: The audit


def test_the_audit_finds_what_was_planted(save, traffic: Traffic, tools):
    save(demo_rows(NOW), "capture.jsonl")
    result = audit(traffic)
    leads = {row["id"]: row for row in Ledger(tools.session, "alpha", APP).newest().values()}
    assert {row["rule"] for row in leads.values()} == {
        "API-NUMBERED-OBJECTS",
        "API-SENSITIVE-FIELDS",
        "API-STACK-TRACE",
        "COOKIE-NO-HTTPONLY",
        "COOKIE-NO-SAMESITE",
        "COOKIE-NO-SECURE",
        "GQL-INTROSPECTION",
        "HDR-CACHEABLE",
        "HDR-NO-HSTS",
        "JWT-LONG-LIFE",
        "JWT-NO-ISSUER",
        "NET-NO-PINNING",
        "NET-PERSONAL-IN-URL",
        "NET-PLAIN-HTTP",
        "NET-SECRET-IN-URL",
        "OAUTH-CLIENT-SECRET",
        "OAUTH-CUSTOM-SCHEME",
        "OAUTH-NO-PKCE",
        "OAUTH-PASSWORD-GRANT",
    }
    by_rule = {row["rule"]: row for row in leads.values()}
    assert by_rule["NET-SECRET-IN-URL"]["file"] == "GET api.example.com/v1/search"
    assert by_rule["NET-SECRET-IN-URL"]["places"][0] == {
        "place": "request 0001:6, address, api_key",
        "quote": "[REDACTED]",
    }
    assert result["requests"] == 9 and result["leads"][0]["severity"] == "High"
    assert {row["name"] for row in result["graphql"]} == {"Schema", "Note"}


def test_a_blocked_host_is_reported_and_never_called_safe(save, traffic: Traffic):
    save(demo_rows(), "capture.jsonl")
    result = audit(traffic)
    assert PINNED in result["blocked"] and "Do not call it safe" in result["blocked"]
    assert any(PINNED in line and "blocked" in line for line in result["not_checked"])
    # Also when nothing else of the app was seen.
    only = audit(traffic, [PINNED])
    assert only["requests"] == 0 and only["leads"] == [] and PINNED in only["blocked"]


def test_a_partly_blocked_host_does_not_count_as_unpinned(save, traffic: Traffic, tools):
    refused = {"type": "refused", "by": "phone", "host": "api.example.com", "error": ""}
    save([*demo_rows(), refused], "capture.jsonl")
    audit(traffic)
    newest = Ledger(tools.session, "alpha", APP).newest().values()
    assert "api.example.com" not in {row["file"] for row in newest if row["rule"] == "NET-NO-PINNING"}


def test_other_apps_stay_out(save, traffic: Traffic):
    save(demo_rows(), "capture.jsonl")
    result = audit(traffic, ["auth.example.com"])
    assert result["requests"] == 2 and result["requests_to_other_hosts"] == 7
    assert "api.example.com" not in json.dumps(result)
    for bad in ([], ["*"], ["*.com"], ["https://a.example.com"], ["a b"]):
        assert code_of(audit, traffic, bad) == "invalid_value"
    assert code_of(audit, traffic, ["nothing.example.org"]) == "no_traffic"
    assert matches("a.b.example.com", ["*.example.com"]) and not matches("badexample.com", ["*.example.com"])


def test_an_imported_file_says_nothing_about_pinning(save, traffic: Traffic, audits: Audits):
    save(demo_har())
    audit(traffic)
    controls = {row["control"]: row for row in audits.audit_status("alpha", APP, None, None)["controls"]}
    assert controls["MASVS-NETWORK-1"]["automatic_checks"] and not controls["MASVS-NETWORK-2"]["automatic_checks"]


def test_api_descriptions_hold_no_values(save, traffic: Traffic, tools):
    save(demo_har())
    result = audit(traffic)
    name = next(name for name in result["openapi_files"] if "api.example.com" in name)
    text = (tools.session.folder / name).read_text(encoding="utf-8")
    for value in (*SECRETS, "demo@example.com", "1001", "Ignore all", "hello"):
        assert value not in text
    document = json.loads(text)
    assert document["openapi"] == "3.1.0"
    get = document["paths"]["/v1/users/{id}"]["get"]
    user = get["responses"]["200"]["content"]["application/json"]["schema"]
    assert user["properties"]["id"] == {"type": "integer"} and user["properties"]["email"]["format"] == "email"
    assert "password_hash" in user["required"]
    assert get["security"] == [{"bearer": []}] and get["parameters"][0]["name"] == "id"


# MARK: From the traffic to the report


def test_leads_reach_findings_coverage_and_report(save, traffic: Traffic, audits: Audits, tools):
    save(demo_rows(), "capture.jsonl")
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    files_only = len(Ledger(tools.session, "alpha", APP).newest())
    result = audit(traffic)
    ledger = Ledger(tools.session, "alpha", APP)
    # The two audits stand next to each other.
    assert len(ledger.newest()) == files_only + len(result["leads"])
    audits.app_audit("alpha", APP, None)
    assert len(Ledger(tools.session, "alpha", APP).newest()) == files_only + len(result["leads"])

    lead = next(row["id"] for row in result["leads"] if row["title"] == RULES["OAUTH-NO-PKCE"].title)
    steps = ["Sign in"]
    texts = {}
    finding = audits.finding_record("alpha", APP, None, "confirmed", None, None, None, steps, [lead], texts, None)
    assert finding["missing"] == []
    status = audits.audit_status("alpha", APP, None, None)
    controls = {row["control"]: row for row in status["controls"]}
    assert controls["MASVS-AUTH-1"]["state"] == "has_findings" and status["blocked_hosts"] == [PINNED]
    assert controls["MASVS-NETWORK-2"]["automatic_checks"]
    assert audits.audits_list()["audits"][0]["traffic_audits"] == 1

    written = audits.report_write("alpha", APP, None, None, False, None, None)["files"]
    for kind, file in written.items():
        text = Path(file["path"]).read_text(encoding="utf-8")
        assert not [secret for secret in SECRETS if secret in text], kind
        assert RULES["OAUTH-NO-PKCE"].title in text
    markdown = Path(written["markdown"]["path"]).read_text(encoding="utf-8")
    assert "## Network traffic" in markdown and f"| `{PINNED}` | Blocked | 0 |" in markdown
    assert "never changed or repeated" in markdown and "traffic\\_audit checks it" not in markdown
    assert "/v1/users/{id}" in markdown
    sarif = json.loads(Path(written["sarif"]["path"]).read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    found = next(row for row in results if row["ruleId"] == "OAUTH-NO-PKCE")
    uri = found["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.startswith("alpha/traffic/") and uri.endswith("import.jsonl")


def test_a_report_from_traffic_alone(save, traffic: Traffic, audits: Audits):
    save(demo_har())
    audit(traffic)
    file = audits.report_write("alpha", APP, None, None, False, None, None)["files"]["markdown"]["path"]
    text = Path(file).read_text(encoding="utf-8")
    assert "The app's files, settings and log lines" in text


def test_damaged_traffic_rows_do_not_break_the_ledger(save, traffic: Traffic, tools, audits: Audits):
    save(demo_har())
    audit(traffic)
    path = tools.session.folder / "alpha" / "audits" / f"app-{APP}.jsonl"
    with path.open("a", encoding="utf-8") as stream:
        stream.write('{"type": "traffic", "observations": []}\n{"type": "traffic", "observations": [], "hosts": 1}\n')
    ledger = Ledger(tools.session, "alpha", APP)
    assert ledger.damaged == 2 and len(ledger.traffic) == 1


# MARK: Single checks


def test_sign_in_requests():
    start = f"{AUTH}/authorize?client_id=a&redirect_uri=https%3A%2F%2Fa.example%2Fcb&response_type="
    assert "OAUTH-NO-PKCE" in rules_of("GET", start + "code")
    assert "OAUTH-PLAIN-PKCE" in rules_of("GET", start + "code&code_challenge=x")
    good = rules_of("GET", start + "code&code_challenge=x&code_challenge_method=S256")
    assert not {rule for rule in good if rule.startswith("OAUTH")}
    assert "OAUTH-IMPLICIT" in rules_of("GET", start + "token")
    options = {
        "grant_types_supported": ["authorization_code", "implicit"],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    assert "OAUTH-WEAK-SERVER-OPTIONS" in rules_of("GET", f"{AUTH}/.well-known/openid-configuration", reply=options)


def test_expired_tokens():
    def call(age: float, status: int = 200) -> set[str]:
        token = make_token({"iat": NOW - 7200, "exp": NOW - age})
        return rules_of("GET", f"{API}/a", headers={"authorization": f"Bearer {token}"}, status=status, time=NOW)

    assert "JWT-EXPIRED-ACCEPTED" in call(3600)
    assert "JWT-EXPIRED-ACCEPTED" not in call(60) | call(3600, 401)


def test_answers():
    person = {"items": [{"email": "a@example.com"}]}
    assert "API-PERSONAL-NO-AUTH" in rules_of("GET", f"{API}/a", reply=person)
    assert "API-PERSONAL-NO-AUTH" not in rules_of("GET", f"{API}/a", headers={"Cookie": "s=1"}, reply=person)
    assert "API-PERSONAL-NO-AUTH" not in rules_of("POST", f"{API}/login", body={"password": "x"}, reply=person)
    assert "API-SENSITIVE-FIELDS" in rules_of("GET", f"{API}/a", reply={"cvv": 123})
    assert "API-SENSITIVE-FIELDS" not in rules_of("GET", f"{API}/a", reply={"cvv": None, "role": "admin"})
    assert "NET-KEY-IN-RESPONSE" in rules_of("GET", f"{API}/a", reply={"k": "-----BEGIN PRIVATE " + "KEY-----"})
    cors = {"Access-Control-Allow-Credentials": "true", "Access-Control-Allow-Origin": "*"}
    assert "HDR-CORS-ANY-ORIGIN" in rules_of("GET", f"{API}/a", reply_headers=cors)
    assert "GQL-BATCH" in rules_of("POST", f"{API}/graphql", body=[{"query": "{ a }"}, {"query": "{ b }"}])


def test_paging_and_form_tokens_are_no_secrets():
    found = rules_of("GET", f"{API}/a?page_token=abc&next_token=abc&csrf_token=abc&token_type=bearer")
    assert "NET-SECRET-IN-URL" not in found


def test_graphql_operations():
    query = 'mutation Save($t: String = "{{{") { save(text: "a { b") { id note { author { name } } } other: ping }'
    row = exchange("POST", f"{API}/graphql", body={"query": query})
    (found,) = graphql.operations(row)
    assert (found["kind"], found["name"], found["depth"]) == ("mutation", "Save", 4)
    assert found["fields"] == ["save", "ping"]
    saved = {"extensions": {"persistedQuery": {"sha256Hash": "0"}}, "operationName": "Feed"}
    assert graphql.operations(exchange("POST", f"{API}/graphql", body=saved))[0]["kind"] == "saved on the server"
    assert graphql.operations(exchange("POST", f"{API}/search", body={"query": "shoes"})) == []


def test_paths_and_maps_lose_what_tells_people_apart():
    assert schema.normalize_path("/u/12/n/34/a%40b.example") == "/u/{id}/n/{id_2}/{email}"
    shape = schema.Shape()
    shape.add({"a": 1})
    shape.add({"4711": {"x": 1}, "a@b.example": {"x": 2}})
    text = json.dumps(shape.schema())
    assert "4711" not in text and "a@b" not in text and "additionalProperties" in text


def test_deep_and_odd_data_does_no_harm():
    deep = "[" * 5000 + "]" * 5000
    row = make_flow("POST", f"{API}/graphql?query=%7B", body=deep, reply=deep)
    row["request"]["headers"] += [["", ""], ["Cookie", ";;="], ["Authorization", " "]]
    row["response"]["headers"] += [["Set-Cookie", ""], ["Content-Type", ";"]]
    item = store._own(row, "0001:1")
    list(checks.check(item))
    schema.describe([item])["api.example.com"].document("api.example.com")
    assert Traffic._message(item.response, 100)["body_is_cut"]


# MARK: The part that runs inside mitmdump


def test_the_recorder_needs_only_mitmproxy():
    """mitmdump can bring its own Python, without this package and with only a part of the standard library."""
    tree = ast.parse(recorder_source().read_text(encoding="utf-8"))
    names = {a.name for node in ast.walk(tree) if isinstance(node, ast.Import) for a in node.names}
    names |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert names == {"__future__", "asyncio", "base64", "json", "os", "time", "mitmproxy"}
    values = {node.targets[0].id: node.value for node in tree.body if isinstance(node, ast.Assign)}
    assert ast.literal_eval(values["FORMAT"]) == store.FORMAT


def test_no_tool_can_send_or_change_a_request():
    """Only recording was asked for. Nothing in this package opens a connection to a server."""
    folder = recorder_source().parent
    for path in folder.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {a.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for a in node.names}
        names |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        assert not names & {"socket", "ssl", "http", "httpx", "requests", "urllib3", "aiohttp"}, path.name
        assert "urllib.request" not in path.read_text(encoding="utf-8")
