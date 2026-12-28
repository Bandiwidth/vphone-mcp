"""The checks on single files. Many cases are adapted from the tests of corellium-addons-mcp (MIT)."""

from __future__ import annotations

import base64
import json
import plistlib
import sqlite3
import time
from pathlib import Path

import pytest

from vphone_mcp.appaudit import checks, database
from vphone_mcp.appaudit.rules import CONTROLS, RULES, SEVERITIES
from vphone_mcp.documents import read_document
from vphone_mcp.errors import PhoneError
from vphone_mcp.redact import MARK

SECRET = "hunter2secret99"
NOW = 1_800_000_000


def rules(hits) -> set[str]:
    return {rule for rule, _, _ in hits}


def token(content: dict, header: dict | None = None) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{part(header or {'alg': 'HS256'})}.{part(content)}.c2lnbmF0dXJl"


def test_rules_are_complete():
    assert len(CONTROLS) == 24
    for rule in RULES.values():
        assert rule.severity in SEVERITIES and rule.masvs in CONTROLS
        assert all((rule.title, rule.details, rule.impact, rule.fix))


# MARK: Settings


def ats(**settings) -> set[str]:
    return rules(checks.check_settings({"NSAppTransportSecurity": settings}))


def test_transport_security():
    assert ats(NSAllowsArbitraryLoads=True) == {"IOS-ATS-ARBITRARY-LOADS"}
    assert ats(NSAllowsArbitraryLoads=False) == ats() == set()
    # iOS ignores the old key when a newer one is there, whatever its value.
    for name in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"):
        assert "IOS-ATS-ARBITRARY-LOADS" not in ats(NSAllowsArbitraryLoads=True, **{name: False})
    assert ats(NSAllowsArbitraryLoadsInWebContent=True, NSAllowsLocalNetworking=True) == {
        "IOS-ATS-WEB-CONTENT",
        "IOS-ATS-LOCAL-NETWORK",
    }
    domains = {
        "a.example": {"NSExceptionAllowsInsecureHTTPLoads": True},
        "b.example": {"NSTemporaryExceptionMinimumTLSVersion": "TLSv1.0"},
        "c.example": {"NSExceptionMinimumTLSVersion": "TLSv1.2"},
        "d.example": "damaged",
    }
    hits = list(checks.check_settings({"NSAppTransportSecurity": {"NSExceptionDomains": domains}}))
    assert [(rule, quote) for rule, _, quote in hits] == [
        ("IOS-ATS-DOMAIN-HTTP", "a.example"),
        ("IOS-ATS-DOMAIN-OLD-TLS", "b.example: TLSv1.0"),
    ]


@pytest.mark.parametrize(
    ("value", "on"),
    [
        (True, True),
        ("true", True),
        ("YES", True),
        (1, True),
        ("false", False),
        ("NO", False),
        (0, False),
        (None, False),
    ],
)
def test_words_for_true_and_false(value, on: bool):
    assert checks.is_on(value) is on
    assert ("IOS-FILE-SHARING" in rules(checks.check_settings({"UIFileSharingEnabled": value}))) is on


@pytest.mark.parametrize(
    ("version", "old"),
    [("14.8", True), ("9.0", True), ("15.0", False), ("26", False), ("", False), ("x", False), (None, False)],
)
def test_minimum_ios(version, old: bool):
    assert ("IOS-OLD-MINIMUM" in rules(checks.check_settings({"MinimumOSVersion": version}))) is old


def test_url_schemes_and_entitlements():
    info = {"CFBundleURLTypes": [{"CFBundleURLSchemes": ["demo", ""]}, "damaged", {"CFBundleURLSchemes": "x"}]}
    assert checks.url_schemes(info) == ["demo"]
    entitlements = {
        "get-task-allow": True,
        "keychain-access-groups": ["TEAM.com.example.a", "TEAM.*"],
        "com.apple.security.application-groups": ["group.a"],
    }
    assert [(rule, quote) for rule, _, quote in checks.check_entitlements(entitlements)] == [
        ("IOS-DEBUGGABLE", "true"),
        ("IOS-KEYCHAIN-WILDCARD", "TEAM.*"),
        ("IOS-APP-GROUP", "group.a"),
    ]
    assert not list(checks.check_entitlements({"get-task-allow": False, "keychain-access-groups": ["TEAM.a"]}))


def test_privacy_manifest_uses_apples_key():
    manifest = {
        "NSPrivacyTracking": True,
        "NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType": "Good", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]},
            {"NSPrivacyAccessedAPIType": "Bad", "NSPrivacyAccessedAPITypeReasons": []},
        ],
        "NSPrivacyCollectedDataTypes": [{"NSPrivacyCollectedDataType": "Email"}],
    }
    hits = [(rule, quote) for rule, _, quote in checks.check_privacy(manifest)]
    assert hits == [("PRIVACY-TRACKING-NO-DOMAINS", "empty"), ("PRIVACY-API-NO-REASON", "Bad")]
    facts = checks.privacy_facts(manifest)
    assert facts["required_reason_apis"] == ["Good", "Bad"] and facts["collected_data"] == ["Email"]
    assert not list(checks.check_privacy({"NSPrivacyTracking": True, "NSPrivacyTrackingDomains": ["t.example"]}))


# MARK: Tokens


@pytest.mark.parametrize(
    ("content", "header", "expected"),
    [
        ({"exp": NOW + 3600}, None, set()),
        ({"exp": NOW + 3600, "iat": NOW}, {"alg": "none"}, {"JWT-UNSIGNED"}),
        ({"sub": "1"}, None, {"JWT-NO-EXPIRY"}),
        ({"exp": NOW + 30 * 86400, "iat": NOW}, None, {"JWT-LONG-LIFE"}),
        ({"exp": NOW + 60, "password": SECRET}, None, {"JWT-SENSITIVE-CONTENT"}),
        ({"role": "anon"}, None, set()),
        ({"exp": NOW + 60, "aud": ""}, None, {"JWT-NO-ISSUER"}),
    ],
)
def test_tokens(content: dict, header: dict | None, expected: set[str]):
    text = token({"iss": "a", "aud": "b"} | content, header)
    hits = list(checks.check_token(text, "x", NOW))
    assert rules(hits) == expected
    assert SECRET not in str(hits) and text not in str(hits)
    assert not list(checks.check_token("eyJhbroken.eyJbroken.x", "x", NOW))


# MARK: Contents


def test_secrets_are_found_and_never_quoted():
    pem = f"-----BEGIN RSA PRIVATE KEY-----\n{SECRET}\n-----END RSA PRIVATE KEY-----"
    service = token({"role": "service_role", "secret": SECRET})
    value = {
        "key": pem,
        "aws": "AKIAABCDEFGHIJKLMNOP",
        "google": "AIza" + "a" * 35,
        "nested": [{"dbPassword": SECRET}],
        "Default": {"AppClientSecret": SECRET},
        "supabase": service,
        "session": token({"exp": NOW + 1}),
    }
    hits = list(checks.check_values(value, in_app=True, now=NOW))
    assert rules(hits) == {
        "SECRET-PRIVATE-KEY",
        "SECRET-AWS-KEY-ID",
        "SECRET-GOOGLE-API-KEY",
        "SECRET-IN-APP",
        "SECRET-COGNITO-CLIENT",
        "SECRET-SUPABASE-SERVICE",
        "JWT-SENSITIVE-CONTENT",
        "JWT-NO-ISSUER",
    }
    for hidden in (SECRET, "AKIAABCDEFGHIJKLMNOP", "a" * 35, service):
        assert hidden not in str(hits)
    assert ("SECRET-IN-APP", "nested[0].dbPassword", MARK) in hits

    text = json.dumps(value).replace("\\n", "\n")
    hits = list(checks.check_text(text, in_app=True, now=NOW))
    assert {"SECRET-PRIVATE-KEY", "SECRET-AWS-KEY-ID", "SECRET-SUPABASE-SERVICE"} <= rules(hits)
    assert SECRET not in str(hits)
    stored = list(checks.check_values(value, in_app=False, now=NOW))
    assert {r for r in rules(stored) if not r.startswith("JWT")} == {"STORAGE-SECRET-IN-FILE"}
    assert SECRET not in str(stored)


def test_labels_are_not_secrets():
    value = {"password": "Enter your password", "tokenLabel": "Token", "passwordHint": "password", "secret": ""}
    assert not list(checks.check_values(value, in_app=True))


def test_cloud_services():
    value = {
        "a": "https://demo-1.firebaseio.com",
        "b": "demo-1.appspot.com",
        "c": "https://abc.supabase.co/rest/v1",
        "d": "eu-west-1:12345678-1234-1234-1234-123456789abc",
        "e": "https://my-bucket.s3.eu-west-1.amazonaws.com/x",
        "f": "https://storage.googleapis.com/my-bucket/x",
        "g": "https://notfirebaseio.com https://example.com",
    }
    hits = list(checks.check_values(value, in_app=True))
    assert rules(hits) == {"CLOUD-FIREBASE", "CLOUD-SUPABASE", "CLOUD-COGNITO-POOL", "CLOUD-BUCKET"}
    assert not [place for _, place, _ in hits if place == "g"]
    assert not list(checks.check_values(value, in_app=False))


def test_places_in_text():
    # One very long line, as in the scripts of many apps.
    text = "a\nbb AES/ECB\n" + "x;" * 50_000 + "RC4;"
    hits = list(checks.check_text(text, in_app=True, script=True))
    assert hits == [
        ("CRYPTO-WEAK-CIPHER", "line 2, character 4", "AES/ECB"),
        ("CRYPTO-WEAK-CIPHER", "line 3, character 100001", "RC4"),
    ]
    assert not list(checks.check_text(text, in_app=True))


@pytest.mark.parametrize("piece", ["a.", "eyJ-", "a@", "eyJaaaaaaa.", "https://a.s3", "password", "-----BEGIN ", "\n"])
def test_hostile_text_does_not_slow_the_checks(piece: str):
    text = piece * (2_000_000 // len(piece))
    start = time.monotonic()
    list(checks.check_text(text, in_app=True, script=True))
    list(checks.check_text(text, in_app=False))
    list(checks.check_log_line(text[:20_000], "x"))
    assert time.monotonic() - start < 15


def test_log_lines():
    def found(line: str) -> set[str]:
        hits = list(checks.check_log_line(line, "line 1"))
        assert all(quote == MARK for _, _, quote in hits)
        return rules(hits)

    assert found("Authorization: Bearer abcdefgh12345") == found(f"password={SECRET}") == {"LOG-SECRET"}
    assert found("user jane@example.com") == found("ssn 123-45-6789") == {"LOG-PERSONAL"}
    assert found("view loaded in 12 ms at 2026-12-26") == set()


def test_libraries():
    assert checks.framework({"CFBundleIdentifier": "org.cocoapods.AFKit", "CFBundleShortVersionString": "2.0"}) == {
        "name": "AFKit",
        "version": "2.0",
        "kind": "CocoaPods",
    }
    assert checks.framework({"CFBundleName": "X", "CFBundleVersion": "not a version"}) is None
    lock = 'PODS:\n  - Fire/Core (10.1.0):\n    - Other (~> 1.0)\n  - "Plus+A (1.2)"\n\nDEPENDENCIES:\n  - Late (9.9)\n'
    assert [(p["name"], p["version"]) for p in checks.pods(lock)] == [("Fire", "10.1.0"), ("Plus+A", "1.2")]
    package = {"dependencies": {"a": "^1.2.3", "b": "latest", "c": 5}, "devDependencies": {"d": "1.0.0"}}
    assert [(p["name"], p["version"]) for p in checks.npm_packages(package)] == [("a", "1.2.3")]


def test_deep_and_damaged_files():
    deep = b"[" * 100_000 + b"]" * 100_000
    kind, value = read_document(deep)
    assert kind == "text" and value
    nested: list = []
    for _ in range(500):
        nested = [nested, "x"]
    assert len(list(checks.leaves(nested))) < 100
    assert read_document(b"bplist00garbage")[0] in ("text", "binary")
    assert read_document(plistlib.dumps({"a": 1}))[0] == "plist"
    assert not list(
        checks.check_settings({"NSAppTransportSecurity": [], "CFBundleURLTypes": {}, "MinimumOSVersion": []})
    )
    assert not list(checks.check_privacy({"NSPrivacyAccessedAPITypes": "x"}))


def test_json_depth_limit_ignores_brackets_in_escaped_strings():
    value = {"message": '[{"a": "\\\\"}]' * 150}
    assert read_document(json.dumps(value).encode()) == ("json", value)
    boundary = b"[" * 128 + b"null" + b"]" * 128
    assert read_document(boundary)[0] == "json"
    over_limit = b"[" + boundary + b"]"
    assert read_document(over_limit) == ("text", over_limit.decode())


# MARK: Databases


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE users (id INTEGER, name TEXT, password TEXT, blob BLOB)")
    connection.execute("INSERT INTO users VALUES (1, 'jane', ?, x'0102'), (2, 'joe', '', NULL)", (SECRET,))
    connection.execute("CREATE TABLE cache (k TEXT, v TEXT)")
    connection.execute("INSERT INTO cache VALUES ('t', ?)", (token({"a": SECRET}),))
    connection.execute("CREATE VIEW everything AS SELECT password AS harmless FROM users")
    connection.commit()
    connection.close()
    return path


def ask(sample: Path, sql: str, limit: int = 10, wal: Path | None = None) -> dict:
    workspace = sample.parent / "work"
    try:
        with database.opened(sample, wal, workspace) as connection:
            return database.query(connection, sql, limit)
    finally:
        assert not workspace.exists()


def test_database_overview(sample: Path):
    with database.opened(sample, None, sample.parent / "work") as connection:
        found = database.overview(connection)
        assert found["sensitive_columns"] == [{"table": "users", "column": "password", "filled_rows": 1}]
        assert {t["name"]: t.get("rows") for t in found["tables"]} == {"cache": 1, "everything": None, "users": 2}
        assert list(database.token_columns(connection, found["tables"])) == [("cache", "v")]
        assert SECRET not in json.dumps(found)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT password FROM users",
        "SELECT hex(password) AS x, length(password) AS y FROM users",
        "SELECT * FROM everything",
        "WITH t(a) AS (SELECT password FROM users) SELECT a FROM t",
        "SELECT substr(password, 2, 5) AS x FROM users UNION SELECT group_concat(password) FROM users",
        "SELECT id FROM users WHERE password LIKE 'hunter%'",
        "SELECT v FROM cache",
    ],
)
def test_queries_do_not_show_secrets(sample: Path, sql: str):
    result = json.dumps(ask(sample, sql))
    assert "unter2" not in result and SECRET.encode().hex().upper() not in result and str(len(SECRET)) not in result
    if "WHERE" in sql:
        assert ask(sample, sql)["rows"] == []


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM users",
        "UPDATE users SET name = 'x'",
        "DROP TABLE users",
        "CREATE TABLE x (a)",
        "CREATE TEMP TABLE x (a)",
        "INSERT INTO users VALUES (3, '', '', '')",
        "ATTACH DATABASE 'other.db' AS other",
        "VACUUM INTO 'copy.db'",
        "PRAGMA writable_schema = ON",
        "PRAGMA journal_mode = DELETE",
        "SELECT load_extension('x')",
        "SELECT 1; DELETE FROM users",
        "WITH t AS (SELECT 1) DELETE FROM users",
        "BEGIN",
        "not sql",
        "",
        "SELECT '\0'",
    ],
)
def test_only_reading_is_allowed(sample: Path, sql: str):
    before = sample.read_bytes()
    if not sql:
        assert ask(sample, sql)["rows"] == []
    else:
        with pytest.raises(PhoneError) as caught:
            ask(sample, sql)
        assert caught.value.code == "invalid_query"
    assert sample.read_bytes() == before
    assert sorted(p.name for p in sample.parent.iterdir()) == ["sample.db"]


def test_query_rows(sample: Path):
    result = ask(sample, "SELECT id, id, name, blob FROM users ORDER BY id", 1)
    assert result == {"rows": [{"id": 1, "id (2)": 1, "name": "jane", "blob": "<2 bytes>"}], "more_rows": True}
    assert len(ask(sample, "SELECT printf('%.*c', 100000, 'x') AS a")["rows"][0]["a"]) == 500


def test_a_secret_cut_off_at_the_end_of_a_cell_is_hidden(sample: Path):
    long = token({"a": SECRET})
    assert "eyJ" not in json.dumps(ask(sample, f"SELECT printf('%.*c {long}', 480, 'x') AS a"))


def test_endless_query_is_stopped(sample: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(database, "_MAX_SECONDS", 0.3)
    endless = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n"
    with pytest.raises(PhoneError) as caught:
        ask(sample, endless)
    assert caught.value.code == "invalid_query"


def test_changes_in_the_wal_file_count(tmp_path: Path):
    live = tmp_path / "live.db"
    connection = sqlite3.connect(live)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute("CREATE TABLE t (a)")
    connection.execute("INSERT INTO t VALUES (42)")
    connection.commit()
    folder = tmp_path / "saved"
    folder.mkdir()
    sample, wal = folder / "a.db", folder / "b"
    sample.write_bytes(live.read_bytes())
    wal.write_bytes((tmp_path / "live.db-wal").read_bytes())
    connection.close()
    assert ask(sample, "SELECT a FROM t", wal=wal)["rows"] == [{"a": 42}]


@pytest.mark.parametrize("data", [b"", b"SQLite format 3\0" + bytes(4080), b"\0" * 5000])
def test_damaged_databases(tmp_path: Path, data: bytes):
    path = tmp_path / "x.db"
    path.write_bytes(data)
    if data:
        with pytest.raises(PhoneError) as caught:
            ask(path, "SELECT * FROM a")
        assert caught.value.code == "database_unreadable"
