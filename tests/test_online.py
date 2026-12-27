"""The checks that contact servers: each limit, and what they make of the answers. No test leaves this computer."""

from __future__ import annotations

import datetime
import json
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

from vphone_mcp.appaudit.ledger import Ledger
from vphone_mcp.appaudit.rules import RULES
from vphone_mcp.appaudit.service import Audits
from vphone_mcp.errors import PhoneError
from vphone_mcp.fake.guest import DEMO_BUNDLE, FakeGuest
from vphone_mcp.fake.online import LINKS, SIGN_IN, FakeWeb
from vphone_mcp.online import servers, weaknesses, web
from vphone_mcp.online.service import Online
from vphone_mcp.online.web import Answer, Handshake, Web
from vphone_mcp.permissions import Permissions

pytestmark = pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")

APP = "com.example.demonotes"
HOSTS = ["www.example.com", "auth.example.com"]
PUBLIC = "93.184.215.14"


class Nets:
    """Hands out one fake network, so that a test can look at what was asked."""

    def __init__(self) -> None:
        self.fake = FakeWeb(lambda host: False)
        self.made = 0

    def __call__(self, allows) -> FakeWeb:
        self.made += 1
        self.fake._allows = allows
        return self.fake


@pytest.fixture
def permissions() -> Permissions:
    return Permissions(hosts=("*.example.com",), libraries=True)


@pytest.fixture
def nets() -> Nets:
    return Nets()


@pytest.fixture
def audits(tools, control) -> Audits:
    return Audits(tools, control.audit)


@pytest.fixture
def online(audits: Audits, nets: Nets) -> Online:
    return Online(audits, nets)


def code_of(action, *args, **options) -> str:
    with pytest.raises(PhoneError) as caught:
        action(*args, **options)
    return caught.value.code


def rules_in(tools) -> set[str]:
    return {row["rule"] for row in Ledger(tools.session, "alpha", APP).newest().values()}


def answer(value, status: int = 200) -> Answer:
    return Answer(status, json.dumps(value).encode())


def log_rows(tools) -> list[dict]:
    path = tools.session.root / "audit.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


# MARK: Permissions


@pytest.mark.parametrize("permissions", [Permissions(True, True)])
def test_both_are_off_by_default_and_contact_nothing(online: Online, audits: Audits, nets: Nets, permissions):
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    assert code_of(online.server_check, "alpha", APP, HOSTS, None) == "disabled"
    assert code_of(online.library_check, "alpha", APP, None) == "disabled"
    assert nets.made == 0


@pytest.mark.parametrize("permissions", [Permissions(hosts=("www.example.com",))])
def test_one_permission_does_not_give_the_other(online: Online, audits: Audits, nets: Nets, permissions):
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    assert online.server_check("alpha", APP, ["www.example.com"], None)["servers"]
    assert code_of(online.library_check, "alpha", APP, None) == "disabled"
    assert "api.osv.dev" not in {host for host, _, _ in nets.fake.asked}


@pytest.mark.parametrize(
    "host",
    [
        "example.org",
        "example.com",
        "www.example.com.evil.test",
        "evilexample.com",
        "*.example.com",
        "user@www.example.com",
        "evil.test/www.example.com",
        "evil.test#.example.com",
        "www.example.com:8443",
        "a\r\nx.example.com",
        "127.0.0.1",
        "",
    ],
)
def test_a_host_that_is_not_allowed_stops_the_whole_check(online: Online, audits: Audits, nets: Nets, host: str):
    audits.app_collect("alpha", APP)
    assert code_of(online.server_check, "alpha", APP, ["www.example.com", host], None) == "host_not_allowed"
    assert nets.fake.asked == []


def test_hosts_from_the_settings():
    found = Permissions.from_env({"VPHONE_MCP_CHECK_HOSTS": "API.example.com., *.example.org"})
    assert found.hosts == ("api.example.com", "*.example.org") and not found.libraries
    assert found.allows_host("api.example.com") and found.allows_host("a.b.example.org")
    assert not found.allows_host("example.org") and not found.allows_host("www.example.com")
    assert Permissions.from_env({"VPHONE_MCP_ALLOW_LIBRARY_CHECK": "on"}).libraries
    assert Permissions.from_env({}) == Permissions()


def test_an_unknown_app_and_other_machines_are_refused(online: Online, nets: Nets):
    assert code_of(online.server_check, "alpha", APP, HOSTS, None) == "nothing_collected"
    assert code_of(online.server_check, "secret-phone", APP, HOSTS, None) == "machine_not_allowed"
    assert code_of(online.library_check, "secret-phone", APP, None) == "machine_not_allowed"
    assert nets.fake.asked == []


def test_nothing_is_contacted_without_the_audit_log(online: Online, audits: Audits, nets: Nets, tools):
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    audits.audit.path = tools.session.root
    assert code_of(online.server_check, "alpha", APP, HOSTS, None) == "audit_failed"
    assert code_of(online.library_check, "alpha", APP, None) == "audit_failed"
    assert nets.fake.asked == []


# MARK: The connection


def make_web(address: str = PUBLIC, connect=None, trust=None, allows=lambda host: True) -> Web:
    def resolve(host, port, **_):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in address.split(",")]

    def refuse(*_, **__):
        raise AssertionError("connected")

    more = {"trust": trust} if trust else {}
    return Web(allows, resolve=resolve, connect=connect or refuse, **more)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
        "::1",
        "fe80::1%eth0",
        "fd00::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::1",
        "not an address",
        f"{PUBLIC},10.0.0.1",
    ],
)
def test_addresses_that_are_not_public_are_never_contacted(address: str):
    assert code_of(make_web(address).handshake, "a.example.com") == "private_address"
    assert code_of(make_web(address).request, "a.example.com", "/", 10) == "private_address"
    assert make_web(address).accepts_old("a.example.com") is None


def test_public_addresses_are_recognized():
    assert all(map(web.is_public, (PUBLIC, "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "64:ff9b::5db8:d70e")))


def test_the_connection_itself_refuses_other_hosts_too():
    closed = make_web(allows=lambda host: False)
    assert code_of(closed.handshake, "a.example.com") == "host_not_allowed"
    assert code_of(closed.request, "a.example.com", "/", 10) == "host_not_allowed"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory) -> Path:
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "a.example.com")])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.example.com")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    form = serialization.PrivateFormat.PKCS8
    private = key.private_bytes(serialization.Encoding.PEM, form, serialization.NoEncryption())
    path.write_bytes(made.public_bytes(serialization.Encoding.PEM) + private)
    return path


class Server:
    """A real TLS server on 127.0.0.1. The Web under test believes that it has a public address."""

    def __init__(self, certificate: Path, reply: bytes, pause: float = 0) -> None:
        self.certificate, self.reply, self.pause = certificate, reply, pause
        self.requests: list[bytes] = []
        self.connected: list[tuple[str, int]] = []
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(certificate)
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                plain, _ = self._listener.accept()
            except OSError:
                return
            try:
                plain.settimeout(5)
                with self._context.wrap_socket(plain, server_side=True) as secure:
                    self.requests.append(secure.recv(65536))
                    if self.requests[-1] and not self.pause:
                        secure.sendall(self.reply)
                    for byte in self.reply if self.requests[-1] and self.pause else b"":
                        secure.sendall(bytes([byte]))
                        time.sleep(self.pause)
            except OSError:
                continue

    def web(self, trusted: bool = True) -> Web:
        def connect(address, timeout):
            self.connected.append(address)
            return socket.create_connection(self._listener.getsockname(), timeout=timeout)

        def trust() -> ssl.SSLContext:
            return ssl.create_default_context(cafile=str(self.certificate) if trusted else None)

        return make_web(connect=connect, trust=trust)

    def close(self) -> None:
        self._listener.close()


@pytest.fixture
def serve(certificate: Path):
    made: list[Server] = []

    def start(reply: bytes = b"", pause: float = 0) -> Server:
        made.append(Server(certificate, reply, pause))
        return made[-1]

    yield start
    for server in made:
        server.close()


def http(body: bytes, status: str = "200 OK", more: str = "") -> bytes:
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n{more}\r\n".encode() + body


def test_a_request_goes_to_the_checked_address_and_holds_nothing_private(serve):
    server = serve(http(b'{"a": 1}'))
    found = server.web().request("a.example.com", "/x", 100)
    assert (found.status, found.body, found.cut) == (200, b'{"a": 1}', False)
    assert server.connected == [(PUBLIC, 443)]
    sent = server.requests[0].decode().lower()
    assert sent.startswith("get /x http/1.1\r\nhost: a.example.com\r\n")
    assert "cookie" not in sent and "authorization" not in sent


def test_a_redirect_is_not_followed(serve):
    server = serve(http(b"", "302 Found", "Location: https://evil.test/\r\n"))
    found = server.web().request("a.example.com", "/", 100)
    assert found.status == 302 and len(server.connected) == 1


def test_a_long_answer_is_cut(serve):
    found = serve(http(b"x" * 5000)).web().request("a.example.com", "/", 100)
    assert len(found.body) == 100 and found.cut


def test_an_unreadable_answer_is_an_error(serve):
    assert code_of(serve(b"hello\r\n\r\n").web().request, "a.example.com", "/", 100) == "server_unreachable"


def test_a_slow_answer_is_ended(serve, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(web, "_MAX_SECONDS", 0.5)
    # Each byte comes in time, so only the limit for the whole connection helps.
    server = serve(http(b"x" * 1000), pause=0.05)
    start = time.monotonic()
    assert code_of(server.web().request, "a.example.com", "/", 2000) == "server_unreachable"
    assert time.monotonic() - start < 10


def test_a_silent_server_is_given_up(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(web, "_TIMEOUT", 0.5)
    start = time.monotonic()
    with socket.create_server(("127.0.0.1", 0)) as listener:
        silent = make_web(connect=lambda address, timeout: socket.create_connection(listener.getsockname(), timeout))
        assert code_of(silent.handshake, "a.example.com") == "server_unreachable"
        assert silent.accepts_old("a.example.com") is None
    assert time.monotonic() - start < 10


def test_a_certificate_that_is_not_trusted_ends_the_check(serve):
    server = serve(http(b"{}"))
    assert code_of(server.web(trusted=False).handshake, "a.example.com") == "not_trusted"
    assert code_of(server.web(trusted=False).request, "a.example.com", "/", 10) == "not_trusted"
    assert code_of(server.web().handshake, "b.example.com") == "not_trusted"
    assert not any(server.requests)


def test_a_handshake_gives_version_and_certificate(serve):
    found = serve().web().handshake("a.example.com")
    assert found.version == "TLSv1.3" and found.certificate["notAfter"]
    assert [rule for rule, _, _ in servers.check_tls(found, False)] == ["TLS-CERTIFICATE-ENDS"]


def test_a_server_without_old_versions_is_never_said_to_accept_them(serve):
    assert serve().web().accepts_old("a.example.com") in (False, None)


# MARK: Reading the answers


def test_tls():
    good = Handshake("TLSv1.3", "TLS_AES_256_GCM_SHA384", {"notAfter": "Jan  1 00:00:00 2090 GMT"})
    assert list(servers.check_tls(good, False)) == [] and list(servers.check_tls(good, None)) == []
    assert [hit[0] for hit in servers.check_tls(good, True)] == ["TLS-OLD-VERSION"]
    assert servers.tls_facts(good, None)["accepts_old_versions"] == "not known"
    assert list(servers.check_tls(Handshake("TLSv1.3", "x", {}), False)) == []


@pytest.mark.parametrize(
    ("value", "status", "rules"),
    [
        (LINKS, 200, ["LINK-ALL-PAGES"]),
        ({"applinks": {"details": [{"appID": f"DEMO.{APP}", "paths": ["/notes/*"]}]}}, 200, []),
        ({"applinks": {"details": {f"DEMO.{APP}": {"paths": ["/*"]}}}}, 200, ["LINK-ALL-PAGES"]),
        ({"applinks": {"details": [{"appID": f"DEMO.{APP}", "components": [{"/": "*", "?": {"a": "b"}}]}]}}, 200, []),
        ({"applinks": {"details": [{"appID": "DEMO.com.example.other", "paths": ["*"]}]}}, 200, ["LINK-APP-NOT-NAMED"]),
        ({"applinks": {"details": [1, {"appIDs": "x", "components": 5}]}}, 200, ["LINK-APP-NOT-NAMED"]),
        ({"applinks": []}, 200, ["LINK-APP-NOT-NAMED"]),
        ([], 200, ["LINK-FILE-UNUSABLE"]),
        (LINKS, 301, ["LINK-FILE-UNUSABLE"]),
        (LINKS, 404, ["LINK-FILE-UNUSABLE"]),
    ],
)
def test_universal_links(value, status: int, rules: list[str]):
    _, hits = servers.check_links(answer(value, status), APP, f"DEMO.{APP}")
    assert [hit[0] for hit in hits] == rules


def test_hostile_answers_do_not_break_the_checks():
    for body in (b"[" * 100_000, b"\xff\xfe", b"", b"null", b'{"issuer": 5}'):
        _, hits = servers.check_links(Answer(200, body), APP, None)
        assert hits[0][0] in ("LINK-FILE-UNUSABLE", "LINK-APP-NOT-NAMED")
        assert servers.check_sign_in(Answer(200, body), "a.example.com", "/x") is None
    _, hits = servers.check_links(Answer(200, json.dumps(LINKS).encode(), cut=True), APP, None)
    assert hits == [("LINK-FILE-UNUSABLE", servers.LINK_FILE, "too large")]
    _, hits = servers.check_sign_in(answer({"issuer": "https://[bad"}), "a.example.com", "/x")
    assert "OAUTH-ISSUER-DIFFERS" in {hit[0] for hit in hits}


@pytest.mark.parametrize(
    ("change", "rules"),
    [
        ({"grant_types_supported": ["authorization_code"]}, set()),
        ({}, {"OAUTH-WEAK-SERVER-OPTIONS"}),
        ({"issuer": "https://other.example.com"}, {"OAUTH-WEAK-SERVER-OPTIONS", "OAUTH-ISSUER-DIFFERS"}),
        ({"token_endpoint": "http://auth.example.com/t"}, {"OAUTH-WEAK-SERVER-OPTIONS", "OAUTH-PLAIN-ENDPOINT"}),
        ({"code_challenge_methods_supported": None}, {"OAUTH-WEAK-SERVER-OPTIONS", "OAUTH-NO-S256"}),
    ],
)
def test_sign_in_settings(change: dict, rules: set[str]):
    _, hits = servers.check_sign_in(answer(SIGN_IN | change), "auth.example.com", servers.SIGN_IN_FILES[0])
    assert {hit[0] for hit in hits} == rules


def test_linked_domains():
    rights = {
        "com.apple.developer.associated-domains": ["applinks:A.example.com?mode=developer", "webcredentials:b", 5]
    }
    assert servers.linked_domains(rights) == {"a.example.com": True}
    assert servers.linked_domains({"com.apple.developer.associated-domains": "applinks:x"}) == {}
    assert servers.is_linked("x.example.com", {"*.example.com": False})
    assert not servers.is_linked("example.com", {"*.example.com": False})


# MARK: The tools


def test_server_check(online: Online, audits: Audits, nets: Nets, tools):
    audits.app_collect("alpha", APP)
    found = online.server_check("alpha", APP, [*HOSTS, "WWW.example.com."], None)
    assert [row["host"] for row in found["servers"]] == HOSTS
    assert found["servers"][0]["links"] == {"status": 200, "apps_named": 1, "names_this_app": True}
    signing = found["servers"][1]["sign_in"]
    assert signing["code_exchange"] == "https://auth.example.com/oauth/token"
    assert signing["sign_in_page"] == "https://auth.example.com/authorize"
    assert rules_in(tools) == {"LINK-ALL-PAGES", "TLS-OLD-VERSION", "OAUTH-WEAK-SERVER-OPTIONS"}
    # The app does not name the sign-in server for its links, so that file is not asked for.
    assert ("auth.example.com", servers.LINK_FILE, None) not in nets.fake.asked
    assert any("auth.example.com" in text and "does not name this site" in text for text in found["not_checked"])
    rows = [row for row in log_rows(tools) if row["tool"] == "server_check"]
    assert [(row["event"], row["target"]["host"]) for row in rows] == [
        (event, host) for host in HOSTS for event in ("attempt", "result")
    ]
    ledger = Ledger(tools.session, "alpha", APP)
    states = {row["control"]: row for row in ledger.controls()}
    assert states["MASVS-NETWORK-1"]["automatic_checks"] and states["MASVS-NETWORK-1"]["state"] == "open"


def test_a_server_that_cannot_be_checked_is_never_called_fine(online: Online, audits: Audits, nets: Nets, tools):
    audits.app_collect("alpha", APP)
    nets.fake.untrusted.add("www.example.com")
    nets.fake.old["auth.example.com"] = None
    found = online.server_check("alpha", APP, HOSTS, None)
    assert found["servers"][0] == {"host": "www.example.com", "state": "not_trusted"}
    assert "TLS-NOT-TRUSTED" in rules_in(tools) and "TLS-OLD-VERSION" not in rules_in(tools)
    text = " ".join(found["not_checked"])
    assert "www.example.com: not checked further" in text and "TLS 1.0 or 1.1: this computer could not" in text
    assert log_rows(tools)[1]["outcome"] == "not_trusted"
    # Nothing is asked of a server whose certificate is not trusted.
    assert [what for host, what, _ in nets.fake.asked if host == "www.example.com"] == ["handshake"]


def test_an_address_in_an_answer_is_not_followed(online: Online, audits: Audits, nets: Nets):
    audits.app_collect("alpha", APP)
    elsewhere = SIGN_IN | {"jwks_uri": "https://evil.test/keys", "issuer": "https://evil.test"}
    nets.fake.answers[("auth.example.com", servers.SIGN_IN_FILES[0])] = answer(elsewhere)
    online.server_check("alpha", APP, HOSTS, None)
    assert {host for host, _, _ in nets.fake.asked} == set(HOSTS)


def test_secrets_in_an_answer_are_hidden(online: Online, audits: Audits, nets: Nets, tools):
    audits.app_collect("alpha", APP)
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    leaky = SIGN_IN | {"issuer": f"https://auth.example.com/{secret}", "userinfo_endpoint": f"http://x/{secret}"}
    nets.fake.answers[("auth.example.com", servers.SIGN_IN_FILES[0])] = answer(leaky)
    found = online.server_check("alpha", APP, HOSTS, None)
    saved = "".join(p.read_text(encoding="utf-8") for p in tools.session.folder.rglob("app-*.jsonl"))
    assert secret not in json.dumps(found) + saved and "OAUTH-PLAIN-ENDPOINT" in rules_in(tools)


def test_library_check(online: Online, audits: Audits, nets: Nets, tools):
    audits.app_collect("alpha", APP)
    assert code_of(online.library_check, "alpha", APP, None) == "nothing_audited"
    audits.app_audit("alpha", APP, None)
    found = online.library_check("alpha", APP, None)
    assert found["libraries"] == [{"name": "left-pad", "version": "1.1.0", "kind": "npm", "known": ["GHSA-demo-0001"]}]
    (lead,) = found["leads"]
    assert lead["file"] == "npm left-pad 1.1.0" and "An invented weakness (High)" in lead["places"][0]["quote"]
    assert any(text.startswith("1 CocoaPods: not checked") for text in found["not_checked"])
    # Exactly the name and version, and nothing about the app or its pods.
    sent = [json.loads(body) for _, _, body in nets.fake.asked if body]
    assert sent == [{"queries": [{"package": {"name": "left-pad", "ecosystem": "npm"}, "version": "1.1.0"}]}]
    assert {host for host, _, _ in nets.fake.asked} == {"api.osv.dev"}
    assert [row["event"] for row in log_rows(tools) if row["tool"] == "library_check"] == ["attempt", "result"]


def test_an_app_with_pods_only_contacts_nothing(online: Online, audits: Audits, nets: Nets, guest: FakeGuest, tools):
    guest.files[f"{DEMO_BUNDLE}/package.json"] = b"{}"
    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    found = online.library_check("alpha", APP, None)
    assert found["sent_to"] is None and nets.fake.asked == [] and found["leads"] == []
    assert any("CocoaPods: not checked" in text for text in found["not_checked"])
    states = {row["control"]: row for row in Ledger(tools.session, "alpha", APP).controls()}
    assert states["MASVS-CODE-3"]["automatic_checks"] is False and states["MASVS-CODE-3"]["state"] == "open"


def test_only_names_that_npm_allows_are_sent():
    def row(name: str, kind: str = "npm") -> dict:
        return {"name": name, "version": "1.0.0", "kind": kind}

    bad = ["../../x", "a b", "x" * 300, "@a/b/c", 'a"}', ""]
    good, others = weaknesses.split(
        [row("@scope/name"), *map(row, bad), row("Pod", "CocoaPods"), row("F", "framework")]
    )
    assert [r["name"] for r in good] == ["@scope/name"]
    assert others == {"npm": len(bad), "CocoaPods": 1, "framework": 1}


@pytest.mark.parametrize(
    "reply",
    [
        Answer(500, b"{}"),
        Answer(200, b"["),
        answer([]),
        answer({}),
        answer({"results": []}),
        Answer(200, b"{}", cut=True),
    ],
)
def test_a_wrong_answer_of_the_list_is_an_error_and_not_a_clean_result(reply: Answer):
    class Broken(FakeWeb):
        def request(self, *_):
            return reply

    rows = [{"name": "a", "version": "1", "kind": "npm"}]
    assert code_of(weaknesses.look_up, Broken(lambda host: True), rows) == "bad_reply"


def test_hostile_rows_of_the_list(nets: Nets):
    class Odd(FakeWeb):
        def request(self, host, path, limit, body=None):
            self.asked.append((host, path, body))
            if body:
                bad = [{"id": "../../etc"}, {"id": "GHSA-1/../x"}, 5, {"id": "GHSA-good-1"}]
                return answer({"results": [{"vulns": bad, "next_page_token": "x"}, 7]})
            return Answer(404)

    odd = Odd(lambda host: True)
    rows, partly = weaknesses.look_up(odd, [{"name": n, "version": "1", "kind": "npm"} for n in "ab"])
    assert [row["known"] for row in rows] == [["GHSA-good-1"], []] and partly
    assert weaknesses.details(odd, rows) == ({}, 1)
    assert [path for _, path, _ in odd.asked] == ["/v1/querybatch", "/v1/vulns/GHSA-good-1"]


def test_the_report_says_what_was_and_was_not_checked(online: Online, audits: Audits):
    def report() -> str:
        files = audits.report_write("alpha", APP, None, None, False, None, None)["files"]
        return Path(files["markdown"]["path"]).read_text(encoding="utf-8")

    audits.app_collect("alpha", APP)
    audits.app_audit("alpha", APP, None)
    before = report()
    assert "They were not compared with a list of known weaknesses." in before
    assert "was not used" in before and "The app's servers\n" not in before
    result = online.server_check("alpha", APP, HOSTS, None)
    online.library_check("alpha", APP, None)
    after = report()
    assert "was not used" not in after and "GHSA-demo-0001" in after and "Not checked" in after
    assert RULES["TLS-OLD-VERSION"].title in after
    # A lead of these checks can be recorded like any other.
    finding = audits.finding_record(
        "alpha", APP, None, "confirmed", None, None, None, None, [result["leads"][0]["id"]], {}, None
    )
    assert finding["finding"]["status"] == "confirmed"


def test_only_one_module_can_open_connections():
    package = Path(web.__file__).parent
    for path in package.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert path.name == "web.py" or not any(
            f"import {name}" in text for name in ("socket", "http", "urllib.request")
        )
