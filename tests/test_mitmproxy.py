"""The parts of a capture that need the real mitmproxy. All connections stay on 127.0.0.1.

They run only when VPHONE_MCP_TEST_MITMDUMP names a mitmdump that was installed with pip.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import http.server
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from vphone_mcp.control import Control
from vphone_mcp.fake import network
from vphone_mcp.fake.guest import FakeGuest
from vphone_mcp.inbox import Inbox
from vphone_mcp.lifecycle import Lifecycle
from vphone_mcp.machines import Machines
from vphone_mcp.permissions import Permissions
from vphone_mcp.session import Session
from vphone_mcp.system import System
from vphone_mcp.traffic import store
from vphone_mcp.traffic.capture import Capture, Captures, fingerprint
from vphone_mcp.traffic.keeper import proxy_command

MITMDUMP = os.environ.get("VPHONE_MCP_TEST_MITMDUMP")
pytestmark = pytest.mark.skipif(not MITMDUMP, reason="VPHONE_MCP_TEST_MITMDUMP is not set")

HOST = "api.example.test"


class Server(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_) -> None:
        pass

    def _send(self, body: bytes, **headers: str) -> None:
        self.send_response(200)
        for name, value in {"Content-Type": "application/json", **headers}.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/ws":
            return self._websocket()
        if self.path == "/packed":
            return self._send(gzip.compress(b'{"packed": true}'), Content_Encoding="gzip")
        if self.path == "/large":
            return self._send(b"x" * (6 << 20), Content_Type="text/plain")
        if self.path == "/long":
            return self._send(("\u00e9" * (200 << 10)).encode(), Content_Type="text/plain")
        if self.path == "/picture":
            return self._send(b"\x89PNG", Content_Type="image/png")
        self._send(b'{"hello": "phone"}', Set_Cookie="a=1")

    def do_POST(self) -> None:
        self._send(self.rfile.read(int(self.headers["Content-Length"])))

    def _websocket(self) -> None:
        key = self.headers["Sec-WebSocket-Key"].encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key).digest()).decode())
        self.end_headers()
        self.wfile.write(b"\x81\x05hello" + b"\x88\x02\x03\xe8")
        self.wfile.flush()
        self.connection.settimeout(5)
        try:
            while self.connection.recv(1000):
                pass
        except OSError:
            pass
        self.close_connection = True


def make_certificate(folder: Path) -> tuple[Path, Path]:
    """A test CA and a server certificate, made by the cryptography package that comes with mitmproxy."""
    script = """
import datetime, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
def name(text): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
def make(subject, issuer, key, signer, extension):
    b = x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
    b = b.serial_number(x509.random_serial_number()).not_valid_before(start)
    b = b.not_valid_after(start + datetime.timedelta(days=30))
    b = b.add_extension(extension, critical=isinstance(extension, x509.BasicConstraints))
    return b.sign(signer, hashes.SHA256())
ca, leaf = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
root = make("Test CA", "Test CA", ca, ca, x509.BasicConstraints(ca=True, path_length=None))
cert = make(sys.argv[2], "Test CA", leaf, ca, x509.SubjectAlternativeName([x509.DNSName(sys.argv[2])]))
pem = lambda c: c.public_bytes(s.Encoding.PEM)
key = leaf.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
open(sys.argv[1] + "/ca.pem", "wb").write(pem(root))
open(sys.argv[1] + "/server.pem", "wb").write(key + pem(cert))
"""
    python = Path(MITMDUMP).with_name("python.exe" if os.name == "nt" else "python")
    subprocess.run([python, "-c", script, str(folder), HOST], check=True, timeout=60)
    return folder / "ca.pem", folder / "server.pem"


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[int, Path]]:
    """An HTTPS server on 127.0.0.1, and the CA it needs trust in."""
    ca, own = make_certificate(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(own)
    listener = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    listener.socket = context.wrap_socket(listener.socket, server_side=True)
    threading.Thread(target=listener.serve_forever, daemon=True).start()
    yield listener.server_port, ca
    listener.shutdown()
    listener.server_close()


def through(proxy: int, port: int, ca: Path | None, request: bytes | None) -> bytes:
    """What a phone does: a SOCKS5 connection to an address, TLS with the name, one request."""
    with socket.create_connection(("127.0.0.1", proxy), 20) as connection:
        connection.sendall(b"\x05\x01\x00")
        assert connection.recv(2) == b"\x05\x00"
        connection.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", port))
        assert connection.recv(10)[:2] == b"\x05\x00"
        context = ssl.create_default_context(cafile=str(ca) if ca else None)
        with context.wrap_socket(connection, server_hostname=HOST) as secure:
            if request is None:
                return b""
            secure.sendall(request)
            out = b""
            while chunk := secure.recv(65536):
                out += chunk
            return out


def get(path: str, *headers: str) -> bytes:
    lines = [f"GET {path} HTTP/1.1", f"Host: {HOST}", *(headers or ("Connection: close",)), "", ""]
    return "\r\n".join(lines).encode()


class Proxy:
    def __init__(self, folder: Path, *extra: str, seconds: float = 60) -> None:
        self.output = folder / "0001-capture.jsonl"
        capture = Capture("x", "alpha", "s", "f", time.time(), time.time() + seconds - 120, {})
        argv = proxy_command(Path(MITMDUMP), capture, folder, self.output, os.getpid())
        self.process = System().spawn([*argv, *extra], folder / "proxy.log")
        self.ca = folder / "proxy" / "mitmproxy-ca-cert.pem"
        ready, deadline = folder / "ready.json", time.monotonic() + 40
        while not (ready.exists() and self.ca.exists()):
            assert self.process.poll() is None and time.monotonic() < deadline, (folder / "proxy.log").read_text()
            time.sleep(0.05)
        self.port = json.loads(ready.read_text())["port"]

    def items(self, done) -> list:
        deadline = time.monotonic() + 20
        while True:
            found = list(store.read(self.output, 1))
            if done(found):
                return found
            assert time.monotonic() < deadline, found
            time.sleep(0.05)


@pytest.fixture
def start(tmp_path: Path) -> Iterator:
    started: list[Proxy] = []

    def run(*extra: str, **options) -> Proxy:
        started.append(Proxy(tmp_path, *extra, **options))
        return started[-1]

    yield run
    for proxy in started:
        proxy.process.kill()
        proxy.process.wait(20)


def test_https_is_recorded(start, server):
    port, ca = server
    proxy = start("--set", f"ssl_verify_upstream_trusted_ca={ca}")
    assert b"phone" in through(proxy.port, port, proxy.ca, get("/v1/hello?a=1", "Cookie: b=2", "Connection: close"))
    body = b"name=demo&password=not-a-real-password"
    head = f"POST /login HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    through(proxy.port, port, proxy.ca, head.encode() + body)
    for path in ("/packed", "/large", "/long", "/picture"):
        through(proxy.port, port, proxy.ca, get(path))
    hello, login, packed, large, long, picture = proxy.items(lambda rows: len(rows) >= 6)
    assert (hello.method, hello.host, hello.url.path, hello.url.query) == ("GET", HOST, "/v1/hello", "a=1")
    assert hello.status == 200 and hello.response.body.json == {"hello": "phone"} and hello.is_own
    assert hello.request.value("cookie") == "b=2" and hello.response.values("set-cookie") == ["a=1"]
    assert hello.tls == "TLSv1.3"
    assert login.request.body.text == body.decode()
    assert packed.response.body.json == {"packed": True}
    assert large.response.body.left_out == "too large"
    assert long.response.body.cut and set(long.response.body.text) == {"\u00e9"}
    assert picture.response.body.left_out == "binary" or picture.response.body.left_out == "media"
    assert proxy.output.stat().st_mode & 0o077 == 0 or os.name == "nt"


def test_a_websocket_is_recorded(start, server):
    port, ca = server
    proxy = start("--set", f"ssl_verify_upstream_trusted_ca={ca}")
    upgrade = ("Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13")
    key = "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA=="
    threading.Thread(target=through, args=(proxy.port, port, proxy.ca, get("/ws", *upgrade, key)), daemon=True).start()
    (row,) = proxy.items(lambda rows: rows)
    assert row.status == 101 and row.websocket["messages"][0]["text"] == "hello"
    assert row.websocket["messages"][0]["from"] == "server"


def test_a_phone_that_refuses_the_certificate(start, server):
    port, ca = server
    proxy = start("--set", f"ssl_verify_upstream_trusted_ca={ca}")
    # Trusts only the real server, as an app with a pinned certificate does.
    with pytest.raises(ssl.SSLCertVerificationError):
        through(proxy.port, port, ca, get("/"))
    assert proxy.items(lambda rows: rows) == [store.Notice("refused", HOST, "phone")]


def test_a_server_the_proxy_does_not_trust(start, server):
    port, _ = server
    proxy = start()
    try:
        through(proxy.port, port, proxy.ca, get("/"))
    except OSError:
        pass
    assert store.Notice("refused", HOST, "proxy") in proxy.items(lambda rows: rows)


def test_a_connection_without_a_request(start, server):
    port, ca = server
    proxy = start("--set", f"ssl_verify_upstream_trusted_ca={ca}")
    through(proxy.port, port, proxy.ca, None)
    assert proxy.items(lambda rows: rows) == [store.Notice("silent", HOST)]


def test_it_ends_by_itself_and_makes_a_new_certificate_each_time(start, tmp_path: Path):
    proxy = start(seconds=3)
    assert proxy.process.wait(30) == 0
    assert json.loads(proxy.output.read_text().splitlines()[-1])["type"] == "end"
    first = fingerprint(proxy.ca.read_text())
    (tmp_path / "again").mkdir()
    assert fingerprint(Proxy(tmp_path / "again", seconds=1).ca.read_text()) != first


# MARK: All of it, with a real keeper


class LinuxAsMac(System):
    def runs(self, platform: str) -> bool:
        return True


class World:
    """A fake phone behind a real `vphone.sock`, a small stand-in for vphone-cli, and the real keeper and mitmdump."""

    def __init__(self, tmp: Path) -> None:
        self.tmp, self.folder = tmp, tmp / "library" / "alpha"
        self.folder.mkdir(parents=True)
        network.save(self.folder, {"mode": "nat"})
        self.guest = FakeGuest()
        self.guest.folder = self.folder
        self.listener = socket.socket(socket.AF_UNIX)
        # A socket's path has room for about 100 characters, and temporary folders can be longer, above all on a Mac.
        with tempfile.TemporaryDirectory(prefix="vpt-", dir="/tmp") as short:
            (Path(short) / "alpha").symlink_to(self.folder)
            self.listener.bind(f"{short}/alpha/vphone.sock")
        self.listener.listen()
        threading.Thread(target=self._serve, daemon=True).start()
        cli = tmp / "vphone-cli"
        cli.write_text(
            f"#!{sys.executable}\nimport sys\nfrom vphone_mcp.fake.programs import _vphone_cli\n"
            "_vphone_cli(sys.argv[1:], {})\n"
        )
        cli.chmod(0o700)
        self.new_server()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.guest.serve, args=(connection,), daemon=True).start()

    def new_server(self) -> None:
        machines = Machines(self.tmp / "library", ("alpha",), permissions=Permissions(change=True))
        self.session = Session(self.tmp / "sessions")
        control = Control(machines, self.session, Inbox(self.tmp / "inbox"))
        system = LinuxAsMac()
        lifecycle = Lifecycle(control, vphone_cli=self.tmp / "vphone-cli", system=system)
        self.captures = Captures(control, lifecycle, mitmdump=Path(MITMDUMP), system=system)

    def record(self) -> dict:
        return json.loads((self.tmp / "sessions" / "captures" / "alpha.json").read_text())

    def assert_restored(self, before: dict) -> None:
        assert network.saved(self.folder) == before and network.live(self.folder) == before
        assert self.guest.anchors == {}
        captures = self.tmp / "sessions" / "captures"
        assert not (captures / "alpha.json").exists() and not list(captures.glob("*/proxy"))


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    if not hasattr(socket, "AF_UNIX") or sys.platform == "win32":
        pytest.skip("needs Unix sockets and signals")
    made = World(tmp_path)
    yield made
    made.listener.close()


def is_running(pid: int) -> bool:
    return System().identity(pid) is not None


def wait_for_end(pid: int) -> None:
    deadline = time.monotonic() + 20
    while is_running(pid):
        assert time.monotonic() < deadline
        time.sleep(0.1)


def test_a_whole_capture(world: World):
    started = world.captures.capture_start("alpha", 5)
    record = world.record()
    assert started["state"] == "recording" and is_running(record["pid"]) and is_running(record["proxy_pid"])
    assert network.live(world.folder)["intercept"] == f"socks5://127.0.0.1:{record['port']}"
    assert list(world.guest.anchors) == [record["certificate"]]
    assert world.captures.capture_stop("alpha")["state"] == "stopped"
    assert not is_running(record["proxy_pid"])
    world.assert_restored({"mode": "nat"})
    (row,) = world.session.artifacts("alpha")
    lines = world.session.locate(row).read_text().splitlines()
    assert [json.loads(line)["type"] for line in lines] == ["start", "end"]


def test_the_keeper_goes_on_without_the_server_and_ends_on_a_signal(world: World):
    world.captures.capture_start("alpha", 5)
    record = world.record()
    os.kill(record["pid"], signal.SIGTERM)
    wait_for_end(record["pid"])
    world.assert_restored({"mode": "nat"})


def test_after_kill_9_the_proxy_ends_and_the_next_server_cleans_up(world: World):
    network.save(world.folder, {"mode": "tunnel"})
    network.start(world.folder)
    world.captures.capture_start("alpha", 5)
    record = world.record()
    os.kill(record["pid"], signal.SIGKILL)
    # Without its keeper, mitmdump must not go on reading the phone's traffic.
    wait_for_end(record["proxy_pid"])
    assert world.guest.anchors
    world.new_server()
    assert world.captures.capture_status("alpha")["state"] == "cleanup_needed"
    world.captures.recover()
    world.assert_restored({"mode": "tunnel"})
    assert world.captures.capture_status("alpha")["last"]["reason"] == "interrupted"
