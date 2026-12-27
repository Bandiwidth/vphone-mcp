"""The only place in this server that opens a connection to a server on the internet.

Which hosts are allowed is checked here for every connection, not only by the tools. A name from an app or a server
must not lead into the user's own network, so only public addresses count. Redirects are never followed.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from .. import __version__
from ..errors import PhoneError

PORT = 443
# For each step of a connection.
_TIMEOUT = 10.0
# For one connection as a whole, so that a server that sends one byte after the other cannot hold it open. A step that
# is already waiting then still ends only with its own limit.
_MAX_SECONDS = 30.0
# Networks that have only IPv6 reach an IPv4 address through these.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    # Longer than the limit. The body holds only the start then.
    cut: bool = False


@dataclass(frozen=True)
class Handshake:
    version: str
    cipher: str
    certificate: dict[str, Any] = field(default_factory=dict)


def _failed(host: str, why: str, code: str = "server_unreachable") -> PhoneError:
    return PhoneError(code, f"{host}: {why}")


def is_public(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        # An IPv6 address can stand for an IPv4 address, which then has to be public itself.
        inner = address.ipv4_mapped or address.sixtofour
        if address in _NAT64:
            inner = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        if inner is not None and not is_public(str(inner)):
            return False
    return address.is_global and not address.is_multicast


class Web:
    """HTTPS to allowed hosts. `connect`, `resolve` and `trust` are other than usual only in tests."""

    def __init__(
        self,
        allows: Callable[[str], bool],
        *,
        resolve: Callable[..., Any] = socket.getaddrinfo,
        connect: Callable[..., socket.socket] = socket.create_connection,
        trust: Callable[[], ssl.SSLContext] = ssl.create_default_context,
    ) -> None:
        self._allows, self._resolve, self._connect, self._trust = allows, resolve, connect, trust

    def _address(self, host: str) -> str:
        if not self._allows(host):
            raise PhoneError(
                "host_not_allowed",
                "The user has not allowed this host.",
                hint="Only the user can add it, in VPHONE_MCP_CHECK_HOSTS. Do not look for a way around it.",
            )
        try:
            rows = self._resolve(host, PORT, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise _failed(host, "its name could not be found.") from None
        addresses = [str(row[4][0]) for row in rows]
        # One private address among public ones is enough to refuse, because either could be used.
        if not addresses or not all(map(is_public, addresses)):
            raise _failed(
                host, "it leads to an address that is not public, so it was not contacted.", "private_address"
            )
        return addresses[0]

    @contextmanager
    def _open(self, host: str, context: ssl.SSLContext) -> Iterator[ssl.SSLSocket]:
        # The address that was checked is the one that is used. Another look-up could give a different one.
        address = self._address(host)
        try:
            plain = self._connect((address, PORT), timeout=_TIMEOUT)
        except OSError:
            raise _failed(host, "no connection.") from None
        timer = threading.Timer(_MAX_SECONDS, _end, (plain,))
        timer.daemon = True
        timer.start()
        try:
            with context.wrap_socket(plain, server_hostname=host, do_handshake_on_connect=False) as secure:
                timer.args = (secure,)
                secure.do_handshake()
                yield secure
        except ssl.SSLCertVerificationError as error:
            raise _failed(host, str(error.verify_message)[:200] or "not trusted", "not_trusted") from None
        finally:
            timer.cancel()
            plain.close()

    def handshake(self, host: str) -> Handshake:
        """Connects and hangs up again."""
        try:
            with self._open(host, self._trust()) as secure:
                name = secure.cipher()
                return Handshake(secure.version() or "", name[0] if name else "", dict(secure.getpeercert() or {}))
        except (ssl.SSLError, OSError):
            raise _failed(host, "no secure connection.") from None

    def accepts_old(self, host: str) -> bool | None:
        """Whether the server still takes TLS 1.0 or 1.1. None when that could not be found out from here."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Nothing is sent over this connection, so nobody has to be trusted.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
            context.minimum_version, context.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        except (ssl.SSLError, ValueError, AttributeError):
            return None
        try:
            with self._open(host, context) as secure:
                return secure.version() in ("TLSv1", "TLSv1.1")
        except ssl.SSLError as error:
            # Only an answer of the server counts. Many computers have the old versions turned off themselves.
            return False if "ALERT" in str(error.reason or "").upper() else None
        except (OSError, PhoneError):
            return None

    def request(self, host: str, path: str, limit: int, body: bytes | None = None) -> Answer:
        """One GET, or a POST when there is a body. No cookies, no sign-in, no redirects."""
        headers = {"User-Agent": f"vphone-mcp/{__version__}", "Accept": "application/json", "Connection": "close"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            with self._open(host, self._trust()) as secure:
                connection = http.client.HTTPSConnection(host, PORT)
                connection.sock = secure
                connection.request("GET" if body is None else "POST", path, body, headers)
                answer = connection.getresponse()
                data = answer.read(limit + 1)
                names = {name.lower(): value[:1000] for name, value in answer.getheaders()}
                return Answer(answer.status, data[:limit], names, len(data) > limit)
        except (OSError, http.client.HTTPException, ValueError):
            raise _failed(host, "no readable answer.") from None


def _end(connection: socket.socket) -> None:
    try:
        # Not the method of an SSL socket, which would let the other thread go on without encryption.
        socket.socket.shutdown(connection, socket.SHUT_RDWR)
    except OSError:
        return
