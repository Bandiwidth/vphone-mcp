"""Invented servers for the checks that go online. Nothing here opens a connection."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from ..errors import PhoneError
from ..online import servers, weaknesses
from ..online.web import Answer, Handshake

LINKS = {
    "applinks": {"details": [{"appIDs": ["DEMO.com.example.demonotes"], "components": [{"/": "*"}]}]},
}
SIGN_IN = {
    "issuer": "https://auth.example.com",
    "authorization_endpoint": "https://auth.example.com/authorize",
    "token_endpoint": "https://auth.example.com/oauth/token",
    "grant_types_supported": ["authorization_code", "password"],
    "code_challenge_methods_supported": ["S256"],
}


def _json(value: Any) -> Answer:
    return Answer(200, json.dumps(value).encode(), {"content-type": "application/json"})


class FakeWeb:
    """Asks for the same permission as the real one, and keeps a list of what it was asked."""

    def __init__(self, allows: Callable[[str], bool]) -> None:
        self._allows = allows
        self.asked: list[tuple[str, str, bytes | None]] = []
        self.answers: dict[tuple[str, str], Answer] = {
            ("www.example.com", servers.LINK_FILE): _json(LINKS),
            ("auth.example.com", servers.SIGN_IN_FILES[0]): _json(SIGN_IN),
        }
        self.old: dict[str, bool | None] = {"auth.example.com": True}
        self.untrusted: set[str] = set()
        self.known = {"left-pad": ["GHSA-demo-0001"]}

    def _note(self, host: str, what: str, body: bytes | None = None) -> None:
        if not self._allows(host):
            raise PhoneError("host_not_allowed", "The user has not allowed this host.")
        self.asked.append((host, what, body))

    def handshake(self, host: str) -> Handshake:
        self._note(host, "handshake")
        if host in self.untrusted:
            raise PhoneError("not_trusted", f"{host}: self-signed certificate")
        return Handshake("TLSv1.3", "TLS_AES_256_GCM_SHA384", {"notAfter": "Jan  1 00:00:00 2090 GMT"})

    def accepts_old(self, host: str) -> bool | None:
        self._note(host, "old handshake")
        return self.old.get(host, False)

    def request(self, host: str, path: str, limit: int, body: bytes | None = None) -> Answer:
        self._note(host, path, body)
        if host == weaknesses.HOST and body is not None:
            names = [query["package"]["name"] for query in json.loads(body)["queries"]]
            return _json({"results": [{"vulns": [{"id": i} for i in self.known.get(name, [])]} for name in names]})
        if host == weaknesses.HOST:
            text = {"summary": "An invented weakness", "database_specific": {"severity": "HIGH"}}
            return self.answers.get((host, path), _json(text))
        return self.answers.get((host, path), Answer(404))
