"""What this server may do beyond reading. Read once from the environment at start; no tool can change it."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass

from .errors import PhoneError

ENV_CHANGES = "VPHONE_MCP_ALLOW_CHANGES"
ENV_DESTRUCTIVE = "VPHONE_MCP_ALLOW_DESTRUCTIVE"
ENV_SECRETS = "VPHONE_MCP_ALLOW_SECRETS"
ENV_CHECK_HOSTS = "VPHONE_MCP_CHECK_HOSTS"
ENV_LIBRARY_CHECK = "VPHONE_MCP_ALLOW_LIBRARY_CHECK"

CHANGE = "change"
DESTROY = "destroy"
CLIPBOARD = "clipboard"
KEYCHAIN_LIST = "keychain-list"
KEYCHAIN_VALUE = "keychain-value"
TRAFFIC_EXPORT = "traffic-export"
SECRETS = (CLIPBOARD, KEYCHAIN_LIST, KEYCHAIN_VALUE, TRAFFIC_EXPORT)
# These send something to other computers than the phone.
SERVER_CHECK = "server-check"
LIBRARY_CHECK = "library-check"

# Every vphoned method that is not a plain read, with the permission it needs. A method that is neither here nor
# in `phone.READ_ONLY_METHODS` is never sent.
ACTION_METHODS: dict[str, str] = {
    "apps.install": CHANGE,
    "apps.launch": CHANGE,
    "apps.open_url": CHANGE,
    "apps.terminate": CHANGE,
    "display.auto_lock.set": CHANGE,
    "files.copy": CHANGE,
    "files.mkdir": CHANGE,
    "files.rename": CHANGE,
    "input.button": CHANGE,
    "input.double_tap": CHANGE,
    "input.key": CHANGE,
    "input.long_press": CHANGE,
    "input.paste": CHANGE,
    "input.swipe": CHANGE,
    "input.tap": CHANGE,
    "input.touch_sequence": CHANGE,
    "input.type": CHANGE,
    "screen.unlock": CHANGE,
    "security.ca_install": CHANGE,
    "security.ca_remove": CHANGE,
    "ui.tap_element": CHANGE,
    "apps.uninstall": DESTROY,
    "files.remove": DESTROY,
    "clipboard.get": CLIPBOARD,
    "keychain.list": KEYCHAIN_LIST,
    "keychain.get": KEYCHAIN_VALUE,
}

# vphone asks for force on these, although nothing is lost by them. Only a traffic capture sends them, and only for
# the certificate it made itself.
FORCED_CHANGES = frozenset({"security.ca_install", "security.ca_remove"})


_HOST = re.compile(r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _switch(env: Mapping[str, str], name: str) -> bool:
    value = env.get(name, "").strip().lower()
    if value not in ("", "on", "off"):
        raise ValueError(f"{name} must be on or off.")
    return value == "on"


def _hosts(text: str) -> tuple[str, ...]:
    names = tuple(dict.fromkeys(name.strip().rstrip(".").lower() for name in text.split(",") if name.strip()))
    for name in names:
        # "*.com" would allow nearly every server there is. The last part of a name is never a number, as in an address.
        if not _HOST.fullmatch(name) or name.startswith("*.") and name.count(".") < 2 or len(name) > 253:
            raise ValueError(
                f"{ENV_CHECK_HOSTS}: {name!r} is not allowed. Give names such as api.example.com or *.example.com."
            )
    return names


@dataclass(frozen=True)
class Permissions:
    change: bool = False
    destroy: bool = False
    secrets: frozenset[str] = frozenset()
    # Servers that a tool may contact by itself. Empty: none.
    hosts: tuple[str, ...] = ()
    libraries: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Permissions:
        secrets = frozenset(name.strip() for name in env.get(ENV_SECRETS, "").split(",") if name.strip())
        if unknown := sorted(secrets - set(SECRETS)):
            raise ValueError(f"{ENV_SECRETS}: {unknown[0]!r} is unknown. Name each one: {', '.join(SECRETS)}.")
        hosts, libraries = _hosts(env.get(ENV_CHECK_HOSTS, "")), _switch(env, ENV_LIBRARY_CHECK)
        return cls(_switch(env, ENV_CHANGES), _switch(env, ENV_DESTRUCTIVE), secrets, hosts, libraries)

    def allows(self, permission: str) -> bool:
        switches = {
            CHANGE: self.change,
            DESTROY: self.destroy,
            SERVER_CHECK: bool(self.hosts),
            LIBRARY_CHECK: self.libraries,
        }
        return switches.get(permission, permission in self.secrets)

    def allows_host(self, host: str) -> bool:
        # Only a plain name of one server. Anything else could mean another server to whatever connects to it.
        if len(host) > 253 or host.startswith("*") or not _HOST.fullmatch(host):
            return False
        return any(host == name or name.startswith("*.") and host.endswith(name[1:]) for name in self.hosts)

    def require(self, permission: str) -> None:
        if self.allows(permission):
            return
        setting = {
            CHANGE: f"{ENV_CHANGES}=on",
            DESTROY: f"{ENV_DESTRUCTIVE}=on",
            SERVER_CHECK: f"the names of the servers in {ENV_CHECK_HOSTS}",
            LIBRARY_CHECK: f"{ENV_LIBRARY_CHECK}=on",
        }.get(permission, f"{permission} in {ENV_SECRETS}")
        raise PhoneError(
            "disabled",
            "This tool is turned off in the server's settings.",
            hint=f"Only the user can turn it on, with {setting}. Do not look for a way around it.",
        )

    def summary(self) -> dict[str, object]:
        return {
            "change": self.change,
            "destroy": self.destroy,
            "secrets": {name: name in self.secrets for name in SECRETS},
            "check_hosts": list(self.hosts),
            "library_check": self.libraries,
            "settings": [ENV_CHANGES, ENV_DESTRUCTIVE, ENV_SECRETS, ENV_CHECK_HOSTS, ENV_LIBRARY_CHECK],
        }
