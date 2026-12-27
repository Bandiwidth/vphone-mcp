"""What this server may do beyond reading. Read once from the environment at start; no tool can change it."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from .errors import PhoneError

ENV_CHANGES = "VPHONE_MCP_ALLOW_CHANGES"
ENV_DESTRUCTIVE = "VPHONE_MCP_ALLOW_DESTRUCTIVE"
ENV_SECRETS = "VPHONE_MCP_ALLOW_SECRETS"

CHANGE = "change"
DESTROY = "destroy"
CLIPBOARD = "clipboard"
KEYCHAIN_LIST = "keychain-list"
KEYCHAIN_VALUE = "keychain-value"
SECRETS = (CLIPBOARD, KEYCHAIN_LIST, KEYCHAIN_VALUE)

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


def _switch(env: Mapping[str, str], name: str) -> bool:
    value = env.get(name, "").strip().lower()
    if value not in ("", "on", "off"):
        raise ValueError(f"{name} must be on or off.")
    return value == "on"


@dataclass(frozen=True)
class Permissions:
    change: bool = False
    destroy: bool = False
    secrets: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Permissions:
        secrets = frozenset(name.strip() for name in env.get(ENV_SECRETS, "").split(",") if name.strip())
        if unknown := sorted(secrets - set(SECRETS)):
            raise ValueError(f"{ENV_SECRETS}: {unknown[0]!r} is unknown. Name each one: {', '.join(SECRETS)}.")
        return cls(_switch(env, ENV_CHANGES), _switch(env, ENV_DESTRUCTIVE), secrets)

    def allows(self, permission: str) -> bool:
        return {CHANGE: self.change, DESTROY: self.destroy}.get(permission, permission in self.secrets)

    def require(self, permission: str) -> None:
        if self.allows(permission):
            return
        setting = {CHANGE: f"{ENV_CHANGES}=on", DESTROY: f"{ENV_DESTRUCTIVE}=on"}.get(
            permission, f"{permission} in {ENV_SECRETS}"
        )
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
            "settings": [ENV_CHANGES, ENV_DESTRUCTIVE, ENV_SECRETS],
        }
