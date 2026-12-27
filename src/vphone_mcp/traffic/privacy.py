"""What recorded traffic says about people and devices: trackers, device IDs and places, next to the privacy file.

The idea and a part of the list of trackers come from an add-on under the MIT licence, see `appaudit/LICENSE.addons`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

from ..appaudit.checks import _PERSONAL, quote
from ..redact import MARK
from . import schema
from .store import Exchange

Hit = tuple[str, str, str, str]

# Not complete, and no list can be. Some of these services also do harmless things, such as crash reports.
TRACKERS = {
    "doubleclick.net": "Google Ads",
    "googlesyndication.com": "Google Ads",
    "googleadservices.com": "Google Ads",
    "google-analytics.com": "Google Analytics",
    "app-measurement.com": "Google Analytics for Firebase",
    "crashlytics.com": "Firebase Crashlytics",
    "crashlyticsreports-pa.googleapis.com": "Firebase Crashlytics",
    "graph.facebook.com": "Meta",
    "facebook.com": "Meta",
    "facebook.net": "Meta",
    "appsflyer.com": "AppsFlyer",
    "appsflyersdk.com": "AppsFlyer",
    "adjust.com": "Adjust",
    "adjust.io": "Adjust",
    "branch.io": "Branch",
    "app.link": "Branch",
    "kochava.com": "Kochava",
    "singular.net": "Singular",
    "mixpanel.com": "Mixpanel",
    "amplitude.com": "Amplitude",
    "segment.io": "Segment",
    "segment.com": "Segment",
    "braze.com": "Braze",
    "braze.eu": "Braze",
    "appboy.com": "Braze",
    "onesignal.com": "OneSignal",
    "clevertap-prod.com": "CleverTap",
    "flurry.com": "Flurry",
    "applovin.com": "AppLovin",
    "unityads.unity3d.com": "Unity Ads",
    "vungle.com": "Vungle",
    "inmobi.com": "InMobi",
    "criteo.com": "Criteo",
    "scorecardresearch.com": "Comscore",
    "tiktokv.com": "TikTok",
    "analytics.tiktok.com": "TikTok",
    "ads.linkedin.com": "LinkedIn",
    "tr.snapchat.com": "Snap",
    "bugsnag.com": "Bugsnag",
    "sentry.io": "Sentry",
    "datadoghq.com": "Datadog",
    "nr-data.net": "New Relic",
    "hotjar.com": "Hotjar",
    "fullstory.com": "FullStory",
    "posthog.com": "PostHog",
}
_DEVICE_ID = re.compile(
    r"(?:idfa|idfv|ifa|ifv|adid|gaid|udid|imei|macaddr(?:ess)?|serial(?:number|no)|identifierfor(?:vendor|advertis(?:er|ing))"
    r"|(?:advertis(?:ing|er)|vendor|device|hardware)(?:id|identifier|uuid))"
)
_LATITUDE = re.compile(r"(?:^|[^a-z])lat$|latitude$", re.IGNORECASE)
_LONGITUDE = re.compile(r"(?:^|[^a-z])(?:lon|lng|long)$|longitude$", re.IGNORECASE)
# Apple calls a position with three or more decimal places precise.
_PRECISE = re.compile(r"-?\d{1,3}\.\d{3,20}")
_PAIR = re.compile(r"-?\d{1,2}\.\d{3,20}\s?,\s?-?\d{1,3}\.\d{3,20}")
_MAX_FIELDS = 50_000
_MAX_TRACKERS = 100
_PREFIX = "NSPrivacyCollectedDataType"
_DECLARED_AS = {
    "device ID": f"{_PREFIX}DeviceID",
    "precise location": f"{_PREFIX}PreciseLocation",
    "email address": f"{_PREFIX}EmailAddress",
}


def tracker_of(host: str) -> str | None:
    """The service behind a host, if it is a known one."""
    parts = host.split(".")
    return next((TRACKERS[name] for i in range(len(parts)) if (name := ".".join(parts[i:])) in TRACKERS), None)


def _fields(exchange: Exchange) -> Iterator[tuple[str, str, str]]:
    """Everything with a name that the app sent: place, name and value."""
    for name, value in exchange.request.headers:
        yield "sent, header", re.sub(r"^x-", "", name, flags=re.IGNORECASE), value
    for name, value in parse_qsl(exchange.url.query):
        yield "address", name, value
    message = exchange.request
    if message.body.text and message.kind == "application/x-www-form-urlencoded":
        for name, value in parse_qsl(message.body.text):
            yield "sent, body", name, value
    stack: list[tuple[str, Any]] = [("", message.body.json)]
    for _ in range(_MAX_FIELDS):
        if not stack:
            return
        name, item = stack.pop()
        if isinstance(item, dict):
            stack += [(str(key), value) for key, value in item.items()]
        elif isinstance(item, list):
            stack += [(name, value) for value in item]
        elif isinstance(item, (str, int, float)) and not isinstance(item, bool):
            yield "sent, body", name, str(item)


def _is_device_id(name: str, value: str) -> bool:
    # iOS gives only zeros when the user has refused tracking.
    plain = re.sub(r"[-_.\s]", "", name).lower()
    return bool(_DEVICE_ID.fullmatch(plain)) and len(value) >= 6 and bool(re.search(r"[1-9a-z]", value, re.IGNORECASE))


@dataclass
class Privacy:
    """Collects over all requests of an audit. Values are never kept."""

    trackers: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Known trackers among the hosts that nobody named as the app's own.
    others: dict[str, str] = field(default_factory=dict)
    sent: dict[str, tuple[str, str]] = field(default_factory=dict)

    def note_other(self, host: str) -> None:
        if len(self.others) < _MAX_TRACKERS and (service := tracker_of(host)):
            self.others[host] = service

    def check(self, exchange: Exchange) -> Iterator[Hit]:
        label = schema.endpoint(exchange)

        def note(kind: str, place: str) -> str:
            full = f"request {exchange.reference}, {place}"
            self.sent.setdefault(kind, (label, full))
            return full

        service = tracker_of(exchange.host)
        if service and (exchange.host in self.trackers or len(self.trackers) < _MAX_TRACKERS):
            row = self.trackers.setdefault(exchange.host, {"host": exchange.host, "service": service, "requests": 0})
            row["requests"] += 1
            yield "PRIVACY-TRACKER", exchange.host, f"request {exchange.reference}", service
        latitude = longitude = None
        seen = set()
        for place, name, value in _fields(exchange):
            if _is_device_id(name, value) and name not in seen and len(seen) < 20:
                seen.add(name)
                yield "PRIVACY-DEVICE-ID", label, note("device ID", f"{place}, {quote(name)}"), MARK
            if _PRECISE.fullmatch(value):
                latitude = latitude or (f"{place}, {quote(name)}" if _LATITUDE.search(name) else None)
                longitude = longitude or (name if _LONGITUDE.search(name) else None)
            elif _PAIR.fullmatch(value):
                latitude = longitude = f"{place}, {quote(name)}"
            if "email address" not in self.sent and "@" in value[:2000] and _PERSONAL.search(value[:2000]):
                note("email address", f"{place}, {quote(name)}")
        if latitude and longitude:
            yield "PRIVACY-LOCATION", label, note("precise location", latitude), MARK

    def compare(self, manifests: list[dict[str, Any]]) -> Iterator[Hit]:
        """What the traffic shows and no privacy file of the app or its libraries declares."""
        declared = {name for row in manifests for name in _names(row, "collected_data")}
        domains = {name.lower().strip(".") for row in manifests for name in _names(row, "tracking_domains")}
        for kind, (label, place) in self.sent.items():
            if _DECLARED_AS[kind] not in declared:
                yield "PRIVACY-DATA-NOT-DECLARED", label, place, f"{kind}: {_DECLARED_AS[kind]} is not declared"
        for host, row in self.trackers.items():
            row["declared"] = any(host == name or host.endswith("." + name) for name in domains)
            if not row["declared"]:
                yield "PRIVACY-TRACKER-NOT-DECLARED", host, "NSPrivacyTrackingDomains", f"{row['service']} is not there"


def _names(row: dict[str, Any], name: str) -> list[str]:
    value = row.get(name)
    return [item for item in value if isinstance(item, str) and item] if isinstance(value, list) else []
