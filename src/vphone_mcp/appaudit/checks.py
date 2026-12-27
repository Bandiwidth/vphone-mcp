"""Checks on single files of an app. They read what they are given, and never a phone or a server.

Each check yields hits: a rule, the place in the file, and a quote. A value that looks like a secret is never quoted.
"""

from __future__ import annotations

import base64
import itertools
import json
import re
import time
from collections.abc import Iterator
from typing import Any

from ..redact import MARK, is_sensitive_key, redact_text

Hit = tuple[str, str, str]

_MAX_QUOTE = 200
_MAX_LEAVES = 50_000
_MAX_DEPTH = 60
_MAX_MATCHES = 500
_WEEK = 7 * 86400
_OLDEST_IOS = 15
_OLD_TLS = frozenset({"TLSv1.0", "TLSv1.1", "SSLv3"})
# Apple: on iOS 10 and later, NSAllowsArbitraryLoads is ignored when one of these is present.
_ATS_OVERRIDES = ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking")

_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,4096}\.eyJ[A-Za-z0-9_-]{6,8192}\.[A-Za-z0-9_-]{0,2048}")
_SECRETS = (
    ("SECRET-PRIVATE-KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("SECRET-AWS-KEY-ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SECRET-GOOGLE-API-KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
)
_CLOUD = (
    (
        "CLOUD-FIREBASE",
        re.compile(
            r"https?://[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})?\.(?:firebaseio\.com|firebasedatabase\.app)\b"
            r"|(?<![a-z0-9._-])[a-z0-9_-][a-z0-9._-]{0,200}\.(?:appspot\.com|firebasestorage\.app)\b",
            re.IGNORECASE,
        ),
    ),
    ("CLOUD-SUPABASE", re.compile(r"https://[a-z0-9-]{1,63}\.supabase\.co\b", re.IGNORECASE)),
    (
        "CLOUD-COGNITO-POOL",
        re.compile(r"\b[a-z]{2}-[a-z]{1,20}-\d:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.IGNORECASE),
    ),
    (
        "CLOUD-BUCKET",
        re.compile(
            r"https?://(?:[a-z0-9._-]{1,200}\.s3(?:[.-][a-z0-9-]{1,40})?\.amazonaws\.com"
            r"|s3(?:[.-][a-z0-9-]{1,40})?\.amazonaws\.com/[a-z0-9._-]{1,200}"
            r"|storage\.googleapis\.com/[a-z0-9._-]{1,200}|[a-z0-9-]{1,63}\.blob\.core\.windows\.net)",
            re.IGNORECASE,
        ),
    ),
)
_WEAK_CIPHER = re.compile(r"AES/ECB|\bmode\.ECB\b|\bDES-(?:CBC|ECB)\b|\bDESede\b|\bTripleDES\b|\bRC4\b", re.IGNORECASE)
_OLD_HASH = re.compile(r"\bcreateHash\(\s{0,4}[\"'](?:md5|sha1)[\"']|\bCryptoJS\.(?:MD5|SHA1)\b", re.IGNORECASE)
# Servers for development, and addresses inside a private network.
_TEST_SERVER = re.compile(
    r"\b(?:https?|wss?)://(?:localhost|127\.0\.0\.1|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|[a-z0-9-]{1,63}\.ngrok(?:-free)?\.(?:io|app|dev)"
    r"|(?:[a-z0-9-]{1,63}[.-]){0,4}(?:staging|stage|dev|test|qa|uat|preprod|internal)(?:[.-][a-z0-9-]{1,63}){1,5})"
    r"(?![a-z0-9.-])(?::\d{1,5})?",
    re.IGNORECASE,
)
SESSION_COOKIE = re.compile(r"sess|auth|token|jwt|login|remember|\bsid\b|user", re.IGNORECASE)
_IN_SCRIPTS = (("CRYPTO-WEAK-CIPHER", _WEAK_CIPHER), ("CRYPTO-OLD-HASH", _OLD_HASH))
_BEARER = re.compile(r"\bbearer\s{1,4}[A-Za-z0-9._+/=-]{8,}", re.IGNORECASE)
_ASSIGNED = re.compile(
    r"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\b[\"']?\s{0,4}[:=]\s{0,4}\S{4,}",
    re.IGNORECASE,
)
_PERSONAL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,4}\.[A-Za-z]{2,24}\b"
    r"|\b\d{3}-\d{2}-\d{4}\b"
)
_SENSITIVE_CLAIMS = frozenset(
    "password passwd secret client_secret ssn tax_id card_number credit_card cvv pin private_key phone phone_number "
    "address dob date_of_birth birth_date birthdate".split()
)


def is_on(value: Any) -> bool:
    """Whether a setting is on. Some tools write true as a number or a word."""
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1")
    return isinstance(value, (bool, int, float)) and value != 0


def quote(text: Any) -> str:
    # Redacted before it is cut, so that half a secret is still recognized.
    return redact_text(str(text)[:4000])[:_MAX_QUOTE]


def _texts(value: Any) -> list[str]:
    return [str(item).strip() for item in value if str(item).strip()] if isinstance(value, list) else []


# MARK: Settings and entitlements


def url_schemes(info: dict[str, Any]) -> list[str]:
    types = info.get("CFBundleURLTypes")
    rows = types if isinstance(types, list) else []
    return [scheme for row in rows if isinstance(row, dict) for scheme in _texts(row.get("CFBundleURLSchemes"))]


def check_settings(info: dict[str, Any]) -> Iterator[Hit]:
    """The app's Info.plist."""
    ats = info.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if is_on(ats.get("NSAllowsArbitraryLoads")) and not any(name in ats for name in _ATS_OVERRIDES):
            yield "IOS-ATS-ARBITRARY-LOADS", "NSAppTransportSecurity.NSAllowsArbitraryLoads", "true"
        for name, rule in (
            ("NSAllowsArbitraryLoadsInWebContent", "IOS-ATS-WEB-CONTENT"),
            ("NSAllowsLocalNetworking", "IOS-ATS-LOCAL-NETWORK"),
        ):
            if is_on(ats.get(name)):
                yield rule, f"NSAppTransportSecurity.{name}", "true"
        domains = ats.get("NSExceptionDomains")
        for domain, settings in domains.items() if isinstance(domains, dict) else ():
            if not isinstance(settings, dict):
                continue
            place = f"NSExceptionDomains.{quote(domain)}"
            for prefix in ("NSException", "NSTemporaryException"):
                if is_on(settings.get(f"{prefix}AllowsInsecureHTTPLoads")):
                    yield "IOS-ATS-DOMAIN-HTTP", place, quote(domain)
                    break
            for prefix in ("NSException", "NSTemporaryException"):
                version = str(settings.get(f"{prefix}MinimumTLSVersion") or "").strip()
                if version in _OLD_TLS:
                    yield "IOS-ATS-DOMAIN-OLD-TLS", place, f"{quote(domain)}: {version}"
                    break
    for scheme in url_schemes(info):
        yield "IOS-URL-SCHEME", "CFBundleURLTypes", quote(scheme)
    for name in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace"):
        if is_on(info.get(name)):
            yield "IOS-FILE-SHARING", name, "true"
    minimum = str(info.get("MinimumOSVersion") or "").strip()
    major = re.match(r"\d{1,3}(?=\.|$)", minimum)
    if major and int(major[0]) < _OLDEST_IOS:
        yield "IOS-OLD-MINIMUM", "MinimumOSVersion", quote(minimum)


def check_entitlements(entitlements: dict[str, Any]) -> Iterator[Hit]:
    if is_on(entitlements.get("get-task-allow")):
        yield "IOS-DEBUGGABLE", "get-task-allow", "true"
    for group in _texts(entitlements.get("keychain-access-groups")):
        # Development builds commonly get `<team ID>.*`.
        if group == "*" or group.endswith(".*"):
            yield "IOS-KEYCHAIN-WILDCARD", "keychain-access-groups", quote(group)
    for group in _texts(entitlements.get("com.apple.security.application-groups")):
        yield "IOS-APP-GROUP", "com.apple.security.application-groups", quote(group)


# MARK: Privacy manifests


def privacy_facts(manifest: dict[str, Any]) -> dict[str, Any]:
    def rows(name: str) -> list[dict[str, Any]]:
        value = manifest.get(name)
        return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []

    return {
        "tracking": is_on(manifest["NSPrivacyTracking"]) if "NSPrivacyTracking" in manifest else None,
        "tracking_domains": _texts(manifest.get("NSPrivacyTrackingDomains"))[:50],
        "collected_data": [
            str(row["NSPrivacyCollectedDataType"])
            for row in rows("NSPrivacyCollectedDataTypes")
            if row.get("NSPrivacyCollectedDataType")
        ][:100],
        "required_reason_apis": [
            str(row.get("NSPrivacyAccessedAPIType") or "unknown") for row in rows("NSPrivacyAccessedAPITypes")
        ][:50],
    }


def check_privacy(manifest: dict[str, Any]) -> Iterator[Hit]:
    """A PrivacyInfo.xcprivacy file, of the app or of a library in it."""
    if is_on(manifest.get("NSPrivacyTracking")) and not _texts(manifest.get("NSPrivacyTrackingDomains")):
        yield "PRIVACY-TRACKING-NO-DOMAINS", "NSPrivacyTrackingDomains", "empty"
    apis = manifest.get("NSPrivacyAccessedAPITypes")
    for row in apis if isinstance(apis, list) else ():
        if isinstance(row, dict) and not _texts(row.get("NSPrivacyAccessedAPITypeReasons")):
            name = quote(row.get("NSPrivacyAccessedAPIType") or "unknown")
            yield "PRIVACY-API-NO-REASON", "NSPrivacyAccessedAPITypes", name


# MARK: Tokens


def _part(segment: str) -> dict[str, Any] | None:
    try:
        value = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def read_token(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Header and content of a JSON web token. The signature is not checked."""
    header, content, _ = token.split(".", 2)
    first, second = _part(header), _part(content)
    return None if first is None or second is None else (first, second)


def check_token(token: str, place: str, now: float) -> Iterator[Hit]:
    parts = read_token(token)
    if parts is None:
        return
    header, content = parts
    if str(header.get("alg") or "none").lower() == "none":
        yield "JWT-UNSIGNED", place, "alg: none"
    links = [name for name in ("jku", "x5u", "jwk") if name in header]
    if re.search(r"\.\.|[/\\';]", str(header.get("kid") or "")):
        links.append("kid")
    if links:
        yield "JWT-KEY-LINK", place, ", ".join(links)
    names = sorted(str(name) for name in content if str(name).lower() in _SENSITIVE_CLAIMS)
    if names:
        yield "JWT-SENSITIVE-CONTENT", place, quote(", ".join(names))
    if str(content.get("role")) in ("anon", "service_role"):
        # Supabase makes these to last for years.
        return
    expiry, issued = content.get("exp"), content.get("iat")
    if expiry is None:
        yield "JWT-NO-EXPIRY", place, "no exp"
    elif isinstance(expiry, (int, float)):
        life = expiry - (issued if isinstance(issued, (int, float)) else now)
        if life > _WEEK:
            yield "JWT-LONG-LIFE", place, f"about {life / 86400:.0f} days"
    if missing := [name for name in ("iss", "aud") if not content.get(name)]:
        yield "JWT-NO-ISSUER", place, f"no {' and no '.join(missing)}"


# MARK: Contents


def leaves(value: Any) -> Iterator[tuple[str, str, str]]:
    """Every text in a plist or JSON value, with its path and the name it stands under."""
    stack: list[tuple[str, str, Any, int]] = [("", "", value, 0)]
    count = 0
    while stack and count < _MAX_LEAVES:
        path, name, item, depth = stack.pop()
        count += 1
        if isinstance(item, str):
            yield path or "whole file", name, item
        elif depth < _MAX_DEPTH and isinstance(item, dict):
            children = [(f"{path}.{key}" if path else str(key), str(key), v, depth + 1) for key, v in item.items()]
            stack.extend(reversed(children))
        elif depth < _MAX_DEPTH and isinstance(item, list):
            stack.extend((f"{path}[{i}]", name, v, depth + 1) for i, v in reversed(list(enumerate(item))))


def _looks_like_value(text: str) -> bool:
    """Leaves out labels such as "Enter your password", and words."""
    return 8 <= len(text) <= 8192 and not re.search(r"\s", text) and (len(text) >= 20 or not text.isalpha())


def _token_hits(text: str, place: str, in_app: bool, now: float) -> Iterator[Hit]:
    for match in _JWT.finditer(text):
        parts = read_token(match[0])
        role = str(parts[1].get("role")) if parts else ""
        if not in_app:
            yield "STORAGE-SECRET-IN-FILE", place, MARK
        elif role == "service_role":
            yield "SECRET-SUPABASE-SERVICE", place, MARK
        elif role != "anon":
            yield "SECRET-IN-APP", place, MARK
        yield from check_token(match[0], place, now)


def _value_hits(text: str, place: str, in_app: bool, now: float) -> Iterator[Hit]:
    yield from _token_hits(text, place, in_app, now)
    for rule, pattern in _SECRETS:
        if pattern.search(text):
            yield (rule if in_app else "STORAGE-SECRET-IN-FILE"), place, MARK
    if in_app:
        for rule, pattern in _CLOUD:
            for match in pattern.finditer(text):
                yield rule, place, quote(match[0])
    for match in _TEST_SERVER.finditer(text):
        yield "APP-TEST-SERVER", place, quote(match[0])


def check_values(value: Any, *, in_app: bool, now: float | None = None) -> Iterator[Hit]:
    """A plist or JSON file, either part of the app or of the data it keeps on the phone."""
    now = time.time() if now is None else now
    for path, name, text in leaves(value):
        place = quote(path)
        hits = list(_value_hits(text, place, in_app, now))
        yield from hits
        known = any(MARK == found for _, _, found in hits)
        if not known and is_sensitive_key(name) and _looks_like_value(text):
            rule = "SECRET-COGNITO-CLIENT" if in_app and name == "AppClientSecret" else "SECRET-IN-APP"
            yield (rule if in_app else "STORAGE-SECRET-IN-FILE"), place, MARK


def _matches(pattern: re.Pattern[str], text: str) -> Iterator[tuple[str, str]]:
    line, start, seen = 1, 0, 0
    for match in itertools.islice(pattern.finditer(text), _MAX_MATCHES):
        line += text.count("\n", seen, match.start())
        start = max(start, text.rfind("\n", seen, match.start()) + 1)
        seen = match.start()
        yield match[0], f"line {line}, character {seen - start + 1}"


def check_text(text: str, *, in_app: bool, script: bool = False, now: float | None = None) -> Iterator[Hit]:
    """Any other text file. Scripts in apps can be one single line, so places have a column too."""
    now = time.time() if now is None else now

    for found, place in _matches(_JWT, text):
        yield from _token_hits(found, place, in_app, now)
    for rule, pattern in _SECRETS:
        for _, place in _matches(pattern, text):
            yield (rule if in_app else "STORAGE-SECRET-IN-FILE"), place, MARK
    for found, place in _matches(_TEST_SERVER, text):
        yield "APP-TEST-SERVER", place, quote(found)
    if not in_app:
        for _, place in _matches(_ASSIGNED, text):
            yield "STORAGE-SECRET-IN-FILE", place, MARK
        return
    for rule, pattern in (*_CLOUD, *(_IN_SCRIPTS if script else ())):
        for found, place in _matches(pattern, text):
            yield rule, place, quote(found)


def program_hits(text: str) -> Iterator[tuple[str, int, str]]:
    """The same for text out of a program, with the position in the text instead of a line."""
    for match in _JWT.finditer(text):
        parts = read_token(match[0])
        role = str(parts[1].get("role")) if parts else ""
        if parts and role != "anon":
            rule = "SECRET-SUPABASE-SERVICE" if role == "service_role" else "SECRET-IN-APP"
            yield rule, match.start(), MARK
    for rule, pattern in _SECRETS:
        for match in pattern.finditer(text):
            yield rule, match.start(), MARK
    for rule, pattern in (*_CLOUD, ("APP-TEST-SERVER", _TEST_SERVER)):
        for match in pattern.finditer(text):
            yield rule, match.start(), quote(match[0])


def check_log_line(line: str, place: str) -> Iterator[Hit]:
    if any(pattern.search(line) for pattern in (_JWT, _BEARER, _ASSIGNED)):
        yield "LOG-SECRET", place, MARK
    if _PERSONAL.search(line):
        yield "LOG-PERSONAL", place, MARK


# MARK: Libraries

_POD = re.compile(r'  - "?([A-Za-z0-9_.+/-]{1,200}) \(([0-9][0-9A-Za-z._+-]{0,60})\)"?:?\s*')
_NPM_VERSION = re.compile(r"[~^=<>!\s]{0,4}([0-9]{1,9}\.[0-9]{1,9}(?:\.[0-9]{1,9})?(?:[-+][0-9A-Za-z.-]{1,60})?)")
_VERSION = re.compile(r"[0-9][0-9A-Za-z._+-]{0,60}")


def framework(info: dict[str, Any]) -> dict[str, str] | None:
    """Name and version from the Info.plist of a framework."""
    bundle_id = str(info.get("CFBundleIdentifier") or "")
    pod = bundle_id.startswith("org.cocoapods.")
    name = bundle_id[14:] if pod else str(info.get("CFBundleName") or info.get("CFBundleExecutable") or "")
    version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()
    if not name or not _VERSION.fullmatch(version):
        return None
    return {"name": name[:200], "version": version, "kind": "CocoaPods" if pod else "framework"}


def pods(lock: str) -> Iterator[dict[str, str]]:
    """The pods in a Podfile.lock. Parts of a pod, such as Firebase/Core, count as the pod."""
    inside = False
    for line in lock.splitlines():
        if line.rstrip() == "PODS:":
            inside = True
        elif inside and line[:1].strip():
            return
        elif inside and (match := _POD.fullmatch(line)):
            yield {"name": match[1].split("/")[0], "version": match[2], "kind": "CocoaPods"}


def npm_packages(package: dict[str, Any]) -> Iterator[dict[str, str]]:
    """What a package.json asks for. The app can hold a newer version, and tools for developers are left out."""
    rows = package.get("dependencies")
    for name, wanted in rows.items() if isinstance(rows, dict) else ():
        if match := _NPM_VERSION.match(str(wanted)):
            yield {"name": str(name)[:200], "version": match[1], "kind": "npm"}
