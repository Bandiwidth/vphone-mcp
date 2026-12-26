"""Hides likely secrets in text that goes to the model.

Best effort: it recognizes known shapes and telling names. It cannot see secrets in screenshots, or an
unlabelled value that looks like ordinary text.
"""

from __future__ import annotations

import re
from typing import Any

MARK = "[REDACTED]"

_NAME = (
    r"(?:pass(?:word|wd|phrase|code)?|pwd|secret(?:[_-]?key)?|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|client[_-]?secret|auth(?:orization)?|credentials?|cookie|"
    r"session[_-]?(?:id|key|token)|bearer|otp|pin[_-]?code|jwt)"
)
_SENSITIVE_KEY = re.compile(
    r"pass(?:word|wd|phrase|code)|^pass$|^pwd$|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|authorization|credential|cookie|session[_-]?(?:id|key)|^otp$|"
    r"pin[_-]?code|jwt",
    re.IGNORECASE,
)

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        MARK,
    ),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?"), MARK),
    (re.compile(r"\b(Bearer|Basic|Digest)[ \t]+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), rf"\1 {MARK}"),
    (
        re.compile(
            r"""\b((?:Proxy-)?Authorization|(?:Set-)?Cookie)((?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?)[^\r\n"'\\]+""",
            re.IGNORECASE,
        ),
        rf"\1\2{MARK}",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MARK),
    (re.compile(r"\bAIza[A-Za-z0-9_-]{35}"), MARK),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"), MARK),
    (re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"), MARK),
    (re.compile(r"\b[srp]k_(?:live|test)_[A-Za-z0-9]{10,}"), MARK),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), MARK),
    (re.compile(r"([a-z][a-z0-9+.-]{1,20}://[^\s/:@]{1,200}:)[^\s/@]{1,200}@", re.IGNORECASE), rf"\1{MARK}@"),
    (
        re.compile(
            rf"""(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{{0,60}}?{_NAME}(?:\\?["'])?[ \t]*[=:][ \t]*)"""
            r"""(?!(?:\\?["'])?\[REDACTED\])"""
            r"""(?:\\"(?:[^"\\\r\n]|\\[^"\r\n])*(?:\\")?|"(?:[^"\\\r\n]|\\.)*"?|'(?:[^'\\\r\n]|\\.)*'?"""
            r"""|[^\s,;&"'<>}\]]+)""",
            re.IGNORECASE,
        ),
        rf"\1{MARK}",
    ),
    (
        re.compile(rf"(<key>[^<]{{0,80}}{_NAME}[^<]{{0,80}}</key>\s*<(string|data)>)[^<]*(</\2>)", re.IGNORECASE),
        rf"\1{MARK}\3",
    ),
)


def redact_text(text: str) -> str:
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def is_sensitive_key(key: str) -> bool:
    # camelCase names such as refreshToken or userPassword match as substrings.
    return bool(_SENSITIVE_KEY.search(key))


def redact(value: Any, *, depth: int = 0) -> Any:
    """Redact every string in a JSON-like value, and whole values under sensitive names."""
    if depth > 60:
        return MARK
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            redact_text(str(k)): (
                MARK
                if is_sensitive_key(str(k)) and v is not None and not isinstance(v, bool)
                else redact(v, depth=depth + 1)
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, depth=depth + 1) for item in value]
    return value
