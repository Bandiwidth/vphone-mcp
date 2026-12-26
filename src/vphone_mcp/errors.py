from __future__ import annotations

import json
from typing import Any

from .redact import redact_text


class PhoneError(Exception):
    """A failure the model can act on. `retryable` marks a connection flap, not a refusal."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        hint: str | None = None,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.retryable = retryable
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        # Phone-made messages can quote file contents or arguments.
        body: dict[str, Any] = {"code": self.code, "message": redact_text(self.message)}
        if self.hint:
            body["hint"] = redact_text(self.hint)
        return body | self.details

    def to_json(self) -> str:
        return json.dumps({"error": self.to_dict()}, ensure_ascii=False)


def not_supported(what: str) -> PhoneError:
    return PhoneError(
        "not_supported",
        f"{what} is not supported on this phone.",
        hint="The phone's vphoned does not offer it, usually because it is an older version. "
        "machine_status lists the tools this phone cannot run.",
        details={"missing": what},
    )
