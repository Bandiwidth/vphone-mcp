"""Reading the text in a screenshot on this computer, with what Windows and macOS have built in."""

from __future__ import annotations

import json
import math
import os
import subprocess
from pathlib import Path
from typing import Any

from .errors import PhoneError
from .system import System

_SCRIPTS = Path(__file__).parent / "data"
_MAX_LINES = 1000
_SIDES = ("x", "y", "width", "height")


def _command(system: System, image: Path) -> list[str] | None:
    if system.runs("win32"):
        folder = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0"
        options = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
        return [str(folder / "powershell.exe"), *options, str(_SCRIPTS / "ocr-windows.ps1"), str(image)]
    if system.runs("darwin"):
        return ["/usr/bin/osascript", "-l", "JavaScript", str(_SCRIPTS / "ocr-mac.js"), str(image)]
    return None


def read_image(image: Path, system: System | None = None) -> list[dict[str, Any]] | None:
    """The lines of text, each with its box as fractions of the image. None if this computer cannot read text."""
    system = system or System()
    command = _command(system, image)
    if command is None:
        return None
    failed = PhoneError("ocr_failed", "This computer could not read the text in the screenshot.")
    try:
        code, output, _ = system.capture(command, timeout=90)
        reply = json.loads(output) if code == 0 else None
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        raise failed from None
    if not isinstance(reply, dict):
        raise failed
    if reply.get("error") == "no language":
        return None
    if not isinstance(reply.get("lines"), list):
        raise failed
    return [row for row in reply["lines"][:_MAX_LINES] if _is_line(row)]


def _is_line(row: Any) -> bool:
    if not isinstance(row, dict) or not isinstance(row.get("text"), str):
        return False
    values = [row.get(side) for side in _SIDES]
    return all(type(value) in (int, float) and math.isfinite(value) and -0.05 <= value <= 1.05 for value in values)
