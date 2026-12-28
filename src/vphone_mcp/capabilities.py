"""Report the installed MCP surface and the evidence available for each tool."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from . import __version__, catalog
from .errors import PhoneError
from .http_driver import VphonedHttpDriver
from .lifecycle import Lifecycle
from .socket_driver import VphoneSocketDriver
from .support import MAC_ONLY, NO_PHONE, note
from .tools import TOOL_METHODS, Tools
from .traffic.capture import Captures

_HOST_TOOLS = MAC_ONLY | {"machine_start", "machine_stop", "machine_create", "creation_cancel"}
# Each group accepts more than one route. A missing alternate method does not disable the whole tool.
_ALTERNATIVES = {
    "screen_text": {
        "accessibility": {"ui.tree"},
        "guest_ocr": {"ui.ocr"},
    },
    "ui_press": {"button": {"input.button"}, "key": {"input.key"}},
    "ui_tap_point": {
        "tap": {"device.screen", "input.tap"},
        "double_tap": {"device.screen", "input.double_tap"},
        "long_press": {"device.screen", "input.long_press"},
    },
    "ui_type": {"keys": {"input.type"}, "paste": {"input.paste"}},
    "ui_wait": {"shown": {"ui.wait"}, "gone": {"ui.wait_gone"}, "tree_fallback": {"ui.tree"}},
}
_LOCAL_TOOLS = NO_PHONE | {
    "capabilities",
    "capture_status",
    "machines_list",
    "server_status",
    "task_status",
    "traffic_export",
}


def capabilities(
    tools: Tools,
    lifecycle: Lifecycle,
    captures: Captures,
    registered: Mapping[str, str | None],
    machine: str,
    probe: bool,
) -> dict[str, Any]:
    machines = tools.machines
    machines.require_allowed(machine)
    windows = machine in machines.windows
    driver = VphonedHttpDriver if windows else VphoneSocketDriver
    platform_limits = MAC_ONLY | set(driver.lacks) if windows else frozenset(driver.lacks)
    uses = TOOL_METHODS | driver.tool_methods
    known = set(catalog.pinned(driver.pinned_version))
    live: set[str] | None = None
    check: dict[str, Any] = {"source": "pinned_catalog", "requested": probe}
    if probe:
        check["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            phone = machines.phone(machine)
            live = set(phone.methods(refresh=True))
        except PhoneError as error:
            check |= {"guest_responded": False, "problem": error.to_dict()}
        else:
            check |= {"source": "live_catalog", "guest_responded": True, "method_count": len(live)}
    methods = known if live is None else live

    try:
        lifecycle.check_backend(machine)
    except PhoneError as error:
        host_problem = error.to_dict()
    else:
        host_problem = None

    rows = {}
    for name, permission in sorted(registered.items()):
        name = name.removeprefix("vphone_")
        allowed = permission is None or machines.permissions.allows(permission)
        missing = sorted(set(uses.get(name, {})) - methods)
        row: dict[str, Any] = {"permission": permission, "allowed": allowed, "evidence": note(name)}
        if name in platform_limits:
            row["support"] = "unsupported_platform"
        elif name in _HOST_TOOLS and host_problem:
            row |= {"support": "host_setup_needed", "problem": host_problem}
        elif name == "capture_start" and not (captures.mitmdump and captures.mitmdump.is_file()):
            row |= {"support": "host_setup_needed", "problem": {"code": "mitmdump_missing"}}
        elif name in _LOCAL_TOOLS:
            row["support"] = "local"
        elif name in _ALTERNATIVES:
            alternatives = _ALTERNATIVES[name]
            if name == "screen_text":
                screenshot_methods = set(uses.get("screenshot", {}))
                alternatives = alternatives | {"guest_ocr": screenshot_methods | {"ui.ocr"}}
                if sys.platform in {"win32", "darwin"}:
                    alternatives["host_ocr"] = screenshot_methods
            paths = {route: sorted(required - methods) for route, required in alternatives.items()}
            row |= {"support": "routes", "routes": paths}
        elif missing:
            row |= {"support": "missing_methods", "missing_methods": missing}
        else:
            row["support"] = "declared"
        rows[f"vphone_{name}"] = row
    return {
        "machine": machine,
        "server_version": __version__,
        "backend": driver.kind,
        "host_platform": sys.platform,
        "pinned_guest_version": driver.pinned_version,
        "catalog": check,
        "tools": rows,
        "capture": {
            "web": "unsupported_platform" if windows else rows["vphone_capture_start"]["support"],
            "offline_alternative": "vphone_traffic_import",
        },
        "not_in_build": ["frida", "packet_capture", "request_resend"],
    }
