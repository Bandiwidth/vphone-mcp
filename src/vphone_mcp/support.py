"""How far each tool was really tried, on Windows and on a Mac. The server shows this, so nobody has to guess.

A tool that is not named here counts as tested with fake phones only. Move it to `TRIED_ON_WINDOWS` when it has
worked on a real phone.
"""

from __future__ import annotations

MAC = "beta, untested on a real Mac"
WINDOWS = "tried on one real phone; what each tool was tried on is in its description"

# These did what they should on a real vphone-windows 0.6.0 phone on 26 December 2026.
TRIED_ON_WINDOWS = frozenset(
    {
        "app_foreground",
        "app_info",
        "app_launch",
        "apps_list",
        "crashes_list",
        "file_pull",
        "file_read",
        "files_find",
        "files_list",
        "machine_status",
        "machine_stop",
        "machines_list",
        "method_search",
        "screen_unlock",
        "screenshot",
        "server_status",
        "task_status",
        "ui_press",
    }
)
# What the same phone could not do, or what stayed open.
KNOWN_GAPS = {
    "logs_capture": "Windows: ran on a real phone, but no log line arrived.",
    "screen_swipe": "Windows: a real guest acknowledged the swipe. Scrolling remains unverified.",
    "screen_tap": "Windows: a real guest acknowledged the tap. Navigation remains unverified.",
    "screen_text": "Windows: ocr reads real screenshots. The phone tried so far gives no positions for tree.",
    "ui_swipe": "Windows: the phone tried so far refuses positions in points. Use screen_swipe there.",
    "ui_tap": "Windows: the phone tried so far gives no positions, so this refuses. Use screen_tap there.",
    "ui_tap_point": "Windows: the phone tried so far refuses positions in points. Use screen_tap there.",
    "ui_type": "Windows: sent to a real phone, but not yet seen to arrive in a field.",
}
# vphone-windows has nothing these could use.
MAC_ONLY = frozenset(
    {
        "capture_start",
        "capture_stop",
        "machine_delete",
        "snapshot_create",
        "snapshot_delete",
        "snapshot_revert",
        "snapshots_list",
    }
)
# These only use files on this computer.
NO_PHONE = frozenset(
    {
        "app_audit",
        "audit_status",
        "audits_list",
        "capabilities",
        "coverage_set",
        "database_read",
        "finding_record",
        "journey_compare",
        "journey_replay",
        "journey_start",
        "journey_status",
        "report_write",
        "traffic_audit",
        "traffic_export",
        "traffic_import",
        "traffic_list",
        "traffic_read",
        "traffic_websockets",
    }
)


def note(tool: str) -> str:
    """One line for the tool's description."""
    if tool in MAC_ONLY:
        return f"Mac only: {MAC}."
    if tool in NO_PHONE:
        return "Works on saved files. Tested on Windows. Mac: beta."
    if tool in KNOWN_GAPS:
        return f"{KNOWN_GAPS[tool]} Mac: {MAC}."
    tried = "tried on a real phone" if tool in TRIED_ON_WINDOWS else "tested with fake phones only"
    return f"Windows: {tried}. Mac: {MAC}."


def platforms() -> dict[str, str]:
    return {"windows": WINDOWS, "mac": MAC}
