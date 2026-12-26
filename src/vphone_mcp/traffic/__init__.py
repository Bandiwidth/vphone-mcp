"""Recording a phone's web traffic on a Mac, and checking what was recorded.

Parts of the checks are adapted from corellium-addons-mcp, MIT, Copyright (c) 2026 Nexus. See LICENSE.addons in
the folder appaudit.
"""

from pathlib import Path


def recorder_source() -> Path:
    """The script that mitmdump runs. This server never imports it."""
    return Path(__file__).with_name("recorder.py")
