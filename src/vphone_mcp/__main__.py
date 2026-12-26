from __future__ import annotations

import logging
import os
import sys
import threading

from .control import Control
from .inbox import Inbox
from .lifecycle import Lifecycle
from .machines import Config, Machines
from .server import build_server
from .session import Session
from .system import System
from .tools import Tools
from .traffic.capture import Captures


def main() -> None:
    # Stdout carries the MCP protocol, so everything else goes to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    usual_umask = os.umask(0o077)
    try:
        config = Config.from_env()
    except ValueError as error:
        sys.exit(f"vphone-mcp: {error}")
    machines = Machines(config.library, config.allowed, config.windows, permissions=config.permissions)
    session = Session(config.artifacts)
    control = Control(machines, session, Inbox(config.inbox))
    # vphone's own programs make their files as they do when the user starts them.
    system = System(umask=usual_umask)
    lifecycle = Lifecycle(
        control,
        vphone_cli=config.vphone_cli,
        windows_app=config.windows_app,
        system=system,
    )
    captures = Captures(control, lifecycle, mitmdump=config.mitmdump, system=system)
    # In the background, because a phone that does not answer must not hold up the server.
    threading.Thread(target=captures.recover, daemon=True).start()
    build_server(Tools(machines, session), control, lifecycle, captures).run(transport="stdio")


if __name__ == "__main__":
    main()
