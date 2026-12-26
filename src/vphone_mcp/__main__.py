from __future__ import annotations

import logging
import os
import sys

from .machines import Config, Machines
from .server import build_server
from .session import Session
from .tools import Tools


def main() -> None:
    # Stdout carries the MCP protocol, so everything else goes to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    os.umask(0o077)
    try:
        config = Config.from_env()
    except ValueError as error:
        sys.exit(f"vphone-mcp: {error}")
    tools = Tools(Machines(config.library, config.allowed, config.windows), Session(config.artifacts))
    build_server(tools).run(transport="stdio")


if __name__ == "__main__":
    main()
