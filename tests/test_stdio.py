"""Starts the real commands as Cursor would and talks MCP to them."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

EXPECTED_TOOLS = {
    "vphone_app_foreground",
    "vphone_app_info",
    "vphone_apps_list",
    "vphone_crashes_list",
    "vphone_file_pull",
    "vphone_file_read",
    "vphone_files_find",
    "vphone_files_list",
    "vphone_logs_capture",
    "vphone_machine_status",
    "vphone_machines_list",
    "vphone_method_search",
    "vphone_screen_text",
    "vphone_screenshot",
    "vphone_server_status",
}


def with_server(args: list[str], check, env: dict[str, str] | None = None) -> None:
    async def run() -> None:
        with anyio.fail_after(60):
            parameters = StdioServerParameters(command=sys.executable, args=args, env=env)
            async with stdio_client(parameters) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                await check(session)

    anyio.run(run)


def test_demo_server(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        listed = (await session.list_tools()).tools
        assert {t.name for t in listed} == EXPECTED_TOOLS
        assert all(t.annotations.readOnlyHint and t.description for t in listed)

        async def call(name: str, **arguments):
            result = await session.call_tool(name, arguments)
            return result.isError, result.content

        failed, content = await call("vphone_machine_status", machine="demo-phone")
        assert not failed and json.loads(content[0].text)["connection"] == "fake guest"

        failed, content = await call("vphone_screenshot", machine="demo-phone")
        assert not failed and [c.type for c in content] == ["text", "image"]

        failed, content = await call("vphone_screen_text", machine="demo-old-phone", mode="ocr")
        assert failed and "ui.ocr is not supported on this phone." in content[0].text

        failed, content = await call("vphone_machine_status", machine="demo-windows-phone")
        status = json.loads(content[0].text)
        assert not failed and status["reachable"] and status["pinned_version"] == "2.20.0"

        failed, content = await call("vphone_screenshot", machine="demo-windows-phone")
        assert not failed and content[1].mimeType == "image/jpeg"

        failed, content = await call("vphone_apps_list", machine="private-phone")
        assert failed and "machine_not_allowed" in content[0].text

        failed, _ = await call("vphone_apps_list", machine="demo-phone", limit=100000)
        assert failed

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path)], check)


def test_real_server_starts_without_a_phone(tmp_path: Path):
    (tmp_path / "mine").mkdir()

    async def check(session: ClientSession) -> None:
        status = json.loads((await session.call_tool("vphone_server_status", {})).content[0].text)
        assert status["allowed_machines"] == ["mine", "windows"]
        result = await session.call_tool("vphone_machine_status", {"machine": "mine"})
        problem = json.loads(result.content[0].text)["problem"]["code"]
        assert problem == ("unsupported_platform" if sys.platform == "win32" else "not_running")

        problem = await session.call_tool("vphone_machine_status", {"machine": "windows"})
        code = json.loads(problem.content[0].text)["problem"]["code"]
        assert code == ("wrong_phone" if sys.platform == "win32" else "unsupported_platform")

    # A listener of this test's own stands where the phone's port should be.
    server = socket.create_server(("127.0.0.1", 0))
    phone = tmp_path / "windows"
    phone.mkdir()
    (phone / "ecid").write_text("0x1", encoding="ascii")
    env = {
        "VPHONE_MCP_WINDOWS_PHONES": json.dumps(
            {"windows": {"folder": str(phone), "port": server.getsockname()[1]}}
        ),
        "VPHONE_MCP_LIBRARY": str(tmp_path),
        "VPHONE_MCP_ALLOWED_MACHINES": "mine",
        "VPHONE_MCP_ARTIFACTS": str(tmp_path / "sessions"),
    }
    with server:
        with_server(["-m", "vphone_mcp"], check, env)
    assert not (tmp_path / "sessions").exists()
