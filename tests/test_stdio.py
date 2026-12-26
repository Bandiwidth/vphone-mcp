"""Starts the real commands as Cursor would and talks MCP to them."""

from __future__ import annotations

import functools
import json
import socket
import sys
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from vphone_mcp.machines import Config

READ_TOOLS = {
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
    "vphone_ui_wait",
}
CHANGE_TOOLS = {
    "vphone_app_install",
    "vphone_app_launch",
    "vphone_app_terminate",
    "vphone_file_copy",
    "vphone_file_move",
    "vphone_file_upload",
    "vphone_folder_create",
    "vphone_screen_unlock",
    "vphone_ui_press",
    "vphone_ui_swipe",
    "vphone_ui_tap",
    "vphone_ui_tap_point",
    "vphone_ui_type",
    "vphone_url_open",
}
DESTROY_TOOLS = {"vphone_app_uninstall", "vphone_file_delete"}
SECRET_TOOLS = {"vphone_clipboard_read", "vphone_keychain_list", "vphone_keychain_value"}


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
        assert {t.name for t in listed} == READ_TOOLS | CHANGE_TOOLS | DESTROY_TOOLS | SECRET_TOOLS
        assert {t.name for t in listed if t.annotations.readOnlyHint} == READ_TOOLS
        assert {t.name for t in listed if t.annotations.destructiveHint} == DESTROY_TOOLS
        assert all(t.description for t in listed)
        assert all("Off unless" in t.description for t in listed if t.name not in READ_TOOLS)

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


REQUIRED = {
    "bundle_id": "com.example.demonotes",
    "destination": "/var/tmp/b",
    "file": "note.txt",
    "from_x": 1,
    "from_y": 1,
    "path": "/var/tmp/a",
    "source": "/var/tmp/a",
    "text": "a",
    "to_x": 2,
    "to_y": 2,
    "url": "https://example.com",
    "x": 1,
    "y": 1,
}


def test_everything_but_reading_is_off_by_default(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        for tool in (await session.list_tools()).tools:
            if tool.name in READ_TOOLS:
                continue
            arguments = {n: REQUIRED[n] for n in tool.inputSchema["required"] if n != "machine"}
            result = await session.call_tool(tool.name, arguments | {"machine": "demo-phone"})
            assert result.isError and '"code": "disabled"' in result.content[0].text, tool.name

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path)], check)
    assert not (tmp_path / "sessions").exists()


async def call_on(session: ClientSession, machine: str, name: str, **arguments):
    result = await session.call_tool(f"vphone_{name}", arguments | {"machine": machine})
    assert not result.isError, result.content[0].text
    return json.loads(result.content[0].text)


def test_an_app_can_be_installed_driven_and_removed(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        for machine in ("demo-phone", "demo-windows-phone"):
            call = functools.partial(call_on, session, machine)
            assert (await call("app_install", file="hello.ipa"))["bundle_id"] == "com.example.hello"
            await call("app_launch", bundle_id="com.example.hello")
            assert (await call("app_foreground"))["bundle_id"] == "com.example.hello"
            assert (await call("ui_tap", text="New note"))["tapped"]
            await call("app_terminate", bundle_id="com.example.hello")
            preview = await call("app_uninstall", bundle_id="com.example.hello")
            assert preview["done"] is False
            token = preview["confirmation_token"]
            await call("app_uninstall", bundle_id="com.example.hello", confirmation_token=token)
            assert "com.example.hello" not in json.dumps(await call("apps_list"))

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path), "--allow-everything"], check)


@pytest.mark.parametrize(
    "env",
    [
        {"VPHONE_MCP_ALLOW_CHANGES": "yes"},
        {"VPHONE_MCP_ALLOW_DESTRUCTIVE": "true"},
        {"VPHONE_MCP_ALLOW_SECRETS": "all"},
        {"VPHONE_MCP_ALLOW_SECRETS": "on"},
    ],
)
def test_unclear_permission_settings_stop_the_server(env: dict[str, str]):
    with pytest.raises(ValueError, match=next(iter(env))):
        Config.from_env(env)


def test_real_server_starts_without_a_phone(tmp_path: Path):
    (tmp_path / "mine").mkdir()

    async def check(session: ClientSession) -> None:
        status = json.loads((await session.call_tool("vphone_server_status", {})).content[0].text)
        assert status["allowed_machines"] == ["mine", "windows"]
        permissions = status["permissions"]
        assert (permissions["change"], permissions["destroy"]) == (True, False)
        assert permissions["secrets"] == {"clipboard": True, "keychain-list": False, "keychain-value": False}
        assert status["read_only"] is False
        for tool, code in ("vphone_screen_unlock", "sent"), ("vphone_keychain_list", "disabled"):
            result = await session.call_tool(tool, {"machine": "mine"})
            assert result.isError and ("disabled" in result.content[0].text) == (code == "disabled")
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
        "VPHONE_MCP_ALLOW_CHANGES": "on",
        "VPHONE_MCP_ALLOW_SECRETS": "clipboard",
        "VPHONE_MCP_ARTIFACTS": str(tmp_path / "sessions"),
    }
    with server:
        with_server(["-m", "vphone_mcp"], check, env)
    assert [p.name for p in (tmp_path / "sessions").iterdir()] == ["audit.jsonl"]
