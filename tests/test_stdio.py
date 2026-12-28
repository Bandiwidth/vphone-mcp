"""Starts the real commands as Cursor would and talks MCP to them."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import socket
import sys
import tempfile
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from vphone_mcp import support
from vphone_mcp.locks import locked
from vphone_mcp.machines import Config
from vphone_mcp.server import INSTRUCTIONS
from vphone_mcp.system import System

READ_TOOLS = {
    "vphone_journey_status",
    "vphone_journey_compare",
    "vphone_app_observe",
    "vphone_explore_report",
    "vphone_app_audit",
    "vphone_app_collect",
    "vphone_program_search",
    "vphone_app_foreground",
    "vphone_app_info",
    "vphone_apps_list",
    "vphone_audit_status",
    "vphone_audits_list",
    "vphone_capabilities",
    "vphone_capture_status",
    "vphone_crashes_list",
    "vphone_database_read",
    "vphone_file_pull",
    "vphone_file_read",
    "vphone_files_find",
    "vphone_files_list",
    "vphone_logs_capture",
    "vphone_machine_status",
    "vphone_machines_list",
    "vphone_method_search",
    "vphone_network_info",
    "vphone_screen_element",
    "vphone_screen_text",
    "vphone_screenshot",
    "vphone_server_status",
    "vphone_snapshots_list",
    "vphone_task_status",
    "vphone_traffic_list",
    "vphone_traffic_read",
    "vphone_traffic_websockets",
    "vphone_ui_wait",
}
# These write to the session folder on this computer and are always on.
NOTES_TOOLS = {
    "vphone_journey_start",
    "vphone_journey_resume",
    "vphone_journey_replay",
    "vphone_coverage_set",
    "vphone_finding_record",
    "vphone_report_write",
    "vphone_traffic_audit",
    "vphone_traffic_import",
}
CHANGE_TOOLS = {
    "vphone_journey_next",
    "vphone_journey_walk",
    "vphone_app_step",
    "vphone_app_type",
    "vphone_app_install",
    "vphone_app_launch",
    "vphone_app_terminate",
    "vphone_capture_start",
    "vphone_capture_stop",
    "vphone_creation_cancel",
    "vphone_file_copy",
    "vphone_file_move",
    "vphone_file_upload",
    "vphone_folder_create",
    "vphone_machine_create",
    "vphone_machine_start",
    "vphone_machine_stop",
    "vphone_screen_auto_lock",
    "vphone_screen_swipe",
    "vphone_screen_tap",
    "vphone_screen_unlock",
    "vphone_snapshot_create",
    "vphone_ui_press",
    "vphone_ui_swipe",
    "vphone_ui_tap",
    "vphone_ui_tap_point",
    "vphone_ui_type",
    "vphone_url_open",
}
DESTROY_TOOLS = {
    "vphone_app_uninstall",
    "vphone_file_delete",
    "vphone_machine_delete",
    "vphone_snapshot_delete",
    "vphone_snapshot_revert",
}
SECRET_TOOLS = {
    "vphone_clipboard_read",
    "vphone_keychain_list",
    "vphone_keychain_value",
    "vphone_traffic_export",
}

# These contact other computers than the phone.
CONTACT_TOOLS = {"vphone_library_check", "vphone_server_check"}


def with_server(args: list[str], check, env: dict[str, str] | None = None) -> None:
    async def run() -> None:
        with anyio.fail_after(120):
            parameters = StdioServerParameters(command=sys.executable, args=args, env=env)
            async with stdio_client(parameters) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                await check(session)

    anyio.run(run)


def test_demo_server(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        listed = (await session.list_tools()).tools
        others = CHANGE_TOOLS | DESTROY_TOOLS | SECRET_TOOLS | CONTACT_TOOLS
        assert {t.name for t in listed} == READ_TOOLS | NOTES_TOOLS | others
        assert {t.name for t in listed if t.annotations.readOnlyHint} == READ_TOOLS
        assert {t.name for t in listed if t.annotations.destructiveHint} == DESTROY_TOOLS
        assert all(t.description for t in listed)
        always_on = READ_TOOLS | NOTES_TOOLS
        assert all(("Off unless" in t.description) == (t.name not in always_on) for t in listed)
        assert "corellium" not in "".join(t.model_dump_json() for t in listed).casefold()
        names = {t.name.removeprefix("vphone_") for t in listed}
        assert support.TRIED_ON_WINDOWS | set(support.KNOWN_GAPS) | support.MAC_ONLY | support.NO_PHONE <= names
        assert all(t.description.endswith(support.note(t.name.removeprefix("vphone_"))) for t in listed)
        assert all("beta" in t.description for t in listed) and support.MAC in INSTRUCTIONS

        async def call(name: str, **arguments):
            result = await session.call_tool(name, arguments)
            return result.isError, result.content

        failed, content = await call("vphone_machine_status", machine="demo-phone")
        assert not failed and json.loads(content[0].text)["connection"] == "fake guest"

        failed, content = await call("vphone_capabilities", machine="demo-windows-phone")
        assert not failed
        report = json.loads(content[0].text)
        assert report["catalog"] == {"source": "pinned_catalog", "requested": False}
        assert report["capture"] == {"web": "unsupported_platform", "offline_alternative": "vphone_traffic_import"}
        assert set(report["tools"]) == {t.name for t in listed}
        assert report["tools"]["vphone_snapshot_create"]["support"] == "unsupported_platform"
        assert report["tools"]["vphone_network_info"]["allowed"] is True
        assert report["tools"]["vphone_traffic_export"]["permission"] == "traffic-export"
        assert report["tools"]["vphone_traffic_export"]["allowed"] is False
        assert report["tools"]["vphone_server_check"]["permission"] == "server-check"
        assert report["tools"]["vphone_app_launch"]["permission"] == "change"

        failed, content = await call("vphone_capabilities", machine="demo-old-phone", probe=True)
        assert not failed
        report = json.loads(content[0].text)
        assert report["catalog"]["source"] == "live_catalog"
        assert report["tools"]["vphone_logs_capture"]["missing_methods"] == ["logs.syslog"]
        assert report["tools"]["vphone_screen_text"]["routes"]["guest_ocr"] == ["ui.ocr"]
        assert report["tools"]["vphone_screen_text"]["routes"]["accessibility"] == []

        failed, content = await call("vphone_capabilities", machine="demo-new-phone", probe=True)
        assert not failed
        report = json.loads(content[0].text)
        assert report["catalog"]["guest_responded"] is False
        assert report["catalog"]["source"] == "pinned_catalog"
        assert report["tools"]["vphone_traffic_import"]["support"] == "local"

        failed, content = await call("vphone_capabilities", machine="private-phone", probe=True)
        assert failed and "machine_not_allowed" in content[0].text

        failed, content = await call("vphone_network_info", machine="demo-windows-phone")
        assert not failed and json.loads(content[0].text)["addresses"][0]["interface"] == "en0"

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
    "hosts": ["api.example.com"],
    "name": "clean",
    "path": "/var/tmp/a",
    "screenshot_id": "0123abcd",
    "observation_id": "0123abcd",
    "field_identifier": "editor",
    "expected_value": "sample",
    "run_id": "0" * 24,
    "step_index": 0,
    "expected_text": "Editor",
    "seconds": 60,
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
            if tool.name in READ_TOOLS | NOTES_TOOLS:
                continue
            arguments = {n: REQUIRED[n] for n in tool.inputSchema["required"] if n != "machine"}
            result = await session.call_tool(tool.name, arguments | {"machine": "demo-phone"})
            assert result.isError and '"code": "disabled"' in result.content[0].text, tool.name

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path)], check)
    assert not (tmp_path / "sessions").exists()


async def call_on(session: ClientSession, machine: str, name: str, /, **arguments):
    result = await session.call_tool(f"vphone_{name}", arguments | {"machine": machine})
    assert not result.isError, result.content[0].text
    return json.loads(result.content[0].text)


def test_an_app_can_be_audited_and_reported(tmp_path: Path):
    """The plan's check: from the files on a phone to a finished report, with this server alone."""

    async def check(session: ClientSession) -> None:
        for machine in ("demo-phone", "demo-windows-phone"):
            call = functools.partial(call_on, session, machine, bundle_id="com.example.demonotes")
            assert (await call("app_collect"))["saved_files"] == 15
            await call_on(session, machine, "logs_capture", seconds=0.1)
            leads = (await call("app_audit"))["leads"]
            lead = next(row["id"] for row in leads if "database" in row["title"])
            finding = await call("finding_record", evidence=[lead], status="confirmed", steps=["Open the database"])
            assert finding["missing"] == []
            await call("coverage_set", control="MASVS-CODE-2", status="not_tested")
            assert (await call("audit_status"))["findings_total"] == 1
            files = (await call("report_write", summary="One confirmed problem."))["files"]
            assert set(files) == {"markdown", "html", "sarif"}
            for file in files.values():
                text = Path(file["path"]).read_text(encoding="utf-8")
                assert "The app stores secrets in a database" in text
                assert "not-a-real" not in text and "corellium" not in text.casefold()
        listed = json.loads((await session.call_tool("vphone_audits_list", {})).content[0].text)
        assert {row["machine"] for row in listed["audits"]} == {"demo-phone", "demo-windows-phone"}

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path)], check)


def test_traffic_can_be_recorded_audited_and_reported(tmp_path: Path):
    """The plan's check for phase 7, with the fake phone and the stand-in for mitmdump."""

    async def check(session: ClientSession) -> None:
        call = functools.partial(call_on, session, "demo-phone")
        assert (await call("capture_start", minutes=5))["state"] == "recording"
        assert (await call("capture_status"))["state"] == "recording"
        assert (await call("traffic_list"))["files"][0]["recording"]
        stopped = await call("capture_stop")
        assert stopped["state"] == "stopped" and stopped["network_restored"] and stopped["certificate_removed"]
        hosts = {row["host"]: row["state"] for row in (await call("traffic_list"))["hosts"]}
        assert hosts["api.example.com"] == "readable" and hosts["pinned.example.com"] == "blocked"

        windows = functools.partial(call_on, session, "demo-windows-phone")
        refused = await session.call_tool("vphone_capture_start", {"machine": "demo-windows-phone"})
        assert refused.isError and "not_supported" in refused.content[0].text
        assert (await windows("capture_status"))["supported"] is False
        assert "capture_start" in (await windows("machine_status"))["unsupported_tools"]
        await windows("traffic_import", file="traffic.har")
        for on in (call, windows):
            app = {"bundle_id": "com.example.demonotes"}
            assert (await on("traffic_audit", hosts=["*.example.com"], **app))["leads"]
            for file in (await on("report_write", **app))["files"].values():
                text = Path(file["path"]).read_text(encoding="utf-8")
                assert "Sign-in does not use PKCE" in text and "not-a-real" not in text

    args = ["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path), "--allow-everything"]
    with_server(args, check)


def test_servers_and_libraries_can_be_checked_and_reported(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        for machine in ("demo-phone", "demo-windows-phone"):
            call = functools.partial(call_on, session, machine, bundle_id="com.example.demonotes")
            await call("app_collect")
            await call("app_audit")
            found = await call("server_check", hosts=["www.example.com", "auth.example.com"])
            assert [row["state"] for row in found["servers"]] == ["checked", "checked"]
            assert (await call("library_check"))["leads"]
            for file in (await call("report_write"))["files"].values():
                text = Path(file["path"]).read_text(encoding="utf-8")
                assert "The server still accepts TLS 1.0 or 1.1" in text
                assert "A library has publicly known weaknesses" in text and "not-a-real" not in text

    args = ["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path), "--allow-everything"]
    with_server(args, check)


def test_an_app_can_be_installed_driven_and_removed(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        for machine in ("demo-phone", "demo-windows-phone"):
            call = functools.partial(call_on, session, machine)
            assert (await call("app_install", file="hello.ipa"))["bundle_id"] == "com.example.hello"
            await call("app_launch", bundle_id="com.example.hello")
            assert (await call("app_foreground"))["bundle_id"] == "com.example.hello"
            app = {"bundle_id": "com.example.hello"}
            observed = await call("app_observe", **app)
            assert observed["status"] == "observed"
            step = await call(
                "app_step",
                **app,
                observation_id=observed["observation_id"],
                x=100,
                y=200,
                expected_text="Editor",
                wait_seconds=0,
            )
            assert step["outcome"] == "sent_unverified"
            assert (await call("explore_report", **app))["unverified_steps"] == 1
            tapped = await call("ui_tap", text="New note")
            assert tapped["tapped"]
            # Every action shows the screen afterwards, and the next touch uses that picture.
            newest = tapped["screenshot"]["screenshot_id"]
            assert (await call("screen_tap", screenshot_id=newest, x=100, y=200))["sent"]
            again = await session.call_tool(
                "vphone_screen_tap", {"machine": machine, "screenshot_id": newest, "x": 100, "y": 200}
            )
            assert again.isError and "stale_screenshot" in again.content[0].text
            shown = await session.call_tool("vphone_screenshot", {"machine": machine, "grid": True})
            meta = json.loads(shown.content[0].text)
            result = await session.call_tool(
                "vphone_screen_swipe",
                {"machine": machine, "screenshot_id": meta["screenshot_id"]}
                | {"from_x": 300, "from_y": 1000, "to_x": 300, "to_y": 300},
            )
            assert not result.isError and [c.type for c in result.content] == ["text", "image"]
            await call("app_terminate", bundle_id="com.example.hello")
            preview = await call("app_uninstall", bundle_id="com.example.hello")
            assert preview["done"] is False
            token = preview["confirmation_token"]
            await call("app_uninstall", bundle_id="com.example.hello", confirmation_token=token)
            assert "com.example.hello" not in json.dumps(await call("apps_list"))

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path), "--allow-everything"], check)


def test_machines_can_be_made_used_and_deleted(tmp_path: Path):
    async def check(session: ClientSession) -> None:
        async def finish(call) -> None:
            while (view := await call("task_status"))["state"] == "running":
                await anyio.sleep(0.2)
            assert view["state"] == "succeeded", view

        async def refused(machine: str, name: str, code: str, /, **arguments) -> None:
            result = await session.call_tool(f"vphone_{name}", arguments | {"machine": machine})
            assert result.isError and code in result.content[0].text, result.content[0].text

        mac, windows = "demo-new-phone", "demo-new-windows-phone"
        for machine, options in (mac, {"ios_version": "26.1"}), (windows, {}):
            call = functools.partial(call_on, session, machine)
            await refused(machine, "machine_start", "machine_not_found")
            await call("machine_create", **options)
            await finish(call)
            assert (await call("machine_status"))["problem"]["code"] == "not_running"
            await call("machine_start")
            await finish(call)
            assert (await call("machine_status"))["reachable"]
            await call("machine_stop")
            assert (await call("machine_status"))["problem"]["code"] == "not_running"

        call = functools.partial(call_on, session, mac)
        await call("snapshot_create", name="clean")
        for name, arguments in ("snapshot_revert", {"name": "clean"}), ("machine_delete", {}):
            preview = await call(name, **arguments)
            assert preview["done"] is False
            done = await call(name, **arguments, confirmation_token=preview["confirmation_token"])
            assert done["state"] == "succeeded"
        await refused(mac, "machine_start", "machine_not_found")
        await refused(windows, "snapshots_list", "not_supported")
        await refused("private-phone", "machine_delete", "machine_not_allowed")

    if sys.platform != "win32":
        pytest.skip("the fake vphone-windows needs Windows paths")
    # Shorter than pytest's own folder, because vphone-windows takes at most 110 characters.
    with tempfile.TemporaryDirectory(prefix="vpm-", ignore_cleanup_errors=True) as folder:
        with_server(["-m", "vphone_mcp.fake.demo", "--data", folder, "--allow-everything"], check)


@pytest.mark.parametrize(
    "env",
    [
        {"VPHONE_MCP_ALLOW_CHANGES": "yes"},
        {"VPHONE_MCP_ALLOW_DESTRUCTIVE": "true"},
        {"VPHONE_MCP_ALLOW_SECRETS": "all"},
        {"VPHONE_MCP_ALLOW_SECRETS": "on"},
        {"VPHONE_MCP_ALLOW_LIBRARY_CHECK": "yes"},
        {"VPHONE_MCP_CHECK_HOSTS": "*"},
        {"VPHONE_MCP_CHECK_HOSTS": "*.com"},
        {"VPHONE_MCP_CHECK_HOSTS": "api.example.com, 10.0.0.1"},
        {"VPHONE_MCP_CHECK_HOSTS": "api.example.com:8443"},
        {"VPHONE_MCP_CHECK_HOSTS": "https://api.example.com"},
        {"VPHONE_MCP_CHECK_HOSTS": "localhost"},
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
        others = dict.fromkeys(("keychain-list", "keychain-value", "traffic-export"), False)
        assert permissions["secrets"] == {"clipboard": True} | others
        assert permissions["check_hosts"] == [] and permissions["library_check"] is False
        assert status["read_only"] is False
        assert status["programs"]["vphone_cli"] is None
        assert status["programs"]["vphone_windows"] == str(tmp_path / "no-such-app")
        host_error = "elevated" if System().elevated() else "tool_not_found"
        for machine, platform in (("mine", "darwin"), ("windows", "win32")):
            result = await session.call_tool("vphone_machine_start", {"machine": machine})
            text = result.content[0].text
            expected = host_error if sys.platform == platform else "unsupported_platform"
            assert result.isError
            assert json.loads(text[text.index("{") :])["error"]["code"] == expected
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
        "VPHONE_MCP_WINDOWS_PHONES": json.dumps({"windows": {"folder": str(phone), "port": server.getsockname()[1]}}),
        "VPHONE_MCP_LIBRARY": str(tmp_path),
        "VPHONE_MCP_WINDOWS_APP": str(tmp_path / "no-such-app"),
        "VPHONE_MCP_ALLOWED_MACHINES": "mine",
        "VPHONE_MCP_ALLOW_CHANGES": "on",
        "VPHONE_MCP_ALLOW_SECRETS": "clipboard",
        "VPHONE_MCP_ARTIFACTS": str(tmp_path / "sessions"),
    }
    with server:
        with_server(["-m", "vphone_mcp"], check, env)
    sessions = tmp_path / "sessions"
    assert sorted(p.name for p in sessions.iterdir()) == ["audit.jsonl", "device-locks"]
    leases = list((sessions / "device-locks").iterdir())
    assert len(leases) == 2 and all(path.is_file() and path.suffix == ".lock" for path in leases)


def test_journey_is_available_across_stdio_restarts(tmp_path: Path):
    machine, bundle = "demo-phone", "com.example.demonotes"
    args = ["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path), "--allow-everything"]
    state = {}

    async def create(session: ClientSession) -> None:
        run = await call_on(
            session,
            machine,
            "journey_start",
            bundle_id=bundle,
            steps=[
                {"source_text": "Different screen", "target_label": "New note", "expected_text": "Editor"},
            ],
        )
        state["id"] = run["run_id"]
        assert run["state"] == "ready" and run["next_index"] == 0

    async def reopen(session: ClientSession) -> None:
        run = await call_on(session, machine, "journey_status", run_id=state["id"])
        assert run["state"] == "ready" and run["total_steps"] == 1
        blocked = await call_on(session, machine, "journey_next", run_id=state["id"], step_index=0)
        assert blocked["reason"] == "source_label_missing"
        replay = await call_on(session, machine, "journey_replay", run_id=state["id"])
        comparison = await call_on(session, machine, "journey_compare", run_id=replay["run_id"])
        assert comparison["first_unmatched_checkpoint"] == 0 and comparison["baseline_state"] == "blocked"

    with_server(args, create)
    with_server(args, reopen)


def test_device_change_waits_for_another_process_lease(tmp_path: Path):
    machine = "demo-phone"

    async def check(session: ClientSession) -> None:
        await call_on(session, machine, "machine_status")
        folder = tmp_path / "sessions" / "device-locks"
        folder.mkdir(parents=True)
        configured = (tmp_path / "library" / machine).resolve()
        identifier = hashlib.sha256(os.fsencode(os.path.normcase(configured))).hexdigest()
        finished = anyio.Event()

        async def unlock():
            await call_on(session, machine, "screen_unlock", look=False)
            finished.set()

        async with anyio.create_task_group() as group:
            with locked(folder / f"{identifier}.lock", "test lock"):
                group.start_soon(unlock)
                with anyio.move_on_after(1):
                    await finished.wait()
                assert not finished.is_set()
            with anyio.fail_after(10):
                await finished.wait()

    with_server(["-m", "vphone_mcp.fake.demo", "--data", str(tmp_path), "--allow-everything"], check)
