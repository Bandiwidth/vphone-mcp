"""Smoke-test MCP navigation on an already running, configured virtual iPhone."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SETTINGS = "com.apple.Preferences"
FIXTURE = "com.example.vphone.NavigationFixture"


async def _fixture(call, bundle_id: str) -> None:
    async def checkpoint(source, target, marker):
        run = await call(
            "journey_start",
            bundle_id=bundle_id,
            steps=[{"source_text": source, "target_label": target, "expected_text": marker}],
        )
        step = await call("journey_next", run_id=run["run_id"], step_index=0)
        if step["state"] != "complete":
            raise RuntimeError(f"Fixture journey {run['run_id']} stopped: {step.get('reason')}")
        return run["run_id"]

    await call("app_launch", bundle_id=bundle_id, look=False)
    editor_run = await checkpoint("VPhone Fixture", "Edit note", "Note editor")
    observation = await call("app_observe", bundle_id=bundle_id)
    if observation.get("status") != "observed":
        raise RuntimeError("The fixture editor could not be observed.")
    fields = [row for row in observation["ocr"] if row.get("text", "").strip().casefold() == "note text"]
    if len(fields) != 1:
        raise RuntimeError("Open a clean fixture with one visible Note text placeholder before running this test.")
    field = fields[0]
    await call(
        "app_step",
        bundle_id=bundle_id,
        observation_id=observation["observation_id"],
        x=field["x"],
        y=field["y"],
    )
    focused = await call("app_observe", bundle_id=bundle_id)
    if focused.get("status") != "observed":
        raise RuntimeError("The fixture could not be observed after focusing the field.")
    sample = f"Fixture {secrets.token_hex(3)}"
    typed = await call(
        "app_type",
        bundle_id=bundle_id,
        observation_id=focused["observation_id"],
        field_identifier="fixture.note.text",
        text=sample,
        expected_value=sample,
    )
    if typed.get("outcome") != "verified":
        raise RuntimeError(f"Text readback was not verified: {typed.get('reason') or typed['outcome']}")
    save_run = await checkpoint("Note editor", "Save note", "Saved note")
    previous = await call("app_foreground")
    previous_pid = previous.get("pid")
    if previous.get("verified") is not True or previous.get("bundle_id") != bundle_id or not previous_pid:
        raise RuntimeError("The fixture process could not be verified before termination.")
    stopped = await call("app_terminate", bundle_id=bundle_id, look=False)
    if stopped.get("already_stopped") is True or previous_pid not in (stopped.get("pids") or []):
        raise RuntimeError("The guest did not confirm termination of the fixture process.")
    await call("app_launch", bundle_id=bundle_id, look=False)
    reopened = await call("app_foreground")
    if (
        reopened.get("verified") is not True
        or reopened.get("bundle_id") != bundle_id
        or not reopened.get("pid")
        or reopened["pid"] == previous_pid
    ):
        raise RuntimeError("The guest did not verify a new fixture process after relaunch.")
    after = await call("app_observe", bundle_id=bundle_id)
    observed = {
        row[key].strip().casefold()
        for source, key in (("accessibility", "label"), ("ocr", "text"))
        for row in after.get(source, [])
        if isinstance(row.get(key), str)
    }
    if after.get("status") != "observed" or sample.casefold() not in observed:
        raise RuntimeError("The saved note could not be verified after relaunch.")
    report = await call("explore_report", bundle_id=bundle_id, limit=4)
    print(
        json.dumps(
            {
                "outcome": "verified",
                "session": report["session"],
                "editor_run": editor_run,
                "save_run": save_run,
                "relaunch_artifact": after["screenshot"]["artifact"]["path"],
            }
        )
    )


async def exercise(machine: str, probe_only: bool, fixture_bundle: str | None) -> None:
    config = {key: value for key, value in os.environ.items() if key.startswith("VPHONE_MCP_")}
    params = StdioServerParameters(command=sys.executable, args=["-m", "vphone_mcp"], env=config)
    with anyio.fail_after(300):
        async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
            await client.initialize()

            async def call(tool, **arguments):
                response = await client.call_tool("vphone_" + tool, {"machine": machine, **arguments})
                try:
                    payload = json.loads(response.content[0].text)
                except (IndexError, AttributeError, ValueError):
                    raise RuntimeError(f"{tool} returned an error or invalid response.") from None
                if response.isError or not isinstance(payload, dict):
                    raise RuntimeError(f"{tool} did not complete.")
                return payload

            status = await call("machine_status")
            print(
                json.dumps(
                    {
                        "machine": machine,
                        "registered_tools": len((await client.list_tools()).tools),
                        "connection": status.get("connection"),
                        "reachable": status["reachable"],
                        "problem": status.get("problem", {}).get("code"),
                        "unsupported_tools": status.get("unsupported_tools"),
                    }
                )
            )
            if probe_only:
                return
            if not status["reachable"]:
                raise RuntimeError("The configured phone did not answer.")
            if fixture_bundle:
                await _fixture(call, fixture_bundle)
                return
            await call("app_launch", bundle_id=SETTINGS, look=False)
            observation = await call("app_observe", bundle_id=SETTINGS)
            if observation["status"] != "observed":
                raise RuntimeError(f"Settings could not be observed: {observation['status']}")
            candidates = [row for row in observation["ocr"] if row.get("text", "").strip().casefold() == "general"]
            if len(candidates) != 1:
                raise RuntimeError("Expected one General label on the main Settings screen. Open it and retry.")
            target = candidates[0]
            step = await call(
                "app_step",
                bundle_id=SETTINGS,
                observation_id=observation["observation_id"],
                x=target["x"],
                y=target["y"],
                expected_text="About",
            )
            report = await call("explore_report", bundle_id=SETTINGS, limit=1)
            print(
                json.dumps(
                    {
                        "outcome": step["outcome"],
                        "reason": step.get("reason"),
                        "elapsed_ms": step.get("elapsed_ms"),
                        "session": report["session"],
                        "verified_steps": report["verified_steps"],
                        "artifact": step.get("artifact", {}).get("path"),
                    }
                )
            )
            if step["outcome"] != "verified" or report["verified_steps"] != 1:
                raise RuntimeError("The General screen was not verified.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("machine", help="machine name configured for this MCP server")
    choices = parser.add_mutually_exclusive_group()
    choices.add_argument("--probe-only", action="store_true", help="inspect connectivity without opening Settings")
    choices.add_argument(
        "--fixture",
        nargs="?",
        const=FIXTURE,
        metavar="BUNDLE_ID",
        help="verify text persistence on a clean installed navigation fixture",
    )
    args = parser.parse_args()
    try:
        anyio.run(exercise, args.machine, args.probe_only, args.fixture)
    except (RuntimeError, TimeoutError) as error:
        raise SystemExit(str(error)) from None


if __name__ == "__main__":
    main()
