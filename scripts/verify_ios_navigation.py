"""Smoke-test MCP navigation on an already running, configured virtual iPhone."""

from __future__ import annotations

import argparse
import json
import os
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SETTINGS = "com.apple.Preferences"


async def exercise(machine: str, probe_only: bool) -> None:
    config = {key: value for key, value in os.environ.items() if key.startswith("VPHONE_MCP_")}
    params = StdioServerParameters(command=sys.executable, args=["-m", "vphone_mcp"], env=config)
    with anyio.fail_after(300):
        async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
            await client.initialize()

            async def call(tool, **arguments):
                response = await client.call_tool("vphone_" + tool, {"machine": machine, **arguments})
                payload = json.loads(response.content[0].text)
                if response.isError:
                    raise RuntimeError(f"{tool} failed: {payload.get('error', {}).get('code', 'unknown')}")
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
    parser.add_argument("--probe-only", action="store_true", help="inspect connectivity without opening Settings")
    args = parser.parse_args()
    try:
        anyio.run(exercise, args.machine, args.probe_only)
    except (RuntimeError, TimeoutError) as error:
        raise SystemExit(str(error)) from None


if __name__ == "__main__":
    main()
