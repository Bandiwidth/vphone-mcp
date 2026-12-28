# VPhone MCP

VPhone MCP is a local Model Context Protocol (MCP) server for virtual iPhones on Windows and macOS. It lets an MCP client inspect a device, interact with an iOS app, follow a repeatable test route, and review saved network traffic. It communicates over standard input and output (stdio) and disables guest changes by default.

> **Beta · Work in progress**
>
> Device connection, app launch, screenshots, and OCR have been verified on a live Windows VM. Live app navigation and macOS traffic capture are still being validated.

[Download the 0.8.0a6 pre-release](https://github.com/Bandiwidth/vphone-mcp/releases/tag/v0.8.0a6) · [Quick start](#quick-start) · [Connect a virtual iPhone](#connect-a-virtual-iphone) · [Tool reference](#tool-reference) · [Platform support](#platform-support)

## What you can do

- **Manage test devices.** Check guest readiness, list installed apps, and start or stop a configured VM.
- **Inspect and control apps.** Capture screenshots, read on-screen text with OCR, tap and scroll, enter text, and review app files, logs, and crash reports.
- **Repeat an app workflow.** Save an approved sequence of taps or scrolls, verify a destination label at each step, and compare a replay with the original run.
- **Review network evidence.** Import an HTTP Archive (HAR) file on either host, inspect requests with sensitive values redacted where recognized, and summarize saved WebSocket handshakes. The macOS backend also includes live web capture through mitmproxy.

## Quick start

### Install the MCP server

Use Python 3.10 or newer. Run these commands from the repository root to install from source. To install the pre-release wheel, [download it from GitHub](https://github.com/Bandiwidth/vphone-mcp/releases/tag/v0.8.0a6) and pass its local path to `pip install` in place of `.`.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
```

**macOS**

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install .
```

### Try the demo

The demo runs with simulated phones and bundled sample data. For clients that accept an `mcpServers` JSON configuration, add this entry and replace the paths with their absolute locations.

```json
{
  "mcpServers": {
    "vphone-demo": {
      "command": "C:/path/to/vphone-mcp/.venv/Scripts/python.exe",
      "args": [
        "-m", "vphone_mcp.fake.demo",
        "--data", "C:/path/to/vphone-mcp/demo-data"
      ]
    }
  }
}
```

On macOS, use `/path/to/vphone-mcp/.venv/bin/python` and a macOS data path. Cursor on Windows can also use the [included project configuration](.cursor/mcp.json).

Try asking your client to “List the virtual phones,” “Take a screenshot of `demo-phone`,” or “Show the capabilities of `demo-windows-phone`.”

## Connect a virtual iPhone

Install the emulator separately and run the MCP server on the same host as the VM. Use the Python executable from the installation above. For a real guest, change the server command to launch `python -m vphone_mcp` with the platform settings below.

### Windows

1. Install [vphone-windows](https://github.com/atomsprout/vphone-windows) and start a virtual phone as your regular user.
2. Run `vphone.cmd -ListRunning` to find the VM folder and guest port. The folder contains `Disk.img` and `ecid`.
3. Replace the example paths, machine name, and port in your MCP client’s configuration. Keep the guest port bound to `127.0.0.1`.

```json
{
  "mcpServers": {
    "vphone": {
      "command": "C:/path/to/vphone-mcp/.venv/Scripts/python.exe",
      "args": ["-m", "vphone_mcp"],
      "env": {
        "VPHONE_MCP_WINDOWS_PHONES": "{\"test-phone\":{\"folder\":\"C:/path/to/phone\",\"port\":4456}}"
      }
    }
  }
}
```

### macOS

1. Install [vphone-cli](https://github.com/Lakr233/vphone-cli) on an Apple silicon Mac and start a virtual phone.
2. Put its exact machine name in `VPHONE_MCP_ALLOWED_MACHINES`. Set `VPHONE_MCP_LIBRARY` if the phone is stored outside the default library.
3. Set `VPHONE_MCP_VPHONE_CLI` to the absolute path of `vphone-cli` if you want the MCP server to run lifecycle commands.

```json
{
  "mcpServers": {
    "vphone": {
      "command": "/Users/you/vphone-mcp/.venv/bin/python",
      "args": ["-m", "vphone_mcp"],
      "env": {
        "VPHONE_MCP_ALLOWED_MACHINES": "test-phone"
      }
    }
  }
}
```

If the MCP client is on another computer, an existing authenticated SSH connection can launch the stdio server on the Mac. Keep access to the guest local to the Mac.

### Check the connection

1. Call `vphone_machines_list` to confirm the configured machine name.
2. Call `vphone_machine_status` with that name as `machine`. Then call `vphone_capabilities` to see platform limits and permission requirements. Use `"probe": true` to read the guest’s current method catalog.
3. Call `vphone_apps_list` or `vphone_screenshot` to check that the client can read from the guest.

To enable actions such as opening an app or tapping the screen, set `VPHONE_MCP_ALLOW_CHANGES` to `on` in the server's `env` and restart the MCP server.

## Common workflows

### Open an app and navigate a route

1. Enable guest changes. Find the app's bundle ID with `vphone_apps_list` and open the app with `vphone_app_launch`.
2. Call `vphone_app_observe` for a screenshot and any visible labels the backend can read. For a single tap or swipe, pass its `observation_id` to `vphone_app_step`. Use `expected_text` to check for a new label.
3. For a repeatable route, pass the machine, bundle ID, and ordered `steps` to `vphone_journey_start`. Each step specifies a visible source label, a new destination label, and either a target label or a scroll direction.

This example uses the [iOS fixture app](fixtures/ios/README.md) after it has been built, signed, and installed.

```json
{
  "machine": "test-phone",
  "bundle_id": "com.example.vphone.NavigationFixture",
  "steps": [
    {
      "source_text": "VPhone Fixture",
      "target_label": "Edit note",
      "expected_text": "Note editor"
    }
  ]
}
```

Pass the returned `run_id` and use `next_index` as the `step_index` argument to `vphone_journey_next`. Use `vphone_journey_walk` to run up to five approved steps in one call. The runner pauses for an ambiguous target or an unverified destination. It follows the supplied route. For an unfamiliar screen, start with an observation and choose the next action yourself.

For raw screenshot input, use the latest `screenshot_id` and the pixel coordinates in the attached image. Each ID is usable for one gesture. If an action reports an uncertain outcome, inspect the screen before trying again. For a paused journey, `vphone_journey_resume` checks whether the expected destination is already visible without sending another action.

### Review saved API traffic

1. Put a HAR from an authorized test session in `VPHONE_MCP_INBOX`. Call `vphone_traffic_import` with the configured machine name and the HAR filename.
2. Use `vphone_traffic_list` to switch between hosts, requests, and endpoints. Pass a request ID to `vphone_traffic_read` to inspect the exchange with best-effort redaction.
3. Use `vphone_traffic_websockets` to summarize handshakes and recorded message counts for named hosts. It omits header values and message contents.
4. Use `vphone_traffic_audit` with the app's bundle ID and named hosts to generate review leads. Use `vphone_report_write` to export the audit report.

### Record live traffic on macOS

Install [mitmproxy](https://mitmproxy.org/) separately. Set `VPHONE_MCP_VPHONE_CLI` and `VPHONE_MCP_MITMDUMP` to the absolute paths of `vphone-cli` and `mitmdump`, then enable guest changes.

Call `vphone_capture_start` on a disposable test VM. The capture can include web traffic from other apps, temporarily changes the VM’s network mode, and adds a trust certificate. End the capture with `vphone_capture_stop` and use `vphone_capture_status` to confirm cleanup. Live capture is still awaiting a full macOS guest test. On Windows, use the saved HAR workflow.

### Review app evidence

Use `vphone_app_collect` to gather files from an app you are authorized to test. Use `vphone_app_audit` to generate leads from the saved evidence. Confirm findings with `vphone_finding_record`, record your coverage with `vphone_coverage_set`, then write a report with `vphone_report_write`.

## Tool reference

The server registers 82 tools. Run `vphone_capabilities` for the selected machine before using optional or platform-specific features.

### Device and app management

| Tools | Purpose |
| --- | --- |
| `vphone_server_status`, `vphone_machines_list`, `vphone_machine_status`, `vphone_capabilities` | Inspect server settings, allowed devices, guest readiness, and tool availability |
| `vphone_network_info`, `vphone_method_search` | Read guest IP interfaces and search the supported method catalog |
| `vphone_machine_start`, `vphone_machine_stop`, `vphone_machine_create` | Start, stop, or create a virtual machine |
| `vphone_creation_cancel`, `vphone_task_status` | Cancel a VM creation job or check lifecycle progress |
| `vphone_machine_delete` | Delete a stopped virtual machine on macOS after confirmation |
| `vphone_snapshots_list`, `vphone_snapshot_create`, `vphone_snapshot_revert`, `vphone_snapshot_delete` | Manage snapshots on macOS |
| `vphone_apps_list`, `vphone_app_info`, `vphone_app_foreground` | Inspect installed apps, app details, and the foreground app |
| `vphone_app_install`, `vphone_app_launch`, `vphone_app_terminate`, `vphone_app_uninstall` | Install an IPA from the inbox, launch or stop an app, or uninstall it |
| `vphone_url_open` | Open a URL in the guest |

### Screen, input, and journeys

| Tools | Purpose |
| --- | --- |
| `vphone_screenshot`, `vphone_screen_text`, `vphone_screen_element`, `vphone_ui_wait` | Capture screens, read accessibility or OCR results, and wait for elements |
| `vphone_screen_unlock`, `vphone_screen_auto_lock`, `vphone_screen_tap`, `vphone_screen_swipe` | Manage the screen and send gestures using screenshot coordinates |
| `vphone_ui_tap`, `vphone_ui_tap_point`, `vphone_ui_swipe` | Tap an accessibility element or send a gesture in device points where supported |
| `vphone_ui_type`, `vphone_ui_press` | Type text or send a key or device button press |
| `vphone_app_observe`, `vphone_app_step`, `vphone_app_type`, `vphone_explore_report` | Observe and act within a specific app, verify focused text entry, and review the evidence |
| `vphone_journey_start`, `vphone_journey_next`, `vphone_journey_walk` | Save an approved route and run a single step or a bounded batch |
| `vphone_journey_status`, `vphone_journey_resume` | Read run progress or verify an interrupted checkpoint |
| `vphone_journey_replay`, `vphone_journey_compare` | Create a replay run and compare checkpoints after it runs |

### Files, diagnostics, and reports

| Tools | Purpose |
| --- | --- |
| `vphone_files_list`, `vphone_files_find`, `vphone_file_read`, `vphone_file_pull` | Browse guest files, read supported content, or save a copy locally |
| `vphone_file_upload`, `vphone_folder_create`, `vphone_file_move`, `vphone_file_copy` | Upload from the inbox and organize files in permitted guest folders |
| `vphone_file_delete` | Delete a guest file after confirmation |
| `vphone_logs_capture`, `vphone_crashes_list` | Read a bounded log window and locate crash reports |
| `vphone_app_collect`, `vphone_app_audit`, `vphone_program_search`, `vphone_database_read` | Review saved app files and query copies of supported databases |
| `vphone_audit_status`, `vphone_audits_list` | Inspect saved audits and findings by app and session |
| `vphone_finding_record`, `vphone_coverage_set`, `vphone_report_write` | Record findings and coverage, then export Markdown, HTML, or SARIF |
| `vphone_clipboard_read`, `vphone_keychain_list`, `vphone_keychain_value` | Read sensitive guest data with explicit permissions |

### Traffic and optional lookups

| Tools | Purpose |
| --- | --- |
| `vphone_capture_start`, `vphone_capture_stop` | Start and stop live HTTP and HTTPS capture on macOS |
| `vphone_capture_status` | Check recording and cleanup state or learn that the backend does not support capture |
| `vphone_traffic_import`, `vphone_traffic_list`, `vphone_traffic_read` | Import and inspect saved traffic on either host |
| `vphone_traffic_websockets`, `vphone_traffic_audit`, `vphone_traffic_export` | Summarize saved handshakes, review recorded traffic, or export a raw HAR with permission |
| `vphone_server_check`, `vphone_library_check` | Run opt-in checks for allowlisted servers or package versions |

## Platform support

| Feature | Windows | macOS |
| --- | --- | --- |
| Pinned backend | vphone-windows 0.6.0 with vphoned 2.20.0 | vphone 3.4.6 on Apple silicon |
| Device connection, screenshots, app launch, and OCR | Verified on a live test VM | Simulated backend tested |
| App journeys and focused text entry | Simulated backend tested. Live navigation and text verification remain open. | Simulated backend tested. Live validation remains open. |
| Saved HAR review | Available | Available |
| Live proxy capture | Unsupported in the current backend | Implemented with mitmproxy. End-to-end guest validation is pending. |
| Snapshots and VM deletion | Unsupported in the current backend | Implemented. Live validation is pending. |

## Configuration and data

| Setting | Purpose |
| --- | --- |
| `VPHONE_MCP_WINDOWS_PHONES` | JSON map of Windows machine names to VM folders and ports |
| `VPHONE_MCP_ALLOWED_MACHINES` | Comma-separated allowlist of macOS machine names |
| `VPHONE_MCP_LIBRARY` | VM library path. Defaults to `VPHONE_LIBRARY_ROOT` or `~/.vphone/machines` |
| `VPHONE_MCP_WINDOWS_APP` | Windows launcher directory. Defaults to `%LOCALAPPDATA%\Programs\vphone-windows` |
| `VPHONE_MCP_VPHONE_CLI` | Absolute path to the macOS lifecycle executable |
| `VPHONE_MCP_MITMDUMP` | Absolute path to the macOS proxy executable |
| `VPHONE_MCP_INBOX` | Input folder for IPA, upload, and traffic files. Defaults to `~/.vphone-mcp/inbox` |
| `VPHONE_MCP_ARTIFACTS` | Local screenshots, captures, journeys, and reports. Defaults to `~/.vphone-mcp/sessions` |
| `VPHONE_MCP_ALLOW_CHANGES` | Set to `on` for guest input, app and file changes, lifecycle actions, and capture |
| `VPHONE_MCP_ALLOW_DESTRUCTIVE` | Set to `on` for operations such as deletion and snapshot revert. Confirmation is also required. |
| `VPHONE_MCP_ALLOW_SECRETS` | Comma-separated opt-ins from `clipboard`, `keychain-list`, `keychain-value`, and `traffic-export` |
| `VPHONE_MCP_CHECK_HOSTS` | Comma-separated hostnames for optional server checks |
| `VPHONE_MCP_ALLOW_LIBRARY_CHECK` | Set to `on` to allow querying OSV with library names and versions |

Guest changes, destructive actions, access to secrets, and external lookups are opt-in. The Windows guest connection stays on loopback and verifies the emulator process and guest identity. Screenshots, downloaded files, and raw traffic can contain private data. Review reports before sharing them and keep raw artifacts out of source control.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| Machine missing from `vphone_machines_list` | Check the exact name in the configured allowlist and restart the MCP server after changing its environment. |
| `not_running`, `not_connected`, or `check_timeout` | Confirm the VM is started. Give iOS time to finish booting, then retry `vphone_machine_status`. On Windows, compare the configured folder and port with `vphone.cmd -ListRunning`. |
| `wrong_phone` or `unverified_phone` | Verify the Windows VM folder, port, and `ecid` file belong to the same guest. |
| `disabled` | Check which permission the tool requires. Enable just that permission if the operation is part of your test. |
| `stale_screenshot`, `stale_observation`, or `screen_changed` | Capture the screen or observe the app again before choosing another action. |
| `no_positions` | The guest could not provide usable accessibility coordinates. Inspect a fresh screenshot or use OCR to locate visible text. |

## Development

From the repository root, run these commands in your virtual environment.

```text
python -m pip install -e ".[dev]"
python -m pytest -q
ruff check .
ruff format --check .
```

The [test workflow](.github/workflows/tests.yml) runs on Linux, Windows, and macOS. Loopback mitmproxy tests require `VPHONE_MCP_TEST_MITMDUMP`. To check an already running guest, set the same machine environment variables in your shell and run `python scripts/verify_ios_navigation.py test-phone --probe-only`.

## License

VPhone MCP's original code is licensed under [MIT](LICENSE). The [vphone method catalogs](src/vphone_mcp/data/LICENSE.vphone) and [adapted audit code](src/vphone_mcp/appaudit/LICENSE.addons) retain their upstream MIT notices. The emulator and iOS firmware are installed separately.

The adapted control descriptions from [OWASP MASVS v2.1.0](https://github.com/OWASP/masvs/releases/tag/v2.1.0), © The OWASP Foundation, are licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The [OWASP attribution notice](src/vphone_mcp/appaudit/NOTICE.MASVS) records the source and how the descriptions were adapted.
