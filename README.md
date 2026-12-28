# VPhone MCP

VPhone MCP connects an MCP client to virtual iPhones running on macOS or Windows. Use it to inspect an iOS app, interact with the screen, run an approved app journey, or review saved traffic and app evidence. It runs locally over stdio and starts with guest changes disabled.

> **Beta · Work in progress**
>
> Live app navigation and macOS capture are still being validated. The current Windows backend supports saved traffic review and lacks live proxy interception.

**Current release** — `0.8.0a5` alpha with 82 tools. [Quick start](#quick-start) · [Connect a virtual iPhone](#connect-a-virtual-iphone) · [Tool reference](#tool-reference) · [Platform support](#platform-support)

## What you can do

- **Work with virtual iPhones.** List configured machines, check guest readiness, start and stop VMs, and inspect interface addresses.
- **Inspect apps and screens.** List installed apps, capture screenshots, read visible text with OCR, and browse files, logs, and crash reports.
- **Interact with an app.** Launch it, tap or scroll, enter text, and run approved routes that check for an expected label after each step.
- **Review saved traffic and app evidence.** Import HAR files, inspect redacted requests and responses, summarize saved WebSocket handshakes, and write reports. The macOS backend also includes live web capture through mitmproxy.

## Quick start

Run these commands from the checkout. Python 3.10 or newer is required. For an available wheel, replace `.` in the install command with the wheel's local path.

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

Try the demo first if you do not have a virtual phone. Add a stdio server entry to your MCP client. Use an absolute executable path and choose a folder for demo files.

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

On macOS, use `/path/to/vphone-mcp/.venv/bin/python` and a macOS data path. Cursor on Windows can also use the [included project configuration](.cursor/mcp.json). The demo uses simulated devices and sample data.

Try asking your client to **list the virtual phones**, **take a screenshot of demo-phone**, or **show the tools available on demo-windows-phone**.

## Connect a virtual iPhone

Run the MCP server on the same host as the emulator. Use the Python executable from the environment above and start the real server with `-m vphone_mcp`.

### Windows

1. Install [vphone-windows](https://github.com/atomsprout/vphone-windows) and start a virtual phone as your regular user.
2. Run `vphone.cmd -ListRunning` to find the VM folder and port. The folder contains `Disk.img` and `ecid`.
3. Add the phone to your MCP client. Keep the emulator port bound to `127.0.0.1`.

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

1. Install [vphone](https://github.com/Lakr233/vphone-cli) on an Apple silicon Mac and start a virtual phone.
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

1. Call `vphone_machines_list` to confirm the machine name.
2. Call `vphone_machine_status` for guest readiness and `vphone_capabilities` for the tool inventory. Set `probe: true` in the capabilities call to read the guest's current method catalog.
3. Call `vphone_apps_list` or `vphone_screenshot` to verify you can read from the guest.

To enable actions such as opening an app or tapping the screen, set `VPHONE_MCP_ALLOW_CHANGES` to `on` in the server's `env` and restart the MCP server.

## Common workflows

### Open an app and navigate a route

1. Find the app's bundle ID with `vphone_apps_list`. Launch it with `vphone_app_launch`.
2. Call `vphone_app_observe` for a screenshot and visible labels. Use `vphone_app_step` for a single tap or swipe. Supply `expected_text` to check for a specific destination.
3. For a repeatable route, pass the machine, bundle ID, and ordered `steps` to `vphone_journey_start`. Each step specifies a source label, a destination label, and either a target label or a scroll direction.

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

Use the returned run ID and `next_index` as `step_index` with `vphone_journey_next`. Use `vphone_journey_walk` to run up to five approved steps in one call. The runner pauses if it cannot resolve the target or verify the destination. It follows the supplied route. Use individual app observations and steps to explore a screen you have not mapped yet.

For screenshot-based input, use the latest `screenshot_id` and the pixel coordinates in the attached image. If a step reports `outcome_unknown`, inspect the screen before deciding to try another action.

### Review saved API traffic

1. Save a HAR from an authorized test session in the configured inbox, then call `vphone_traffic_import` with the file's name.
2. Use `vphone_traffic_list` to filter hosts, requests, or endpoints. Use `vphone_traffic_read` to inspect a single exchange with likely secrets redacted.
3. Use `vphone_traffic_websockets` to summarize handshakes and recorded message counts for named hosts. It omits header values and message contents.
4. Use `vphone_traffic_audit` to record evidence for the app's named hosts. Use `vphone_report_write` when you are ready to export the findings.

On macOS, live capture requires `VPHONE_MCP_VPHONE_CLI`, `VPHONE_MCP_MITMDUMP` pointing to `mitmdump`, and `VPHONE_MCP_ALLOW_CHANGES=on`. Use a disposable guest because the capture sees traffic from every app. A capture temporarily changes the VM's network mode and adds a trust certificate. End it with `vphone_capture_stop` and check `vphone_capture_status` for cleanup. The Windows backend supports imported traffic and reports live capture as unsupported.

### Review app evidence

Use `vphone_app_collect` to gather files from an app you are authorized to test. Use `vphone_app_audit` to generate leads from the saved evidence. Confirm findings with `vphone_finding_record`, record your coverage with `vphone_coverage_set`, then write a report with `vphone_report_write`.

## Tool reference

### Device and app management

| Tools | Purpose |
| --- | --- |
| `vphone_server_status`, `vphone_machines_list`, `vphone_machine_status`, `vphone_capabilities` | Inspect server settings, allowed devices, readiness, and available capabilities |
| `vphone_network_info`, `vphone_method_search` | Read guest IP interfaces and search the supported method catalog |
| `vphone_machine_start`, `vphone_machine_stop`, `vphone_machine_create`, `vphone_creation_cancel`, `vphone_task_status`, `vphone_machine_delete` | Manage virtual machines and follow lifecycle jobs |
| `vphone_snapshots_list`, `vphone_snapshot_create`, `vphone_snapshot_revert`, `vphone_snapshot_delete` | Manage snapshots on macOS |
| `vphone_apps_list`, `vphone_app_info`, `vphone_app_foreground` | Inspect installed apps, app details, and the foreground app |
| `vphone_app_install`, `vphone_app_launch`, `vphone_app_terminate`, `vphone_app_uninstall`, `vphone_url_open` | Install an IPA from the inbox, open or close an app, uninstall it, or open a URL |

### Screen, input, and journeys

| Tools | Purpose |
| --- | --- |
| `vphone_screenshot`, `vphone_screen_text`, `vphone_screen_element`, `vphone_ui_wait` | Capture screens, read accessibility or OCR results, and wait for elements |
| `vphone_screen_unlock`, `vphone_screen_auto_lock`, `vphone_screen_tap`, `vphone_screen_swipe` | Manage the screen and send gestures using screenshot coordinates |
| `vphone_ui_tap`, `vphone_ui_tap_point`, `vphone_ui_swipe`, `vphone_ui_type`, `vphone_ui_press` | Send element, point-based, text, or button input where the guest supports it |
| `vphone_app_observe`, `vphone_app_step`, `vphone_app_type`, `vphone_explore_report` | Observe and act within a specific app, verify focused text entry, and review the evidence |
| `vphone_journey_start`, `vphone_journey_next`, `vphone_journey_walk`, `vphone_journey_resume`, `vphone_journey_status`, `vphone_journey_replay`, `vphone_journey_compare` | Save, run, resume, replay, and compare approved routes |

### Files, diagnostics, and reports

| Tools | Purpose |
| --- | --- |
| `vphone_files_list`, `vphone_files_find`, `vphone_file_read`, `vphone_file_pull` | Browse guest files, read supported content, or save a copy locally |
| `vphone_file_upload`, `vphone_folder_create`, `vphone_file_move`, `vphone_file_copy`, `vphone_file_delete` | Make permitted changes in guest folders |
| `vphone_logs_capture`, `vphone_crashes_list` | Read a bounded log window and locate crash reports |
| `vphone_app_collect`, `vphone_app_audit`, `vphone_program_search`, `vphone_database_read` | Review saved app files and query copies of supported databases |
| `vphone_audit_status`, `vphone_audits_list`, `vphone_finding_record`, `vphone_coverage_set`, `vphone_report_write` | Manage findings, coverage, and reports |
| `vphone_clipboard_read`, `vphone_keychain_list`, `vphone_keychain_value` | Read sensitive guest data with explicit permissions |

### Traffic and optional lookups

| Tools | Purpose |
| --- | --- |
| `vphone_capture_start`, `vphone_capture_status`, `vphone_capture_stop` | Manage live HTTP and HTTPS capture on macOS |
| `vphone_traffic_import`, `vphone_traffic_list`, `vphone_traffic_read` | Import and inspect saved traffic on either host |
| `vphone_traffic_websockets`, `vphone_traffic_audit`, `vphone_traffic_export` | Summarize saved handshakes, review recorded traffic, or export a raw HAR with permission |
| `vphone_server_check`, `vphone_library_check` | Run opt-in checks for allowlisted servers or package versions |

## Platform support

| Feature | Windows | macOS |
| --- | --- | --- |
| Pinned emulator | vphone-windows 0.6.0 with vphoned 2.20.0 | vphone 3.4.6 |
| Device connection, screenshots, app launch, OCR | Verified on a live guest | Simulated backend tested |
| Approved app journeys and focused text verification | Simulated backend tested. Live navigation still needs verification. | Simulated backend tested. Live validation is pending. |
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

Screenshots, saved files, and raw captures can contain personal data. Raw HAR export requires its own permission. Review artifacts before sharing them. The Windows guest connection stays on loopback and checks the emulator process and guest identity before issuing requests.

## Development

Install with `python -m pip install -e ".[dev]"` inside your virtual environment. Run `python -m pytest -q` and `ruff check .` from the repository root. The [navigation smoke script](scripts/verify_ios_navigation.py) can probe a configured guest or exercise an approved route. The optional loopback mitmproxy tests use `VPHONE_MCP_TEST_MITMDUMP`.

## License

VPhone MCP's original code is licensed under [MIT](LICENSE). The [vphone method catalogs](src/vphone_mcp/data/LICENSE.vphone) and [adapted audit code](src/vphone_mcp/appaudit/LICENSE.addons) retain their upstream MIT notices. The emulator and iOS firmware are installed separately.

The adapted control descriptions from [OWASP MASVS v2.1.0](https://github.com/OWASP/masvs/releases/tag/v2.1.0), © The OWASP Foundation, are licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The [OWASP attribution notice](src/vphone_mcp/appaudit/NOTICE.MASVS) records the source and how the descriptions were adapted.
