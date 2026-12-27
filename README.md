# vphone-mcp

An MCP server that lets Cursor look at a virtual iPhone and, if you allow it, use it: its screen, apps, files, logs and crash reports. It can check an app for known weaknesses, on a Mac also record its web traffic, and write a report. It can also start, stop and make phones, and on a Mac take and restore snapshots. The phone can run in [vphone](https://github.com/Lakr233/vphone-cli) on a Mac or in [vphone-windows](https://github.com/atomsprout/vphone-windows) on this PC.

- **Read-only until you change its settings.** Tools that start, stop, make, tap, install, change, record traffic, delete, read secrets or contact servers are off. Each kind is turned on by itself, and no tool or prompt can turn one on. It cannot run commands on a phone.
- **Pinned** to vphone 3.4.6 (commit `97ab315`) on a Mac, and to vphone-windows 0.6.0 with its vphoned 2.20.0 (commit `a7a0bf3`). Each phone's own method list decides what works on it.
- **Local.** It runs over stdio and needs no account. It opens no network port, except on 127.0.0.1 while it records traffic. It contacts no server on the internet, unless you turn on the [two checks that do](#check-servers-and-libraries).
- **Mac: beta, untested on a real Mac.** Every Mac part has only met the fake phones and fake programs in this repository. The server says so too, in `vphone_server_status` and `vphone_machines_list`.
- **Windows: tried on one real phone**, on 26 December 2026. [What was tried where](#what-was-tried-where) lists the tools.

## Try it on this Windows PC with fake phones

No Mac or iPhone is needed. The answers are invented, but the server and tools are the real ones.

1. In PowerShell, in this folder. Skip this if `.venv` already exists:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

2. In Cursor, choose **File > Open Folder** and open this folder itself. It holds `.cursor/mcp.json`, which defines the server `vphone-demo`.
3. Open Cursor's MCP settings and turn on `vphone-demo`.
4. Ask the agent, for example:
   - "List the vphone machines and show the status of demo-phone."
   - "Take a screenshot of demo-phone and read its screen text."
   - "Show the newest crash report on demo-phone."
   - "Show the status of demo-windows-phone and take a screenshot of it."
   - "Read the screen of demo-old-phone with OCR." This shows the *not supported on this phone* error.
   - "Audit com.example.demonotes on demo-phone and write a report." The sample app has weaknesses put in on purpose.
   - "List the apps on private-phone." This is refused, because that machine is not on the allowlist.

To try the tools that change things, turn on `vphone-demo-control` instead. It allows everything, but only knows the fake phones. For example:

- "Install hello.ipa on demo-phone, open it, tap New note and type a short text."
- "Uninstall com.example.hello from demo-phone." The agent should show you a preview and ask first.
- "Make demo-new-windows-phone, start it and take a screenshot."
- "Make demo-new-phone with iOS 26.1, take a snapshot called clean, then revert to it."
- "Record the traffic of demo-phone, stop, then audit com.example.demonotes with the hosts *.example.com."
- "Import traffic.har for demo-windows-phone and audit com.example.demonotes with the hosts *.example.com."
- "Audit com.example.demonotes on demo-phone, check the servers www.example.com and auth.example.com, look up its libraries and write a report." These servers are invented too; nothing is sent.

Nothing is downloaded: small stand-ins take the place of vphone's programs, and a fake phone does not really go back to a snapshot. The fake phones forget everything when the server restarts. Files the server saves go to `demo-data/`, which git ignores. Delete that folder at any time.

## What was tried where

Each tool's own description ends with this too.

| | Windows, vphone-windows 0.6.0 | Mac, vphone 3.4.6 (beta) |
| --- | --- | --- |
| **Worked on a real phone** | `server_status`, `machines_list`, `machine_status`, `machine_stop`, `task_status`, `method_search`, `screenshot`, `screen_unlock`, `ui_press`, `apps_list`, `app_info`, `app_foreground`, `app_launch`, `files_list`, `files_find`, `file_read`, `file_pull`, `crashes_list` | Nothing yet |
| **Ran on a real phone, but the result stayed open** | `logs_capture` (no line arrived), `ui_type` (no text field was open) | Nothing yet |
| **The real phone refused it** | `ui_tap`, `ui_tap_point`, `screen_text` with `mode=tree`, `ui_wait`: it gives no positions. `ui_swipe` needs the same | Not known |
| **Worked on real screenshots, without the phone** | `screen_text` with `mode=ocr`, with the text recognition of Windows | The part for macOS has never run |
| **Only with fake phones** | Everything else, above all `screen_tap`, `screen_swipe`, `screen_element`, `screen_auto_lock`, `url_open` | Everything |
| **Not possible** | Snapshots, deleting a machine, live traffic capture | |

## Tools that read

These are always on.

| Tool | What it does | Mac | Windows |
| --- | --- | --- | --- |
| `vphone_server_status` | Version, allowed machines and session folder | Yes | Yes |
| `vphone_machines_list` | The machines this server may use | Yes | Yes |
| `vphone_machine_status` | Whether a phone answers, its model and iOS version, and which tools it lacks | Yes | Yes, but no vphone version: vphone-windows records none |
| `vphone_screenshot` | Saves the phone's image, and shows it at most 1500 pixels high, with a grid if you want one | PNG | JPEG |
| `vphone_screen_text` | Screen text from accessibility elements, or read from a new screenshot on this computer | Yes | Yes |
| `vphone_screen_element` | What the phone names at a place in a screenshot | Yes | Yes |
| `vphone_apps_list`, `vphone_app_info`, `vphone_app_foreground` | Installed apps, one app's details, and the app in front | Yes | Yes |
| `vphone_files_list`, `vphone_files_find` | Browse and search files on the phone | Yes | Yes |
| `vphone_file_read` | Reads text, JSON, plist and crash report files with likely secrets hidden | Yes | Yes |
| `vphone_file_pull` | Saves a file without showing its contents | Yes | Yes |
| `vphone_logs_capture` | Listens to the system log for up to 60 seconds | Yes | Yes |
| `vphone_crashes_list` | Finds crash reports | Yes | Yes |
| `vphone_ui_wait` | Waits until something appears on the screen or goes away | Yes | Yes |
| `vphone_method_search` | Looks up what vphone can do | Yes | Yes |
| `vphone_task_status` | How the last start, stop, creation, snapshot or deletion of a machine went, or how far it is | Yes | Yes |
| `vphone_snapshots_list` | The snapshots of a machine | Yes | *Not supported* |

*Yes* means the method is in the list vphone publishes for that version and the tool passes its tests with the fake phone. If a phone lacks a method, the tool says that it is *not supported on this phone*.

## Audit an app

These tools are always on too. They work the same way for both kinds of phone. Only the first one contacts a phone, and it only reads. The others work with the session folder, even when the phone is off.

**Where this is proven:** the checks were tested on Windows and Linux, with fake phones and made-up files of both kinds of phone. **On a Mac they are beta:** the same code, but not yet tried on a real Mac. The same goes for the checks of traffic, servers and libraries below.

| Tool | What it does |
| --- | --- |
| `vphone_app_collect` | Saves an app's program, signing profile, settings, privacy manifests, cookie files, text files and databases, also from folders it shares with other apps: at most 150 files and 200 MB, plus 200 MB for the program |
| `vphone_app_audit` | Checks the saved files, and log lines captured from the app. Its results are called leads |
| `vphone_program_search` | Finds text in the saved program, with likely secrets hidden |
| `vphone_database_read` | Shows the tables of a saved SQLite database, or runs one `SELECT` on it |
| `vphone_audit_status` | Findings and what they lack, open leads, and the state of the 24 OWASP MASVS controls |
| `vphone_audits_list` | Audits in this and earlier sessions |
| `vphone_finding_record` | Adds or changes a finding |
| `vphone_coverage_set` | Notes how far one control was tested by hand |
| `vphone_report_write` | Writes the report as Markdown, HTML and SARIF, if you want compared with an earlier session |

The last three write notes and reports to the session folder, so they are not marked read-only, and Cursor may ask before it runs them. To check an app's traffic too, see [Record and audit traffic](#record-and-audit-traffic).

**The checks cover** App Transport Security, URL schemes, file sharing, the minimum iOS version, entitlements, privacy manifests, secrets and tokens in the app and its data, cloud services it names, weak ciphers in scripts, secrets in databases, cookie files, packed settings and logs, and the libraries it contains. In the program they look at names and text: test tools, marks of a jailbreak check, build folders, old hash functions, addresses, and settings of web views.

**An encrypted program cannot be read.** Apps from the App Store are encrypted. The audit, the search and the report then say so, and this server does not try to get around it.

**Keychain items** are only counted by their lock class, and only if you allow `keychain-list`. Names and values are not part of the audit.

**They do not cover** what the program's code does, the programs of libraries and extensions inside the app, or values in the keychain. The report says so.

**A lead is not a finding.** Someone has to check it. A finding starts as a hypothesis, and can only be confirmed with a lead or a saved file as evidence. An audit without leads never marks a control as passed, and a finding that is missing in a later audit is called *not seen again*, not *fixed*.

After a restart the server starts a new session. To go on with an older audit, name its session from `vphone_audits_list`.

## Record and audit traffic

`vphone_capture_start` records the web traffic of a phone with [mitmproxy](https://mitmproxy.org) on the Mac. The other tools look at saved traffic, on every computer, and send nothing.

| Tool | What it does | Mac | Windows |
| --- | --- | --- | --- |
| `vphone_capture_start`, `vphone_capture_stop` | Record the traffic of all apps on the phone. Off until you allow changes | Yes | *Not supported* |
| `vphone_capture_status` | Whether a capture runs, and whether the last one put the phone back | Yes | Says that it is not supported |
| `vphone_traffic_import` | Copies a HAR file, or a recording from another session, from the inbox folder into this session | Yes | Yes |
| `vphone_traffic_list` | The recorded hosts, requests or endpoints. Filters them, and searches headers and bodies | Yes | Yes |
| `vphone_traffic_read` | One request and its answer, with secrets hidden | Yes | Yes |
| `vphone_traffic_audit` | Checks the traffic of the hosts you name. Its leads go into the app's audit, findings and report | Yes | Yes |
| `vphone_traffic_export` | Saves the traffic of the hosts you name as a HAR file for other programs. Off until you allow `traffic-export` | Yes | Yes |

**It only records.** No tool changes, repeats or invents a request.

**A search never finds a secret.** Likely secrets are hidden before the search, so that it cannot be used to guess one.

**An exported HAR file holds real passwords, tokens and personal data. Nothing in it is hidden.** Anyone who has the file can use them until they expire. It stays in the session folder and is never shown to the model by this server. Do not send it to anyone or upload it to a website, and delete it when you are done.

**The checks cover** missing encryption, passwords and tokens in addresses, sign-in without PKCE and other weak sign-in settings, the contents and lifetime of web tokens, cookie settings, security headers, cross-site access, error details and personal data in answers, cloud storage that answers without a sign-in, and GraphQL. They also name known tracking services, device IDs and precise locations, and compare them with the privacy files that `vphone_app_audit` read. And they look for tokens from the app's saved files that the traffic uses. For each host the audit also writes an OpenAPI file with the shape of the requests, without their values.

**A blocked host was not checked.** If an app refuses the capture's certificate, most likely because it pins the server's own, the host is shown as *blocked*, and the report says so. This server does not try to get around it.

### Set it up on the Mac

mitmproxy 12 needs Python 3.12 or newer. It gets its own folder:

```bash
python3 -m venv ~/mitmproxy
~/mitmproxy/bin/pip install mitmproxy==12.3.2
```

Add `VPHONE_MCP_MITMDUMP=/Users/MAC_USER/mitmproxy/bin/mitmdump` to the server's settings. Capturing also needs `VPHONE_MCP_VPHONE_CLI` and `VPHONE_MCP_ALLOW_CHANGES=on`.

### What a capture changes, and how it is undone

1. mitmproxy starts on a free port of 127.0.0.1, with a new certificate made for this capture only.
2. The phone is told to trust that certificate.
3. vphone's network for this phone is switched to its tunnel mode, through mitmproxy. The phone's connections break off for a moment.

Stopping undoes all of it: the network setting is what it was before, the certificate is removed, and its private key is deleted. A capture also ends by itself after the time you gave (10 minutes, at most 120), when mitmproxy or the phone stops, or when starting it fails half-way.

A separate program does this work, so it goes on when Cursor or the SSH connection ends. Each change is noted on disk before it is made. If that program is killed or the Mac crashes, the server cleans up at its next start, if changes are still allowed. `vphone_capture_stop` does the same. The certificate can only be removed while the phone runs. Until then `vphone_capture_status` says `cleanup_needed`.

Good to know:

- It does not start if the phone already uses a proxy, because that setting could not be put back.
- While a capture is open, this server does not take a snapshot of the machine, and does not stop it while it records.
- QUIC is blocked during a capture, so that apps use HTTPS over TCP. Other UDP traffic does not go through mitmproxy and is not recorded.
- At most 256 KB of each body are kept, no images, audio or video, and 300 MB for each capture.
- On Windows, vphone-windows has no way to send a phone's traffic through a proxy.

**Not included:** repeating a request, trying another user's account, guesses about rate limits, and decoding protobuf. The list of tracking services is short and made by hand, so an unknown one is not named.

## Check servers and libraries

These two tools contact other computers by themselves, so each is off until you turn it on. They work the same way on a Mac and on Windows, and need no phone, only an audit in the session. A Mac is beta here, too.

| Tool | Setting | What it sends, and to whom |
| --- | --- | --- |
| `vphone_server_check` | `VPHONE_MCP_CHECK_HOSTS` names the servers | A few connections to each server you ask for: TLS handshakes, and requests for the file for universal links and the published sign-in settings |
| `vphone_library_check` | `VPHONE_MCP_ALLOW_LIBRARY_CHECK=on` | Names and versions of the app's npm packages, to `api.osv.dev`, a public list run by Google. Names of private packages are sent, too |

- **Only servers you may test.** Name them exactly, such as `api.example.com`, or as `*.example.com`. If one host in a call is not allowed, none is contacted.
- **Only public addresses, only HTTPS on port 443.** A name that leads into a private network is refused, so an internal test server cannot be checked. A proxy in the system's settings is not used.
- Redirects and addresses in an answer are never followed. Nobody signs in, and no cookie or token is sent.
- The connections come from the computer that runs this server, not from the phone. A server can answer it differently. A virus scanner or company network that opens HTTPS changes what is seen.
- If this computer cannot make a TLS 1.0 or 1.1 connection itself, the result is *not known*, never *no*.
- iOS gets the file for universal links through Apple, which can still hold an older version.
- **CocoaPods are not checked.** OSV does not cover them, and most libraries of iOS apps are CocoaPods or frameworks. The reply and the report list them as not checked.
- The version of an npm package is the oldest one the app's `package.json` accepts. The app may hold a newer one.

## Tools that are off until you allow them

A tool that is off answers `disabled`, contacts no phone and starts no program. The tools for the screen, apps, files and secrets work the same way on a Mac and with vphone-windows.

**Whole machines**, with `VPHONE_MCP_ALLOW_CHANGES=on` (see [Start, stop and make phones](#start-stop-and-make-phones)):

| Tool | What it does | Mac | Windows |
| --- | --- | --- | --- |
| `vphone_machine_start`, `vphone_machine_stop` | Start a phone or shut it down | Yes | Yes |
| `vphone_machine_create` | Makes a new phone in the background | Yes, with the iOS version you name | Yes, with the iOS version vphone-windows picks |
| `vphone_creation_cancel` | Ends a creation that still runs | Yes | Yes |
| `vphone_snapshot_create` | Saves the state of a stopped machine | Yes | *Not supported* |

**Changes on a phone**, with the same setting:

| Tool | What it does |
| --- | --- |
| `vphone_screen_tap`, `vphone_screen_swipe` | Tap, double tap, long press, swipe or scroll at a place in the newest screenshot |
| `vphone_screen_auto_lock` | Sets after how long the phone turns its screen off |
| `vphone_ui_tap` | Taps something by its name. If several things fit, it taps none and lists them |
| `vphone_ui_tap_point`, `vphone_ui_swipe` | Tap, double tap, long press or swipe at a position in points |
| `vphone_ui_type`, `vphone_ui_press` | Type or paste text; press a button or key |
| `vphone_screen_unlock` | Wakes and unlocks a phone without a passcode |
| `vphone_app_install` | Installs an `.ipa` from the inbox folder. Installing over an app must be asked for |
| `vphone_app_launch`, `vphone_app_terminate`, `vphone_url_open` | Open or close an app; open a URL |
| `vphone_file_upload` | Copies a file from the inbox folder to the phone |
| `vphone_folder_create`, `vphone_file_move`, `vphone_file_copy` | Work with files on the phone |
| `vphone_capture_start`, `vphone_capture_stop` | Mac only. See [Record and audit traffic](#record-and-audit-traffic) |

The tools for the screen, and those that open or close an app or a URL, attach a new screenshot to their answer.

**Deleting**, with `VPHONE_MCP_ALLOW_DESTRUCTIVE=on`. Each also needs a preview and a confirmation:

| Tool | What it does |
| --- | --- |
| `vphone_file_delete` | Deletes one file or one empty folder |
| `vphone_app_uninstall` | Uninstalls an app you installed, with all its data. Never one of Apple's |
| `vphone_snapshot_revert` | Mac only. Puts a stopped machine back to a snapshot. Everything since then is lost |
| `vphone_snapshot_delete` | Mac only. Deletes one snapshot |
| `vphone_machine_delete` | Mac only. Deletes a stopped machine with all its data and snapshots |

**Secrets**, each named in `VPHONE_MCP_ALLOW_SECRETS`:

| Tool | Name in the setting | What it does |
| --- | --- | --- |
| `vphone_clipboard_read` | `clipboard` | Saves the clipboard's text to a file |
| `vphone_keychain_list` | `keychain-list` | Shows the model the accounts and services in the keychain, without values |
| `vphone_keychain_value` | `keychain-value` | Saves one keychain value to a file |
| `vphone_traffic_export` | `traffic-export` | Saves recorded traffic with all its secrets as a HAR file. See [Record and audit traffic](#record-and-audit-traffic) |

With `keychain-list`, `vphone_app_collect` also counts the app's keychain items.

**Contacting servers**, each with a setting of its own: `vphone_server_check` and `vphone_library_check`. See [Check servers and libraries](#check-servers-and-libraries).

To turn some on, add the settings to the server's `env` in `mcp.json`, then restart the server in Cursor's MCP settings:

```json
"VPHONE_MCP_ALLOW_CHANGES": "on",
"VPHONE_MCP_ALLOW_DESTRUCTIVE": "off",
"VPHONE_MCP_ALLOW_SECRETS": "clipboard",
"VPHONE_MCP_CHECK_HOSTS": "api.example.com",
"VPHONE_MCP_ALLOW_LIBRARY_CHECK": "off"
```

On a Mac they go into the `env ...` part of the SSH command, before the path to Python: `env VPHONE_MCP_ALLOW_CHANGES=on VPHONE_MCP_ALLOWED_MACHINES=...`.

### Browse an installed iOS app

1. Use `vphone_apps_list` to find the app and `vphone_app_launch` to open it.
2. Use `vphone_app_observe` with the exact bundle ID. The result includes the screenshot, visible accessibility labels and host OCR when available.
3. Use `vphone_app_step` with the observation ID and image coordinates. Supply `swipe_to` for a swipe. Supply `expected_text` to verify that a specific label appeared. For an unfamiliar route, omit that field and inspect the reported transition.
4. Reuse the observation returned by a step or call `vphone_app_observe` again. Use `vphone_explore_report` to review recorded steps from this session or a previous session.

App steps require `VPHONE_MCP_ALLOW_CHANGES=on`. Each observation is single-use. The server rechecks app identity and screenshot contents before input. Animated screens and overlays can require a fresh observation. A step can report a visual transition without verifying the intended outcome. Reports cover observed paths and keep raw screenshots in the session folder. These three tools have run against both fake drivers and still need a live run on each host.

With an already running phone and the same environment used to configure MCP, run `python scripts/verify_ios_navigation.py my-phone --probe-only` to check identity and readiness. For the live smoke test, enable changes and run without `--probe-only` while Settings opens on its main English-language screen. It looks for a unique General label, taps it and verifies About in the new screen. Results include a session ID and the step's evidence path.

### Save and replay an app journey

Use `vphone_journey_start` for a route you want to repeat. Each step has a visible `source_text`, a new visible `expected_text`, and either a unique `target_label` to tap or a `scroll` direction. For example, the [iOS fixture](fixtures/ios/README.md) has this route.

```json
[
  {"source_text":"VPhone Fixture","target_label":"Edit note","expected_text":"Note editor"}
]
```

Call `vphone_journey_next` with the saved run ID and current `next_index`. Each call sends at most one action. Use `vphone_journey_walk` to run a batch of up to five approved steps and stop at the first unresolved result. Each step checks that the correct app and source are visible and verifies the destination before advancing. A duplicate or missing target blocks the step before input. App build information, when available, is checked between steps.

`vphone_journey_status` reopens saved progress. If the outcome of an input is uncertain, inspect the app and call `vphone_journey_resume`. It can record a visible destination and sends no input. `vphone_journey_replay` starts a fresh run of the same route, and `vphone_journey_compare` reports the first checkpoint missing from either run and differences in the recorded screen signatures.

Journey records are under the configured artifacts root. MCP servers that share this root coordinate device-changing commands by the configured VM path. The app also remains accessible to independent clients such as its emulator window, so the existing stale-screen checks still apply. The runner follows the supplied route. For unfamiliar routes, use `vphone_app_observe` and `vphone_app_step` to inspect the next screen before saving a route.

For text entry, focus a field, observe the app again, and call `vphone_app_type` with its accessibility identifier, the text to send, and the expected complete value. The guest must be able to verify the app process, focus, and field value. The tool reports whether the value matched and keeps the entered text and readback out of the response and action log. Use non-sensitive test values in the fixture.

### Use an app by its screenshots

1. `vphone_app_launch` opens the app, or `vphone_url_open` opens a web address. The answer has a screenshot with a `screenshot_id`.
2. `vphone_screen_tap` or `vphone_screen_swipe` gets that ID and a position in pixels of the attached image. `vphone_screenshot` with `grid=true` helps to find it. `vphone_screen_text` with `mode=ocr` gives the positions of text.
3. The answer has the next screenshot. Go on with its ID.

**When a touch is refused.** A screenshot is good for one touch and for two minutes. Right before the touch the server asks the phone again. It sends nothing if the screen is dark or locked, if it was turned or has another size, if the phone does not say how it is turned, or if anything else was done on the phone since. It never guesses a position.

**What an answer means.** *Sent* means that the phone took the touch, the keys or the address. Whether it did anything is visible only in the new screenshot.

**Names instead of positions.** `vphone_ui_tap` and `vphone_ui_wait` need the phone to say where things are. The phone tried on Windows does not. There `ui_tap` answers `no_positions` and taps nothing, while `screen_text` and `ui_wait` read the names without positions. They can then also name things outside the visible part.

**A dark screen.** A new phone turns its screen off after about a minute. The tools then answer `screen_off`. `vphone_screen_unlock` wakes it, and `vphone_screen_auto_lock` with 0 keeps it on, if the phone accepts that.

### Deleting: preview and confirmation

The first call deletes nothing. It shows what would go and returns a token. Only a second call with that token deletes. A token works once, for five minutes, and only for the same tool, phone and target. If the target changed in between, a new preview is needed.

**The token does not prove that you agreed.** The agent gets it and could use it without asking you. The server tells it to ask. For certainty, keep Cursor's own approval on for these five tools, and do not let them run automatically.

### Start, stop and make phones

The server uses vphone's own programs for this: `vphone-cli` on a Mac, and the scripts of vphone-windows on Windows. It must run on that computer, as your normal user. If it runs as administrator or root, it refuses.

- **On a Mac**, set `VPHONE_MCP_VPHONE_CLI` to the full path of `vphone-cli`. Without it these tools answer `tool_not_found`.
- **On Windows**, nothing needs to be set if vphone-windows is in its usual folder.

**Processors.** `processors` (2 to 8) sets how many a phone gets. Without it, vphone chooses. The PC of the first trial could make a phone only with 2. On a Mac the number is saved for the machine, so it also counts for later starts.

**Making a phone.** You choose the name first: add it to `VPHONE_MCP_ALLOWED_MACHINES`, or to `VPHONE_MCP_WINDOWS_PHONES` with an empty or new folder and a free port, and restart the server. The agent can only make phones with such a name, and making one never adds a name. An existing machine is never made again or overwritten.

| | Mac | Windows |
| --- | --- | --- |
| Free disk space it needs to start | 40 GB. Below 65 GB it warns, because downloads may not fit | 60 GiB, plus up to 14 GB for downloads that are not there yet |
| Free memory it needs to start | Not checked | 10 GiB, by Windows' own count |
| Which phones | The `device` and iOS version vphone knows | `iPhone17,3` (usual), `iPhone19,4`, `iPad16,1` |

A creation goes on by itself, one at a time, and `vphone_task_status` shows how far it is. It is built to go on when the server or Cursor restarts. A cancel leaves what was made so far. vphone-windows goes on from there the next time. On a Mac, delete the half-made machine first.

On Windows, this server never uses WSL to make a phone, and it starts a phone on exactly the port in your settings. If that port is taken, it refuses.

A program that needs longer than 45 seconds, such as a slow start, is left to work on. It is never ended for being slow.

### Inbox folder

Uploads, installs and traffic imports can use only files in `~/.vphone-mcp/inbox` on the computer where this server runs. Create the folder and put files there yourself. An agent that can write files on that computer can put files there too.

### Where files on the phone can be changed

Only below `/var/mobile`, `/var/tmp` and `/tmp`, never keychain or keybag files, and never over an existing file. The phone is asked where the folder really is, so a linked folder that leads elsewhere is refused.

### Audit log

Every action, every use of a secret, and every server contacted by a check is written to `audit.jsonl` in the sessions folder: one line before it is sent and one with the outcome. For a creation the outcome is `started`; how it ended is in its folder below `jobs`. The end of a capture has its own line, also when it ended by itself. If the first line cannot be written, nothing is sent. Refused confirmations are logged too. The log keeps app IDs and file paths. It leaves out typed text and its length, element names, positions, single-letter keys, account names, secret values and everything in a URL after the site. The file grows without limit and is an ordinary file, so any program of yours can change it.

### When the phone is slow

A phone in vphone-windows can need over 30 seconds for one answer, above all while it starts. An ordinary request may take 90 seconds, and longer ones more. Then the answer is `timeout`. A request that only reads can simply be asked again later. An action is never repeated by this server: its answer is `outcome_unknown`, see below. If the phone does not even say which phone it is, the answer is `check_timeout`, and nothing was sent.

While it starts, a phone can also name the Home Screen as the app in front although it still shows the Apple logo. It marks that as not verified, and so does `vphone_app_foreground`. No other tool relies on that answer. Take a screenshot to be sure.

### When an answer is `outcome_unknown`

The phone did not confirm the action. It may have happened, so the server does not repeat it. Look at the phone first.

## Use it with vphone-windows on this PC

You need vphone-windows 0.6.0 and the `.venv` from above. Start the phone with vphone-windows or with `vphone_machine_start`, as your normal user and not as administrator. The steps below are for a phone you already have; to make one here, see [Start, stop and make phones](#start-stop-and-make-phones).

1. Find the phone's folder (the one with `Disk.img` and `ecid` in it) and its port. The first phone normally gets 4456. `vphone.cmd -ListRunning` shows both for the phones that run.
2. Add this to `%USERPROFILE%\.cursor\mcp.json`. Replace the two paths and, if needed, the name and port:

```json
{
  "mcpServers": {
    "vphone-windows": {
      "command": "C:/path/to/this/folder/.venv/Scripts/python.exe",
      "args": ["-m", "vphone_mcp"],
      "env": {
        "VPHONE_MCP_WINDOWS_PHONES": "{\"my-phone\": {\"folder\": \"C:/path/to/phone\", \"port\": 4456}}"
      }
    }
  }
}
```

3. Ask the agent for the status of `my-phone`.

The phone's port asks for no password, so **keep it on 127.0.0.1**. Never forward it, and never open it in a firewall. Any program on this PC, and any other user signed in to it, can control the phone through that port. This server cannot prevent that.

### How it checks that it has the right phone

This server connects only to `127.0.0.1`. That address is fixed in the code, and there is no setting for another one. On every connection, before it sends anything, it asks Windows which process holds the other end. It goes on only if:

- the process is `qemu-system-aarch64.exe` and runs as the same Windows user;
- vphone-windows noted that it started exactly this process, with the allowed folder and port.

Then, once for each start of the phone and before any other request, it asks the phone for its UDID. The ECID in it must match the `ecid` file in the allowed folder. If anything is missing or different, the phone is not used and the tool answers `wrong_phone` or `unverified_phone`.

This catches a wrong port, another phone, another program and another user on the port. It **cannot** prove these things:

- **That no program of yours is posing as the phone.** A program that runs as you, or as administrator, can write the same note, use the same file name or change the emulator.
- **That the phone's software is genuine.** The phone itself reports its UDID, and neither UDID nor ECID is secret. Software with full control of the phone can report anything.
- **That a copied folder is the original.** A plain copy of a phone folder has the same ECID. Only its path differs.
- **That nobody listens in or uses the port too.** The connection is not encrypted, and other programs can connect at the same time.

A phone that was given another UDID fails the check, because the phone then reports that UDID instead of its own.

## Use it with a Mac

Cursor runs on Windows and starts this server on the Mac over SSH, so the Mac opens no port except SSH.

### 1. Mac

You need an Apple Silicon Mac with vphone 3.4.6, one virtual phone that starts, and Python 3.10 or newer (`python3 --version`; the one Apple ships may be older).

At the Mac's screen, open **System Settings > General > Sharing > Remote Login**, turn it on, and allow only your own user.

### 2. SSH key

In PowerShell on Windows. Replace `MAC_USER` and `MAC_ADDRESS`:

```powershell
$ssh = "$env:SystemRoot\System32\OpenSSH"
New-Item -ItemType Directory -Force "$HOME\.ssh" | Out-Null
& "$ssh\ssh-keygen.exe" -t ed25519 -f "$HOME\.ssh\vphone_mac"
Get-Content "$HOME\.ssh\vphone_mac.pub" | & "$ssh\ssh.exe" MAC_USER@MAC_ADDRESS "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys"
```

- Press Enter for an empty passphrase, because Cursor cannot type one. Anyone who can read that key file can then sign in to the Mac as you, so keep it private.
- At the first connection, SSH shows a fingerprint. Compare it with the output of `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the Mac before you type `yes`.

Add this to `%USERPROFILE%\.ssh\config`:

```text
Host vphone-mac
    HostName MAC_ADDRESS
    User MAC_USER
    IdentityFile ~/.ssh/vphone_mac
    IdentitiesOnly yes
```

This must print `ok` without asking anything:

```powershell
& "$env:SystemRoot\System32\OpenSSH\ssh.exe" -o BatchMode=yes vphone-mac "echo ok"
```

### 3. Copy the server to the Mac

In this folder on Windows:

```powershell
$ssh = "$env:SystemRoot\System32\OpenSSH"
git archive --format=tar.gz -o "$env:TEMP\vphone-mcp.tar.gz" HEAD
& "$ssh\scp.exe" "$env:TEMP\vphone-mcp.tar.gz" vphone-mac:
& "$ssh\ssh.exe" vphone-mac "mkdir -p ~/vphone-mcp && tar xzf ~/vphone-mcp.tar.gz -C ~/vphone-mcp && cd ~/vphone-mcp && python3 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/python -m pytest -q"
```

### 4. Cursor

Add this to `%USERPROFILE%\.cursor\mcp.json`. Replace `MAC_USER` and `MACHINE_NAME`:

```json
{
  "mcpServers": {
    "vphone": {
      "command": "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
      "args": [
        "-T",
        "-o", "BatchMode=yes",
        "vphone-mac",
        "env VPHONE_MCP_ALLOWED_MACHINES=MACHINE_NAME /Users/MAC_USER/vphone-mcp/.venv/bin/python -m vphone_mcp"
      ]
    }
  }
}
```

## Settings

| Variable | Meaning | Default |
| --- | --- | --- |
| `VPHONE_MCP_WINDOWS_PHONES` | vphone-windows phones, as JSON: a name of your choice, with the phone's `folder` and `port`. | Empty: no phone is allowed |
| `VPHONE_MCP_ALLOWED_MACHINES` | vphone machine names on a Mac, separated by commas. Exact names only, no wildcards. | Empty: no machine is allowed |
| `VPHONE_MCP_LIBRARY` | vphone's machine folder. Set it if you chose another folder in Launchpad. | `VPHONE_LIBRARY_ROOT`, then `~/.vphone/machines` |
| `VPHONE_MCP_ARTIFACTS` | Where sessions and the audit log are saved | `~/.vphone-mcp/sessions` |
| `VPHONE_MCP_INBOX` | The only folder that uploads, installs and traffic imports can use | `~/.vphone-mcp/inbox` |
| `VPHONE_MCP_VPHONE_CLI` | Full path of `vphone-cli` on a Mac, to start, stop, make and snapshot phones | Empty: those tools are not available |
| `VPHONE_MCP_MITMDUMP` | Full path of mitmproxy's `mitmdump` on a Mac, to record traffic | Empty: traffic cannot be recorded |
| `VPHONE_MCP_WINDOWS_APP` | Folder of vphone-windows, if it is not in the usual place | `%LOCALAPPDATA%\Programs\vphone-windows` |
| `VPHONE_MCP_ALLOW_CHANGES` | `on` turns on the tools that change a phone or record its traffic, and those that start, stop and make one | `off` |
| `VPHONE_MCP_ALLOW_DESTRUCTIVE` | `on` turns on deleting files, apps, snapshots and machines, and reverting | `off` |
| `VPHONE_MCP_ALLOW_SECRETS` | Any of `clipboard`, `keychain-list`, `keychain-value`, `traffic-export`, separated by commas | Empty: none |
| `VPHONE_MCP_CHECK_HOSTS` | Servers that `vphone_server_check` may contact, separated by commas, such as `api.example.com` or `*.example.com`. No addresses, ports or `*.com` | Empty: none |
| `VPHONE_MCP_ALLOW_LIBRARY_CHECK` | `on` lets `vphone_library_check` send library names to `api.osv.dev` | `off` |

A value the server does not understand stops it at the start.

## Safety

- The model can use only machines in the settings above. No tool changes any setting. An agent that may edit files on your computer could still edit `mcp.json`, so do not approve that.
- With the default settings, tools can call only 19 vphone methods, all of them reads, plus the screenshot, the file download and a look at the network mode. 26 more belong to the tools that are off. No other method can be called. A test checks each against the lists vphone publishes for both versions.
- On vphone-windows, only four kinds of request exist in the code: health, method call, file download and file upload.
- vphone's programs are started from a fixed list of arguments, never through a shell and never with administrator rights. Machine names, versions and devices are checked first. On Windows, PowerShell gets `-ExecutionPolicy Bypass` for that one call, as vphone-windows' own `vphone.cmd` does; no setting of Windows is changed.
- Text in screenshots is read on this computer: on Windows with a small script in this repository, started the same way, and on a Mac with `osascript`. No picture is sent anywhere for that.
- `vphone-cli` and the vphone-windows scripts are used from the folder in the settings as they are. The server does not check their contents.
- **A tap can do anything the app allows**: buy, send or delete. The preview and confirmation cover only this server's own five deleting tools.
- **Secret values are kept from the model by this server only.** They are saved in the session folder as plain text. An agent that may read files on your computer can open them.
- Likely secrets in text are replaced with `[REDACTED]`. This is best effort: it knows common formats and telling names, not every secret.
- **Recorded traffic holds real passwords and tokens.** The tools hide them, but the file in the session folder is raw. Anyone with that file can use them until they expire. Delete it when you are done.
- **A capture records every app on the phone**, not only the one you test. Use a phone without your own accounts.
- While a capture runs, any program on the Mac can use mitmproxy's port on 127.0.0.1, as mitmproxy asks for no password there.
- **Screenshots are not filtered.** Anything visible on the phone's screen reaches the model.
- Files in the session folder are raw and can hold secrets. On the Mac only your user can read them. On Windows that depends on the Python version, so do not rely on it.
- Keychain and keybag paths are refused by name. For reading, a symbolic link on the phone could still lead there.
- Audits never quote a value that looks like a secret. They name the place. In databases, columns with telling names are read as empty, whatever the query does with them.
- Everything in an app is treated as hostile: sizes and counts are limited, nothing from it is run, and no archive in it is opened.
- Only one module, `online/web.py`, can open a connection to the internet. It checks each host and address again by itself.
- A saved database is opened as a copy, and only reading is possible. Evidence is compared with its SHA-256 before it is used, so a changed file is noticed. Someone who can change the file can also change the index.
- An app can plant links on the phone. The audit saves only ordinary files whose folders really lie in the app. An app that swaps a file at the right moment could still get around this.
- In reports, text from apps, logs and the model stays text: it cannot add links, images, scripts or headings.
- Read a report before you share it. It can contain names, paths and email addresses, and hiding secrets is best effort.
- Text from the phone can contain instructions aimed at the model. The server tells the model to treat it as data, which lowers that risk but does not remove it.

## Session folder

```text
<sessions>/<time>-<id>/
    session.json                       format, server version, pinned vphone versions
    artifacts.jsonl                    time, source, size and SHA-256 of every saved file; no size or hash for secrets
    <machine>/screenshots|files|logs|secrets|traffic/
    <machine>/audits/app-<bundle ID>.jsonl     audits, findings and coverage; the last line about a thing counts
    <machine>/audits/openapi-<host>.json       shape of the recorded requests, without values
    <machine>/reports/                 finished reports
<sessions>/audit.jsonl                 every action, over all sessions
<sessions>/jobs/<time>-<id>/           one folder for each program started: job.json and its output
<sessions>/captures/<machine>.json     the open capture of a machine and what it changed. Do not delete it
<sessions>/captures/<time>-<id>/       one folder for each capture: how it ended and its output
```

## Not proven yet

For recording traffic:

- Anything on a real Mac or phone. The recorder has worked with the real mitmproxy and test connections on this computer, but the phone and vphone were always fake.
- Whether vphone's tunnel mode and mitmproxy work together, and how a phone behaves when its network is switched.
- Whether apps accept the added certificate as they accept an ordinary one.
- How well the checks fit the traffic of real apps.

For audits:

- Anything with a real app from a real phone. The checks have only seen made-up files.
- Whether real log lines name the app's process the way the audit expects. If not, the report says that no log lines were captured from the app.
- Whether a real phone lists the files of an app completely and fast enough. The vphone-windows emulator is slow.
- How often a lead turns out to be nothing on real apps.
- The program, signing profile and cookie file of a real app. The readers follow the published formats, but have only met files made for the tests.
- Whether a real phone names the folders an app shares, and lets this server read them.
- Whether vphoned 2.20.0 on Windows gives the lock class of keychain items. If not, the report says that they were not checked.
- Everything in this section on a Mac, which is beta.

For checking servers and libraries:

- Any real server, and the real OSV list. The connection was tested with a real TLS server on 127.0.0.1, everything else with made-up answers.
- Whether a server that still takes TLS 1.0 or 1.1 is recognized. No such server was at hand.
- Anything on a Mac, which is beta.

For starting, stopping, making, snapshots and deleting, on both kinds of computer:

- Anything with the real programs, except stopping a phone on Windows. The arguments, exit codes and progress lines follow the source code of vphone 3.4.6 and vphone-windows 0.6.0.
- Whether a creation really goes on when Cursor or the SSH connection ends.
- On Windows, whether a phone that this server started is seen as its own user's process.
- On a Mac, whether making a phone works over SSH with nobody signed in at its screen. Its last step opens a window, and macOS can ask for access to removable volumes. Allow that once at the screen.
- On a Mac, whether a cancel ends every process of a creation. The server interrupts them, then asks vphone to stop the machine. A template that was being built could be left behind.
- On a Mac, whether progress appears at once or in larger pieces.

For the tools that change things, on both kinds of phone:

- Whether `vphone_screen_tap` and `vphone_screen_swipe` touch the right place. The way follows vphone's source code and its own tests, for both kinds of phone, but only fake phones were touched.
- Whether an app takes such a touch as one of a finger, and how far a swipe scrolls.
- Whether the phone accepts another auto-lock time.
- Installing, uploading, changing and deleting files, and uninstalling on a real phone.
- Whether `vphone_ui_tap` finds and counts elements as expected. It lets the phone do the matching, but vphone does not document how it answers when nothing fits.
- Whether an app from a real `.ipa` installs and starts. The demo file contains no program.
- Whether typing reaches the focused field, and whether pasting replaces the phone's clipboard.
- With `vphone_ui_tap_point` and `vphone_ui_swipe`, a position in pixels that happens to lie inside the screen in points cannot be recognized as wrong.

On vphone-windows:

- Everything above that was only tried with fake phones. The connection itself, the check of the right phone and the time limits worked in the trial.
- Why the phone's log stayed empty. Most likely its agent may not listen to the log, and does not say so. The tool then explains what to try.
- Whether `vphone_screen_text` with `mode=ocr` finds enough. On real screenshots it read most text, and missed some small or colored labels.
- How long Cursor itself waits for a tool. If it gives up first, look at the phone before an action is repeated.

On a Mac:

- Anything on a real virtual iPhone, including whether replies look exactly like the fake ones. vphone's published list does not describe the fields inside OCR blocks, log entries and crash rows, so those are guesses in the fake guest. The tools pass such rows on as they come.
- How real phones behave with large replies. vphone's own notes say replies of roughly 8 to 16 KB can be lost. The server retries, then advises asking for less.
- Tests on macOS, and the Windows-to-Mac SSH setup above.
- Speed, and long sessions.

## Development

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\ruff.exe check .
```

Screenshots are in `picture.py` (size, grid and the place on the touch panel) and `screen.py` (which one may still be used, and clear errors). `ocr.py` reads text in them. `support.py` holds what was tried where. Move a tool there after it worked on a real phone.

Tools never open a connection themselves. They use `Phone` (`phone.py`), which uses a driver (`driver.py`). `socket_driver.py` reaches vphone on a Mac. `http_driver.py` reaches vphone-windows, and `emulator.py` checks which process answers there.

Whole machines are handled apart from that: `lifecycle.py` holds the tools, `backends.py` builds the command lines for each kind of computer, `jobs.py` follows the programs, and `system.py` starts them. `fake/programs.py` stands in for the real ones and refuses any argument they do not have.

Audits are in `appaudit/`: `collect.py` chooses the files, `checks.py` checks them with the fixed wording in `rules.py`, `database.py` reads SQLite, `ledger.py` keeps findings, and `report.py` writes the reports. `program.py` reads the app's program, `package.py` its signing profile and file names, `stored.py` cookies, packed settings and lock classes, and `tokens.py` finds stored tokens to compare with the traffic.

Traffic is in `traffic/`: `capture.py` holds the tools and the cleanup, `keeper.py` is the separate program that keeps one capture, and `recorder.py` runs inside mitmdump. `service.py` holds the tools that look at saved traffic, with `store.py` for the files, `clean.py` for hiding secrets, and `checks.py`, `privacy.py`, `schema.py` and `graphql.py` for the audit. `har.py` writes the export.

The checks that contact servers are in `online/`: `service.py` holds the two tools, `web.py` makes the connections, `servers.py` and `weaknesses.py` read the answers. `fake/online.py` stands in for the internet in the demo.

Some tests need the real mitmproxy, in a virtual environment of its own. They connect only to 127.0.0.1 and are skipped unless `VPHONE_MCP_TEST_MITMDUMP` names its `mitmdump`.

Another way to reach a phone is another class like these.

To move to a newer vphone, replace `src/vphone_mcp/data/methods-<version>.tsv` with `VPhoneDaemon/Tests/methods-catalog.tsv` from that version's source, change the version and commit in `__init__.py`, and run the tests. For vphone-windows, take the file from the vphoned version that release ships.

## Licence

MIT, see `LICENSE`. The method lists in `src/vphone_mcp/data` come from vphone, MIT, Copyright (c) 2026 @Lakr233; see `LICENSE.vphone` there.

The audit checks, the database reader, findings, coverage, comparison and reports in `src/vphone_mcp/appaudit`, and parts of the checks in `src/vphone_mcp/traffic` and `src/vphone_mcp/online`, were adapted once from [corellium-addons-mcp](https://github.com/Bandiwidth/corellium-addons-mcp), commit `b002cd34a1427d506e3e459f9b3687104258187e`, MIT, Copyright (c) 2026 Nexus; see `LICENSE.addons` in `appaudit`. vphone-mcp does not need or use that project. The titles of the controls come from [OWASP MASVS](https://mas.owasp.org/MASVS/) 2.1.0, licensed CC BY-SA 4.0.

mitmproxy is a separate program that you install yourself. It is MIT too, and no part of it is included here.

This project is not affiliated with vphone, vphone-windows or mitmproxy.
