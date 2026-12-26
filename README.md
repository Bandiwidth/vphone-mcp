# vphone-mcp

An MCP server that lets Cursor look at a [vphone](https://github.com/Lakr233/vphone-cli) virtual iPhone: its screen, apps, files, logs and crash reports.

- **Read-only.** This version cannot tap, install, change or delete anything on the phone.
- **Pinned to vphone 3.4.6** (commit `97ab315`). Each phone's own method list decides what works on it.
- **Local.** It runs over stdio, opens no network port and needs no account.
- **Not yet proven on a real phone.** So far it has only run against the fake guest in this repository.

## Try it on this Windows PC with fake phones

No Mac or iPhone is needed. The answers are invented, but the server and tools are the real ones.

1. In PowerShell, in this folder. Skip this if `.venv` already exists:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

2. In Cursor, choose **File > Open Folder** and open this `vphone-mcp` folder itself. It holds `.cursor/mcp.json`, which defines the server `vphone-demo`.
3. Open Cursor's MCP settings and turn on `vphone-demo`.
4. Ask the agent, for example:
   - "List the vphone machines and show the status of demo-phone."
   - "Take a screenshot of demo-phone and read its screen text."
   - "Show the newest crash report on demo-phone."
   - "Read the screen of demo-old-phone with OCR." This shows the *not supported on this phone* error.
   - "List the apps on private-phone." This is refused, because that machine is not on the allowlist.

Files it saves go to `demo-data/`, which git ignores. Delete that folder at any time.

## Tools

| Tool | What it does |
| --- | --- |
| `vphone_server_status` | Version, allowed machines and session folder |
| `vphone_machines_list` | The machines this server may use |
| `vphone_machine_status` | Whether a phone answers, its model and iOS version, and which tools it lacks |
| `vphone_screenshot` | Saves a full PNG and shows a small preview, or the full image on request |
| `vphone_screen_text` | Screen text from accessibility elements or OCR |
| `vphone_apps_list`, `vphone_app_info`, `vphone_app_foreground` | Installed apps, one app's details, and the app in front |
| `vphone_files_list`, `vphone_files_find` | Browse and search files on the phone |
| `vphone_file_read` | Reads text, JSON, plist and crash report files with likely secrets hidden |
| `vphone_file_pull` | Saves a file without showing its contents |
| `vphone_logs_capture` | Listens to the system log for up to 60 seconds |
| `vphone_crashes_list` | Finds crash reports |
| `vphone_method_search` | Looks up what vphone can do |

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
| `VPHONE_MCP_ALLOWED_MACHINES` | Machine names, separated by commas. Exact names only, no wildcards. | Empty: no machine is allowed |
| `VPHONE_MCP_LIBRARY` | vphone's machine folder. Set it if you chose another folder in Launchpad. | `VPHONE_LIBRARY_ROOT`, then `~/.vphone/machines` |
| `VPHONE_MCP_ARTIFACTS` | Where sessions are saved | `~/.vphone-mcp/sessions` |

## Safety

- The model can use only machines on the allowlist, and cannot change that list.
- Only 12 read-only vphone methods can be called. A test checks each against vphone's published list.
- Likely secrets in text are replaced with `[REDACTED]`. This is best effort: it knows common formats and telling names, not every secret.
- **Screenshots are not filtered.** Anything visible on the phone's screen reaches the model.
- Files in the session folder are raw and can hold secrets. On the Mac only your user can read them. On Windows that depends on the Python version, so do not rely on it.
- Keychain and keybag paths are refused by name. A symbolic link on the phone could still lead there, because vphone offers no way to check a file's real path.
- Text from the phone can contain instructions aimed at the model. The server tells the model to treat it as data, which lowers that risk but does not remove it.

## Session folder

```text
<sessions>/<time>-<id>/
    session.json                       format, server version, pinned vphone version
    artifacts.jsonl                    time, source, size and SHA-256 of every saved file
    <machine>/screenshots|files|logs/
```

## Not proven without a Mac

- Anything on a real virtual iPhone, including whether replies look exactly like the fake ones. vphone's published list does not describe the fields inside OCR blocks, log entries and crash rows, so those are guesses in the fake guest. The tools pass such rows on as they come.
- How real phones behave with large replies. vphone's own notes say replies of roughly 8 to 16 KB can be lost. The server retries, then advises asking for less.
- Tests on macOS, and the Windows-to-Mac SSH setup above.
- Speed, and long sessions.

## Development

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\ruff.exe check .
```

Tools never touch `vphone.sock` themselves. They use `Phone` (`phone.py`), which uses a driver (`driver.py`). `socket_driver.py` is the only one now. Another way to reach a phone is another class with the same four methods.

To move to a newer vphone, replace `src/vphone_mcp/data/methods-<version>.tsv` with `VPhoneDaemon/Tests/methods-catalog.tsv` from that version's source, change the version and commit in `__init__.py`, and run the tests.

## Licence

MIT, see `LICENSE`. The method list in `src/vphone_mcp/data` comes from vphone, MIT, Copyright (c) 2026 @Lakr233; see `LICENSE.vphone` there. This project is not affiliated with vphone.
