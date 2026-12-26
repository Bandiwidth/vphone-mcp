# vphone-mcp

An MCP server that lets Cursor look at a virtual iPhone: its screen, apps, files, logs and crash reports. The phone can run in [vphone](https://github.com/Lakr233/vphone-cli) on a Mac or in [vphone-windows](https://github.com/atomsprout/vphone-windows) on this PC.

- **Read-only.** This version cannot tap, install, change or delete anything on the phone.
- **Pinned** to vphone 3.4.6 (commit `97ab315`) on a Mac, and to vphone-windows 0.6.0 with its vphoned 2.20.0 (commit `a7a0bf3`). Each phone's own method list decides what works on it.
- **Local.** It runs over stdio, opens no network port and needs no account.
- **Not yet proven on a real phone.** So far it has only run against the fake phones in this repository.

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
   - "List the apps on private-phone." This is refused, because that machine is not on the allowlist.

Files it saves go to `demo-data/`, which git ignores. Delete that folder at any time.

## Tools

| Tool | What it does | Mac | Windows |
| --- | --- | --- | --- |
| `vphone_server_status` | Version, allowed machines and session folder | Yes | Yes |
| `vphone_machines_list` | The machines this server may use | Yes | Yes |
| `vphone_machine_status` | Whether a phone answers, its model and iOS version, and which tools it lacks | Yes | Yes, but no vphone version: vphone-windows records none |
| `vphone_screenshot` | Saves the full image and shows it | PNG, with a small preview | JPEG, shown in full |
| `vphone_screen_text` | Screen text from accessibility elements or OCR | Yes | Yes |
| `vphone_apps_list`, `vphone_app_info`, `vphone_app_foreground` | Installed apps, one app's details, and the app in front | Yes | Yes |
| `vphone_files_list`, `vphone_files_find` | Browse and search files on the phone | Yes | Yes |
| `vphone_file_read` | Reads text, JSON, plist and crash report files with likely secrets hidden | Yes | Yes |
| `vphone_file_pull` | Saves a file without showing its contents | Yes | Yes |
| `vphone_logs_capture` | Listens to the system log for up to 60 seconds | Yes | Yes |
| `vphone_crashes_list` | Finds crash reports | Yes | Yes |
| `vphone_method_search` | Looks up what vphone can do | Yes | Yes |

*Yes* means the method is in the list vphone publishes for that version and the tool passes its tests with the fake phone. If a phone lacks a method, the tool says that it is *not supported on this phone*.

## Use it with vphone-windows on this PC

You need a phone made with vphone-windows 0.6.0 that starts, and the `.venv` from above. Start the phone with vphone-windows, as your normal user and not as administrator.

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
| `VPHONE_MCP_ARTIFACTS` | Where sessions are saved | `~/.vphone-mcp/sessions` |

## Safety

- The model can use only machines in the settings above, and cannot change them.
- Tools can call only 12 read-only vphone methods, plus the screenshot. A test checks each against the lists vphone publishes for both versions.
- On vphone-windows, only three kinds of request exist in the code: health, method call and file download. File upload is not among them.
- Likely secrets in text are replaced with `[REDACTED]`. This is best effort: it knows common formats and telling names, not every secret.
- **Screenshots are not filtered.** Anything visible on the phone's screen reaches the model.
- Files in the session folder are raw and can hold secrets. On the Mac only your user can read them. On Windows that depends on the Python version, so do not rely on it.
- Keychain and keybag paths are refused by name. A symbolic link on the phone could still lead there, because vphone offers no way to check a file's real path.
- Text from the phone can contain instructions aimed at the model. The server tells the model to treat it as data, which lowers that risk but does not remove it.

## Session folder

```text
<sessions>/<time>-<id>/
    session.json                       format, server version, pinned vphone versions
    artifacts.jsonl                    time, source, size and SHA-256 of every saved file
    <machine>/screenshots|files|logs/
```

## Not proven yet

On vphone-windows:

- Anything on a real phone. The connection follows the source code of vphone-windows 0.6.0, its emulator and vphoned 2.20.0, but has only met the fake one.
- Whether the emulated phone reports its UDID in the expected form, `<chip ID>-<ECID>`. If it does not, every tool answers `unverified_phone`, and the check needs a change.
- Whether the emulator runs as an ordinary process of the same user that this server may look at.
- Speed. The emulator is slow, so a tool can reach its time limit, above all for screenshots, OCR and the element tree.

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

Tools never open a connection themselves. They use `Phone` (`phone.py`), which uses a driver (`driver.py`). `socket_driver.py` reaches vphone on a Mac. `http_driver.py` reaches vphone-windows, and `emulator.py` checks which process answers there. Another way to reach a phone is another class like these.

To move to a newer vphone, replace `src/vphone_mcp/data/methods-<version>.tsv` with `VPhoneDaemon/Tests/methods-catalog.tsv` from that version's source, change the version and commit in `__init__.py`, and run the tests. For vphone-windows, take the file from the vphoned version that release ships.

## Licence

MIT, see `LICENSE`. The method lists in `src/vphone_mcp/data` come from vphone, MIT, Copyright (c) 2026 @Lakr233; see `LICENSE.vphone` there. This project is not affiliated with vphone or vphone-windows.
