"""What the lifecycle tools need from this computer: starting programs, and a few facts about it.

Programs are started from a list of arguments, never through a shell, and with the rights this server already has.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from .emulator import inspect_process

_CREATE_NO_WINDOW = 0x08000000
GIB = 1 << 30


def child_environment() -> dict[str, str]:
    """This server's environment without its own settings.

    PSModulePath is left out because the one of PowerShell 7 breaks Windows PowerShell, which sets its own.
    """
    return {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH" and not k.startswith("VPHONE_MCP_")}


class System:
    def __init__(self, *, umask: int = -1) -> None:
        self._umask = umask

    # MARK: Programs

    def spawn(self, argv: Sequence[str], output: Path) -> subprocess.Popen[bytes]:
        """Start a program that may outlive this server.

        Its output goes to a file. A pipe would stay open for as long as the phone runs, since the phone's process
        can inherit it.
        """
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            return subprocess.Popen(  # noqa: S603
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=descriptor,
                stderr=subprocess.STDOUT,
                shell=False,
                env=child_environment(),
                umask=self._umask,
                start_new_session=os.name != "nt",
                creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        finally:
            os.close(descriptor)

    def capture(self, argv: Sequence[str], timeout: float) -> tuple[int, str, str]:
        """Run a short program that starts nothing else, and return its exit code and output."""
        done = subprocess.run(  # noqa: S603
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            shell=False,
            env=child_environment(),
            timeout=timeout,
            umask=self._umask,
            check=False,
            creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")

    def identity(self, pid: int) -> str | None:
        """When this user's process with this number started, or None. A number alone can be used again."""
        if os.name == "nt":
            process = inspect_process(pid)
            return str(process.started) if process and process.is_current_user else None
        try:
            done = subprocess.run(  # noqa: S603
                ["/bin/ps", "-o", "uid=,stat=,lstart=", "-p", str(int(pid))],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
                check=False,
                env={"LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError):
            return None
        fields = done.stdout.decode("ascii", "replace").split()
        # A process that ended is listed as a zombie until the program that started it asks for its result.
        if len(fields) < 3 or fields[0] != str(os.getuid()) or fields[1].startswith("Z"):
            return None
        return " ".join(fields[2:])

    def signal_group(self, pid: int, *, force: bool) -> None:
        """Interrupt or end a program started by `spawn`, with everything it started in its group."""
        try:
            os.killpg(pid, signal.SIGKILL if force else signal.SIGINT)
        except (ProcessLookupError, PermissionError):
            pass

    # MARK: Facts

    def runs(self, platform: str) -> bool:
        return sys.platform == platform

    def elevated(self) -> bool:
        if os.name == "nt":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0

    def free_disk(self, folder: Path) -> int:
        """Free bytes on the drive of a folder, which need not exist yet."""
        while not folder.exists() and folder != folder.parent:
            folder = folder.parent
        return shutil.disk_usage(folder).free

    def free_memory(self) -> int:
        """What Windows can still promise to programs, in bytes. The maker of vphone-windows checks the same figure."""
        import ctypes
        from ctypes import wintypes

        class Status(ctypes.Structure):
            _fields_ = [
                ("length", wintypes.DWORD),
                ("load", wintypes.DWORD),
                *((name, ctypes.c_ulonglong) for name in ("total", "free", "total_page", "free_page")),
                *((name, ctypes.c_ulonglong) for name in ("total_virtual", "free_virtual", "extended")),
            ]

        status = Status()
        status.length = ctypes.sizeof(Status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise OSError("GlobalMemoryStatusEx failed")
        return status.free_page

    def port_free(self, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                return False
        return True

    def socket_live(self, path: Path) -> bool:
        """Whether something answers on a phone's control socket. Anything unclear counts as yes."""
        try:
            if not stat.S_ISSOCK(os.lstat(path).st_mode):
                return True
        except FileNotFoundError:
            return False
        from .errors import PhoneError
        from .socket_driver import connect_unix

        try:
            connect_unix(path, 5).close()
        except PhoneError as error:
            return error.code != "not_running"
        return True
