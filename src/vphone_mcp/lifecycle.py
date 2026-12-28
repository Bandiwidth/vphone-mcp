"""Tools that start, stop, make, snapshot and delete whole machines.

They follow the same order as `control.py`: permission, machine, arguments, a look, the audit log, then the action.
Only a name the user already put in the settings can be used, also for a new machine.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .backends import Backend, Command, CreateRequest, MacBackend, WindowsBackend
from .control import Control
from .errors import PhoneError
from .jobs import CREATE, START, STOP, Job, Jobs, read_log, tail
from .permissions import CHANGE, DESTROY
from .system import System


class Lifecycle:
    # How long a call waits before it leaves the program to work on by itself.
    WAIT = 45.0
    # Long enough to report a creation that fails at once.
    CREATE_WAIT = 5.0

    def __init__(
        self,
        control: Control,
        *,
        vphone_cli: Path | None = None,
        windows_app: Path | None = None,
        system: System | None = None,
    ) -> None:
        system = system or System()
        self.machines = control.machines
        self._control = control
        self._audit = control.audit
        self.jobs = Jobs(control.session.root / "jobs", system)
        self.mac = MacBackend(self.machines, system, vphone_cli)
        self._windows = WindowsBackend(self.machines, system, windows_app)
        # Set by the traffic capture: the state of one that is not over yet, by machine.
        self.open_capture: Callable[[str], str | None] = lambda machine: None

    def status(self) -> dict[str, Any]:
        return {
            "programs": {
                "vphone_cli": str(self.mac.cli) if self.mac.cli else None,
                "vphone_windows": str(self._windows.app) if self._windows.app else None,
                "vphone_windows_version": self._windows.version(),
            },
            "jobs": str(self.jobs.folder),
        }

    def _backend(self, machine: str, permission: str | None = None) -> Backend:
        if permission:
            self.machines.permissions.require(permission)
        self.machines.require_allowed(machine)
        return self._windows if machine in self.machines.windows else self.mac

    def check_backend(self, machine: str) -> None:
        """Check the host prerequisites without launching a program."""
        self._backend(machine).require_ready()

    # MARK: Running programs

    def _view(self, job: Job) -> dict[str, Any]:
        backend = self._backend(job.machine)
        if job.is_running:
            state = "running"
        elif job.kind == CREATE:
            # A cancel that came too late to stop anything still left a finished phone.
            state = "succeeded" if backend.succeeded(job) else "cancelled" if job.cancelled else "failed"
        elif job.exit_code is None:
            state = "ended"
        else:
            state = "succeeded" if job.exit_code == 0 else "failed"
        view: dict[str, Any] = {
            "machine": job.machine,
            "task": job.kind,
            "state": state,
            "seconds": round((job.ended or time.time()) - job.created),
        }
        if job.kind == CREATE:
            view["progress"] = backend.progress(job)
        if output := tail(read_log(job.output)):
            view["output"] = output
        return view

    def _run(self, machine: str, kind: str, command: Command, wait: float) -> dict[str, Any]:
        """Start a program and wait a while for it. Raises when it fails in that time."""
        job = self.jobs.start(machine, kind, command)
        # What is remembered about the phone may be wrong from here on.
        self.machines.forget(machine)
        self.jobs.wait(job, wait)
        view = self._view(job)
        if view["state"] == "failed":
            raise PhoneError(
                "command_failed",
                f"{kind} did not succeed for {machine}.",
                hint="output holds what vphone said.",
                details={k: view[k] for k in ("seconds", "progress", "output") if k in view},
            )
        return view

    def _carry_out(self, tool: str, tier: str, machine: str, kind: str, command: Command, **target: Any) -> Any:
        with self._audit.action(tool, tier, machine, **target) as result:
            if kind == START:
                self._backend(machine).before_start(machine, target.get("processors"))
            view = self._run(machine, kind, command, self.WAIT)
            if view["state"] == "running":
                result["outcome"] = "still_running"
                view["next"] = "It goes on by itself. Follow it with task_status."
        return view

    def task_status(self, machine: str) -> dict[str, Any]:
        self._backend(machine)
        job = self.jobs.latest(machine)
        return self._view(job) if job else {"machine": machine, "state": "none"}

    # MARK: Start, stop and create

    def machine_start(self, machine: str, headless: bool, processors: int | None = None) -> dict[str, Any]:
        backend = self._backend(machine, CHANGE)
        backend.require_ready()
        command = backend.start(machine, headless, processors)
        target = {"headless": headless} | ({"processors": processors} if processors else {})
        view = self._carry_out("machine_start", "change", machine, START, command, **target)
        view.setdefault("next", "iOS can need minutes until it answers. Ask with machine_status.")
        return view

    def machine_stop(self, machine: str) -> dict[str, Any]:
        backend = self._backend(machine, CHANGE)
        backend.require_ready()
        if self.open_capture(machine) in ("starting", "recording"):
            raise PhoneError(
                "capture_open",
                "Traffic is being recorded. While the phone is off, the capture's certificate cannot be removed.",
                hint="Call capture_stop first.",
            )
        return self._carry_out("machine_stop", "change", machine, STOP, backend.stop(machine))

    def machine_create(
        self,
        machine: str,
        device: str | None,
        ios_version: str | None,
        ios_build: str | None,
        processors: int | None = None,
    ) -> dict[str, Any]:
        backend = self._backend(machine, CHANGE)
        backend.require_ready()
        creation = backend.create(machine, CreateRequest(device, ios_version, ios_build, processors))
        target = {"device": device, "ios_version": ios_version, "ios_build": ios_build}
        if processors:
            target["processors"] = processors
        with self._audit.action("machine_create", "change", machine, **target) as result:
            view = self._run(machine, CREATE, creation.command, self.CREATE_WAIT)
            if view["state"] == "running":
                result["outcome"] = "started"
        view |= creation.facts
        if creation.warnings:
            view["warnings"] = creation.warnings
        view["next"] = "It goes on by itself, often for an hour or more. Follow it with task_status."
        return view

    def creation_cancel(self, machine: str) -> dict[str, Any]:
        backend = self._backend(machine, CHANGE)
        backend.require_ready()
        job = self.jobs.running_creation(machine)
        if job is None:
            raise PhoneError("nothing_to_cancel", f"No creation of {machine} is running.")
        with self._audit.action("creation_cancel", "change", machine):
            self.jobs.mark_cancelled(job)
            warning = backend.cancel(job, self.jobs)
            if not self.jobs.wait(job, 0):
                raise PhoneError(
                    "outcome_unknown", "The creation was asked to end, but still runs.", hint="Look at task_status."
                )
        view = self._view(job)
        view["note"] = "What it had made so far was left in place. Only the user should decide whether to delete it."
        if warning:
            view["warnings"] = [warning]
        return view

    # MARK: Snapshots and deleting

    def _snapshots(self, machine: str, permission: str | None = None) -> MacBackend:
        backend = self._backend(machine, permission)
        backend.require_snapshots()
        backend.require_ready()
        return self.mac

    def snapshots_list(self, machine: str) -> dict[str, Any]:
        rows = self._snapshots(machine).snapshots(machine)
        return {"machine": machine, "snapshots": rows}

    def snapshot_create(self, machine: str, name: str) -> dict[str, Any]:
        mac = self._snapshots(machine, CHANGE)
        if self.open_capture(machine):
            raise PhoneError(
                "capture_open",
                "A traffic capture is not cleaned up yet, so the snapshot could keep its certificate.",
                hint="Start the phone and call capture_stop. Then stop it and take the snapshot.",
            )
        command = mac.snapshot_create(machine, name)
        return self._carry_out("snapshot_create", "change", machine, "snapshot", command, snapshot=name)

    def snapshot_revert(self, machine: str, name: str, token: str | None) -> dict[str, Any]:
        return self._with_snapshot(
            "snapshot_revert",
            machine,
            name,
            token,
            "Puts the machine back to this snapshot. Everything that changed since then is lost.",
        )

    def snapshot_delete(self, machine: str, name: str, token: str | None) -> dict[str, Any]:
        return self._with_snapshot(
            "snapshot_delete", machine, name, token, "Deletes this snapshot. The machine itself stays as it is."
        )

    def _with_snapshot(self, tool: str, machine: str, name: str, token: str | None, effect: str) -> dict[str, Any]:
        mac = self._snapshots(machine, DESTROY)
        action = (tool, machine, name)
        expected = self._control.redeem(token, action, snapshot=name)
        row = next((row for row in mac.snapshots(machine) if row["name"] == name), None)
        if row is None:
            raise PhoneError("snapshot_not_found", f"{machine} has no snapshot with this exact name.")
        if tool == "snapshot_revert":
            mac.require_not_running(machine)
        if token is None:
            return self._control.preview(action, row, effect)
        self._control.require_unchanged(expected, row)
        command = mac.snapshot_revert if tool == "snapshot_revert" else mac.snapshot_delete
        kind = tool.replace("_", " ")
        return self._carry_out(tool, "destroy", machine, kind, command(machine, name), snapshot=name)

    def machine_delete(self, machine: str, token: str | None) -> dict[str, Any]:
        backend = self._backend(machine, DESTROY)
        backend.require_delete()
        backend.require_ready()
        mac, action = self.mac, ("machine_delete", machine)
        expected = self._control.redeem(token, action)
        folder = self.machines.folder(machine)
        mac.require_not_running(machine)
        state = {
            "folder": str(folder),
            # Differs for another machine that was made with the same name since the preview.
            "folder_number": folder.stat().st_ino,
            "snapshots": [row["name"] for row in mac.snapshots(machine)],
        }
        if token is None:
            return self._control.preview(
                action, state, "Deletes the whole machine with its data and all of its snapshots. It cannot be undone."
            )
        self._control.require_unchanged(expected, state)
        with self._audit.action("machine_delete", "destroy", machine) as result:
            # `vm delete` does not look whether the machine runs. `vm stop` does, better than this server can, and
            # does nothing when it is stopped.
            if self._run(machine, STOP, mac.stop(machine), self.WAIT)["state"] != "succeeded":
                raise PhoneError("outcome_unknown", f"{machine} could not be seen to stop, so it was not deleted.")
            view = self._run(machine, "delete", mac.delete(machine), self.WAIT)
            if view["state"] == "running":
                result["outcome"] = "still_running"
        return view
