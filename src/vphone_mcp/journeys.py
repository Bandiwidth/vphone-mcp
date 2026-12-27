"""Persistent, app-scoped journeys from explicit screen labels and scroll directions."""

from __future__ import annotations

import os
import re
import secrets
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, model_validator

from .errors import PhoneError
from .inbox import check_bundle_id
from .locks import locked
from .navigation import Navigation, Row
from .permissions import CHANGE
from .redact import redact
from .screen import Screens

_RUN_ID = re.compile(r"[a-f0-9]{24}")
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
RunId = Annotated[str, Field(pattern=r"^[a-f0-9]{24}$")]
StepIndex = Annotated[int, Field(ge=0, le=30)]


class JourneyStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_text: Label
    expected_text: Label
    target_label: Label | None = None
    scroll: Literal["up", "down", "left", "right"] | None = None

    @model_validator(mode="after")
    def validate_route(self) -> JourneyStep:
        if (self.target_label is None) == (self.scroll is None):
            raise ValueError("Give exactly one of target_label and scroll.")
        if self.source_text.casefold() == self.expected_text.casefold():
            raise ValueError("The expected label must differ from the source label.")
        return self


JourneySteps = Annotated[list[JourneyStep], Field(min_length=1, max_length=30)]


class Run(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format_version: Literal[1] = 1
    id: RunId
    machine: str
    bundle_id: str
    steps: JourneySteps
    baseline_id: RunId | None = None
    app_build: dict[str, str] = Field(default_factory=dict)
    progress: list[Row] = Field(default_factory=list)
    state: Literal["ready", "blocked", "in_flight", "needs_review", "complete"] = "ready"
    reason: str | None = None
    pending: Row | None = None


class Journeys:
    def __init__(self, navigation: Navigation) -> None:
        self.navigation = navigation
        self.machines = navigation.tools.machines

    @property
    def root(self) -> Path:
        root = self.navigation.session.root.resolve() / "journeys"
        if root.resolve() != root:
            raise PhoneError("unsafe_journey", "The journeys directory points somewhere else.")
        return root

    def start(self, machine: str, bundle_id: str, steps: list[JourneyStep], baseline: str | None = None) -> Row:
        self.machines.require_allowed(machine)
        check_bundle_id(bundle_id)
        run = Run(id=secrets.token_hex(12), machine=machine, bundle_id=bundle_id, steps=steps, baseline_id=baseline)
        folder = self.root / run.id
        folder.mkdir(parents=True, mode=0o700)
        self._save(folder, run)
        return self._view(run)

    def status(self, machine: str, run_id: str) -> Row:
        with self._open(machine, run_id) as (_, run):
            return self._view(run)

    def replay(self, machine: str, run_id: str) -> Row:
        with self._open(machine, run_id) as (_, run):
            return self.start(machine, run.bundle_id, run.steps, run.id)

    def compare(self, machine: str, run_id: str) -> Row:
        with self._open(machine, run_id) as (_, run):
            if run.baseline_id is None:
                raise PhoneError("no_baseline", "Create a replay of the journey before comparing runs.")
        with self._open(machine, run.baseline_id) as (_, baseline):
            if run.steps != baseline.steps or run.bundle_id != baseline.bundle_id:
                raise PhoneError("journey_changed", "The saved routes no longer match.")
        shared = min(len(baseline.progress), len(run.progress))
        screen_differences = [
            index
            for index in range(shared)
            if baseline.progress[index].get("after") != run.progress[index].get("after")
        ]
        return {
            "run_id": run.id,
            "baseline_id": baseline.id,
            "baseline_app_build": baseline.app_build,
            "current_app_build": run.app_build,
            "verified_in_both": shared,
            "first_unmatched_checkpoint": shared if shared < len(run.steps) else None,
            "screen_differences": screen_differences,
            "current_state": self._view(run)["state"],
            "current_reason": run.reason,
            "baseline_state": self._view(baseline)["state"],
        }

    def advance(self, machine: str, run_id: str, step_index: int) -> Row:
        self.machines.permissions.require(CHANGE)
        with self._open(machine, run_id) as (folder, run):
            self._require_index(run, step_index)
            if run.state in {"complete", "in_flight", "needs_review"}:
                return self._view(run)
            plan = run.steps[step_index]
            current_build = self._app_build(machine, run.bundle_id)
            if self._build_changed(run, current_build):
                return self._block(folder, run, "app_build_changed")
            run.app_build.update(current_build)
            observed, _ = self.navigation.observe(machine, run.bundle_id)
            if observed.get("status") != "observed":
                return self._block(folder, run, "app_not_observed")
            if not self._visible(observed, plan.source_text):
                return self._block(folder, run, "source_label_missing")
            if self._visible(observed, plan.expected_text):
                return self._block(folder, run, "destination_already_visible")
            try:
                start, end = self._coordinates(machine, observed, plan)
            except PhoneError as error:
                return self._block(folder, run, error.code)
            run.state = "in_flight"
            run.reason = None
            run.pending = {"index": step_index, "before": observed["screen_id"]}
            self._save(folder, run)
            try:
                result, _ = self.navigation.step(
                    machine, run.bundle_id, observed["observation_id"], *start, end, plan.expected_text, 5
                )
            except (OSError, PhoneError):
                run.state, run.reason = "needs_review", "step_interrupted"
            else:
                run.pending.update(
                    {key: result[key] for key in ("outcome", "after", "reason", "artifact") if key in result}
                )
                if result["outcome"] == "verified":
                    self._complete_checkpoint(run)
                else:
                    run.state, run.reason = "needs_review", result.get("reason", result["outcome"])
            self._save(folder, run)
            return self._view(run)

    def walk(self, machine: str, run_id: str, step_index: int, max_steps: int) -> Row:
        """Advance an approved route in a bounded batch, with a checkpoint after each input."""
        if not 1 <= max_steps <= 5:
            raise PhoneError("invalid_batch", "Walk between one and five steps per call.")
        deadline = time.monotonic() + 75
        next_index = step_index
        for _ in range(max_steps):
            view = self.advance(machine, run_id, next_index)
            next_index = view["next_index"]
            if view["state"] != "ready":
                break
            if time.monotonic() >= deadline:
                return view | {"advanced": next_index - step_index, "batch_limit": "time"}
        return view | {"advanced": next_index - step_index}

    def resume(self, machine: str, run_id: str, step_index: int) -> Row:
        """Reconcile an uncertain dispatch by observing the destination. This sends no input."""
        with self._open(machine, run_id) as (folder, run):
            self._require_index(run, step_index)
            if run.state not in {"in_flight", "needs_review"} or run.pending is None:
                return self._view(run)
            if self._build_changed(run, self._app_build(machine, run.bundle_id)):
                return self._view(run) | {"resume_status": "app_build_changed"}
            observed, _ = self.navigation.observe(machine, run.bundle_id)
            plan = run.steps[step_index]
            if observed.get("status") != "observed" or not self._visible(observed, plan.expected_text):
                return self._view(run) | {"resume_status": "destination_unverified"}
            run.pending.update(
                outcome="verified",
                after=observed["screen_id"],
                recovery="destination_observed",
                recovery_image=observed["screenshot"]["artifact"],
            )
            self._complete_checkpoint(run)
            self._save(folder, run)
            return self._view(run)

    @staticmethod
    def _build_changed(run: Run, current: dict[str, str]) -> bool:
        return any(current.get(key) not in (None, value) for key, value in run.app_build.items())

    def _app_build(self, machine: str, bundle_id: str) -> dict[str, str]:
        try:
            info = self.navigation.tools.app_info(machine, bundle_id)
        except PhoneError:
            return {}
        if info.get("bundle_id") != bundle_id:
            return {}
        return {
            key: value
            for key in ("version", "build")
            if isinstance(value := info.get(key), str) and 0 < len(value) <= 128
        }

    @staticmethod
    def _visible(observed: Row, text: str) -> bool:
        for source, key in (("accessibility", "label"), ("ocr", "text")):
            if any(
                isinstance(row.get(key), str) and row[key].strip().casefold() == text.casefold()
                for row in observed.get(source, [])
            ):
                return True
        return False

    def _coordinates(
        self, machine: str, observed: Row, plan: JourneyStep
    ) -> tuple[tuple[float, float], tuple[float, float] | None]:
        phone = self.machines.phone(machine)
        picture = Screens.find(phone, observed["observation_id"])
        width, height = picture.width, picture.height
        if plan.scroll:
            # "down" means reading content farther down a page, so the finger moves up.
            top, bottom = (width / 2, height / 4), (width / 2, height * 3 / 4)
            left, right = (width / 4, height / 2), (width * 3 / 4, height / 2)
            return {"up": (top, bottom), "down": (bottom, top), "left": (left, right), "right": (right, left)}[
                plan.scroll
            ]
        if plan.target_label is None:
            raise PhoneError("journey_unreadable", "The saved step has no target.")
        label = plan.target_label.casefold()
        for source, key in (("accessibility", "label"), ("ocr", "text")):
            rows = [
                row
                for row in observed.get(source, [])
                if isinstance(row.get(key), str) and row[key].strip().casefold() == label
            ]
            if len(rows) > 1:
                raise PhoneError("ambiguous_target", "The requested label is visible more than once.")
            if not rows:
                continue
            row = rows[0]
            if source == "accessibility" and (row.get("enabled") is False or row.get("clickable") is False):
                raise PhoneError("target_inactive", "The requested accessibility control cannot be activated.")
            x, y = row.get("x"), row.get("y")
            if type(x) not in (int, float) or type(y) not in (int, float):
                continue
            if source == "accessibility":
                if picture.scale is None or picture.degrees != 0:
                    continue
                x, y = x * picture.scale * width / picture.full[0], y * picture.scale * height / picture.full[1]
            if picture.holds(x, y):
                return (x, y), None
        raise PhoneError("target_unavailable", "No unique visible target with a usable position was found.")

    @staticmethod
    def _require_index(run: Run, index: int) -> None:
        if index != len(run.progress):
            raise PhoneError(
                "stale_journey_cursor",
                "The journey has moved to a different step.",
                details={"next_index": len(run.progress)},
            )

    @staticmethod
    def _complete_checkpoint(run: Run) -> None:
        if run.pending is None:
            raise PhoneError("journey_unreadable", "The active step has no checkpoint.")
        run.progress.append(run.pending)
        run.pending, run.reason = None, None
        run.state = "complete" if len(run.progress) == len(run.steps) else "ready"

    def _block(self, folder: Path, run: Run, reason: str) -> Row:
        run.state, run.reason = "blocked", reason
        self._save(folder, run)
        return self._view(run)

    @staticmethod
    def _view(run: Run) -> Row:
        cursor = len(run.progress)
        return redact(
            {
                "run_id": run.id,
                "machine": run.machine,
                "bundle_id": run.bundle_id,
                "baseline_id": run.baseline_id,
                "app_build": run.app_build,
                "state": "needs_review" if run.state == "in_flight" else run.state,
                "reason": run.reason or ("interrupted_dispatch" if run.state == "in_flight" else None),
                "verified_steps": cursor,
                "total_steps": len(run.steps),
                "next_index": cursor,
                "next_step": run.steps[cursor].model_dump() if cursor < len(run.steps) else None,
                "checkpoints": run.progress,
                "pending": run.pending,
            }
        )

    @contextmanager
    def _open(self, machine: str, run_id: str) -> Iterator[tuple[Path, Run]]:
        self.machines.require_allowed(machine)
        missing = PhoneError("journey_not_found", "No journey with that ID exists for this machine.")
        if not _RUN_ID.fullmatch(run_id):
            raise missing
        folder = self.root / run_id
        record, lock = folder / "run.json", folder / "run.lock"
        if folder.resolve() != folder or record.is_symlink() or lock.is_symlink() or not record.is_file():
            raise missing
        with locked(lock, "Another client is processing this journey."):
            try:
                with record.open("rb") as stream:
                    run = Run.model_validate_json(stream.read(250_000))
            except (OSError, ValidationError):
                raise PhoneError("journey_unreadable", "The saved journey could not be read.") from None
            if run.machine != machine or run.id != run_id:
                raise missing
            cursor = len(run.progress)
            pending = run.state in {"in_flight", "needs_review"}
            if (
                cursor > len(run.steps)
                or (cursor == len(run.steps)) != (run.state == "complete")
                or pending != (run.pending is not None)
                or (run.pending is not None and run.pending.get("index") != cursor)
            ):
                raise PhoneError("journey_unreadable", "The journey checkpoint is inconsistent.")
            yield folder, run

    @staticmethod
    def _save(folder: Path, run: Run) -> None:
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=folder, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(run.model_dump_json().encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, folder / "run.json")
        except OSError:
            raise PhoneError("journey_save_failed", "The journey checkpoint could not be saved.") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
