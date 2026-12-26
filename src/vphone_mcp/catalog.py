"""The method lists vphone publishes for the pinned versions, one for each way to reach a phone.

This is a reference for tests, the fake guest and method search. What a phone can do is decided by the
phone's own `methods.list`, never by this file.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from . import PINNED_VPHONE_VERSION


@dataclass(frozen=True)
class Param:
    name: str
    type: str
    required: bool


@dataclass(frozen=True)
class Result:
    name: str
    type: str
    optional: bool
    nullable: bool
    hidden: bool


@dataclass(frozen=True)
class Method:
    name: str
    force: str
    params: tuple[Param, ...]
    force_reason: str
    results: tuple[Result, ...]
    kind: str

    @property
    def is_mutating(self) -> bool:
        return self.kind == "mutating"

    def param(self, name: str) -> Param | None:
        return next((p for p in self.params if p.name == name), None)

    def result(self, name: str) -> Result | None:
        return next((r for r in self.results if r.name == name), None)


def _param(text: str) -> Param:
    name, _, kind = text.partition(":")
    return Param(name, kind.rstrip("!"), kind.endswith("!"))


def _result(text: str) -> Result:
    name, _, kind = text.partition(":")
    kind = kind.rstrip("*")
    optional, hidden = kind.endswith("?"), kind.endswith("~")
    kind = kind.rstrip("?~")
    base, _, null = kind.partition(":")
    return Result(name, base, optional, null == "null", hidden)


def parse(text: str) -> dict[str, Method]:
    methods: dict[str, Method] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line:
            continue
        cells = line.split("\t")
        if len(cells) != 6:
            raise ValueError(f"catalog line {number} has {len(cells)} columns, expected 6")
        name, force, params, reason, results, kind = cells
        methods[name] = Method(
            name,
            force,
            () if params == "-" else tuple(_param(p) for p in params.split(",")),
            "" if reason == "-" else reason,
            () if results == "-" else tuple(_result(r) for r in results.split(",")),
            kind,
        )
    return methods


@cache
def pinned(version: str = PINNED_VPHONE_VERSION) -> dict[str, Method]:
    source = files("vphone_mcp") / "data" / f"methods-{version}.tsv"
    return parse(source.read_text(encoding="utf-8"))
