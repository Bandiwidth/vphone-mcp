"""What this server relies on must exist in the method list of the pinned vphone version."""

from __future__ import annotations

import hashlib
from importlib.resources import files

import pytest

from vphone_mcp import PINNED_VPHONE_VERSION, catalog
from vphone_mcp.fake.guest import FakeGuest
from vphone_mcp.phone import READ_ONLY_METHODS
from vphone_mcp.tools import TOOL_METHODS

USES = [
    (tool, method, params, results)
    for tool, methods in TOOL_METHODS.items()
    for method, (params, results) in methods.items()
]


def test_pinned_catalog_is_the_published_one():
    data = (files("vphone_mcp") / "data" / "methods-3.4.6.tsv").read_bytes()
    assert PINNED_VPHONE_VERSION == "3.4.6"
    assert hashlib.sha256(data).hexdigest() == "5067cdba4633ffd0d173ce462ddff51d3d15182e2a9cbc3cd3e2838b271f5c41"
    assert len(catalog.pinned()) == 222


@pytest.mark.parametrize("name", sorted(READ_ONLY_METHODS))
def test_every_allowed_method_is_read_only(name: str):
    method = catalog.pinned()[name]
    assert method.force == "never"
    assert not method.is_mutating


@pytest.mark.parametrize(("tool", "name", "params", "results"), USES)
def test_params_and_results_match(tool: str, name: str, params: tuple[str, ...], results: tuple[str, ...]):
    method = catalog.pinned()[name]
    assert [p for p in params if method.param(p) is None] == []
    assert [p.name for p in method.params if p.required and p.name not in params] == []
    assert [r for r in results if method.result(r) is None] == []


def test_every_allowed_method_is_used_and_declared():
    assert {name for _, name, _, _ in USES} == READ_ONLY_METHODS


def test_tools_send_only_declared_params(tools, guest: FakeGuest):
    """Runs every tool, so a param missing from TOOL_METHODS cannot hide."""
    path = next(p for p in guest.files if p.endswith("welcome.txt"))
    tools.machine_status("alpha")
    tools.screen_text("alpha", "tree", 10, True, True)
    tools.screen_text("alpha", "ocr", 10, True, True)
    tools.apps_list("alpha", "all", 1, "c1")
    tools.app_info("alpha", "com.example.demonotes")
    tools.app_foreground("alpha")
    tools.files_list("alpha", "/var/mobile", 1, "c0")
    tools.files_find("alpha", "/var/mobile", "txt", 1, "c0")
    tools.file_read("alpha", path, 0, 100)
    tools.file_pull("alpha", path)
    tools.logs_capture("alpha", 1, "DemoNotes", "all", 5, "s", "c", "x")
    tools.crashes_list("alpha", "x", 1, "c0")
    tools.method_search("", "alpha", 5)

    declared: dict[str, set[str]] = {}
    for _, name, params, _ in USES:
        declared.setdefault(name, set()).update(params)
    sent = [r for r in guest.requests if r["t"] == "rpc"]
    assert {r["method"] for r in sent} == READ_ONLY_METHODS
    for request in sent:
        assert set(request["params"]) <= declared[request["method"]], request["method"]


def test_fake_answers_have_the_published_fields(guest: FakeGuest):
    params = {
        "apps.info": {"bundle_id": "com.example.demonotes"},
        "files.list": {"path": "/private/var"},
        "files.find": {"root": "/private/var", "pattern": "a"},
        "files.read": {"path": next(iter(guest.files)), "limit": 1},
    }
    for name in READ_ONLY_METHODS:
        method = catalog.pinned()[name]
        reply = guest.call(name, params.get(name, {}))
        unknown = [key for key in reply if method.result(key) is None]
        assert unknown == [], name
