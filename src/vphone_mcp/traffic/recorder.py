"""Runs inside mitmdump and writes what passes to a file, one JSON object per line. It changes and repeats nothing.

mitmdump can bring its own Python, so this file must not import vphone_mcp, or more of the standard library than
mitmproxy itself needs.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time

from mitmproxy import ctx

FORMAT = "vphone-mcp-traffic/1"
MAX_BODY = 256 << 10
MAX_FILE = 300 << 20
MAX_MESSAGES = 200
MEDIA = ("image/", "video/", "audio/", "font/")


def pack_body(data: bytes | None, kind: str) -> dict:
    """The start of a body as text, or as base64 if it is no text. Pictures and films are only counted."""
    if data is None:
        return {"left_out": "too large"}
    row: dict = {"size": len(data)}
    if kind.lower().startswith(MEDIA):
        return row | {"left_out": "media"}
    part = data[:MAX_BODY]
    if len(data) > len(part):
        row["cut"] = True
        # Do not split a character at the end.
        while part and part[-1] & 0xC0 == 0x80:
            part = part[:-1]
        if part and part[-1] >= 0xC0:
            part = part[:-1]
    try:
        return row | {"text": part.decode("utf-8")}
    except UnicodeDecodeError:
        return row | {"base64": base64.b64encode(part).decode("ascii")}


class Recorder:
    def __init__(self) -> None:
        self.stream = None
        self.written = 0
        self.full = False
        self.sockets: dict = {}
        # What became of each phone connection that got through the TLS handshake.
        self.connections: dict = {}
        self.watcher = None

    def load(self, loader) -> None:
        loader.add_option("vphone_output", str, "", "File for the recorded traffic")
        loader.add_option("vphone_ready", str, "", "File that says on which port the proxy listens")
        loader.add_option("vphone_until", str, "", "When to stop at the latest, in seconds since 1970")
        loader.add_option("vphone_keeper", str, "", "Number of the process to stop with")

    async def running(self) -> None:
        output = os.open(ctx.options.vphone_output, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.stream = os.fdopen(output, "ab")
        self.write({"type": "start", "format": FORMAT})
        ports = [address[1] for address in ctx.master.addons.get("proxyserver").listen_addrs()]
        fresh = ctx.options.vphone_ready + ".new"
        with open(fresh, "w", encoding="utf-8") as stream:
            json.dump({"port": ports[0]}, stream)
        os.replace(fresh, ctx.options.vphone_ready)
        self.watcher = asyncio.create_task(self.watch())

    async def watch(self) -> None:
        """Ends this program when nobody is left who would. Otherwise it would go on to read the phone's traffic."""
        until, keeper = float(ctx.options.vphone_until), int(ctx.options.vphone_keeper)
        while time.time() < until and not self.full:
            await asyncio.sleep(1)
            # On Windows this call would end the other process instead of looking for it.
            if os.name != "nt":
                try:
                    os.kill(keeper, 0)
                except OSError:
                    break
        ctx.master.shutdown()

    def write(self, row: dict) -> None:
        if self.stream is None or self.full:
            return
        line = json.dumps({"time": round(time.time(), 3), **row}, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
        if self.written + len(line) > MAX_FILE:
            self.full = True
            line = json.dumps({"time": round(time.time(), 3), "type": "full"}).encode() + b"\n"
        self.stream.write(line)
        self.stream.flush()
        self.written += len(line)

    # MARK: HTTP

    @staticmethod
    def message(message) -> dict:
        body = None if message.stream else message.get_content(strict=False)
        kind = message.headers.get("content-type", "")
        return {
            "headers": [[name, value] for name, value in message.headers.items(multi=True)],
            "body": pack_body(body, kind),
        }

    def flow(self, flow) -> None:
        request, response = flow.request, flow.response
        row = {
            "type": "flow",
            "time": round(request.timestamp_start, 3),
            "method": request.method,
            "url": request.pretty_url,
            "http": request.http_version,
            "request": self.message(request),
            "tls": flow.client_conn.tls_version,
            "server_tls": flow.server_conn.tls_version,
        }
        if response is not None:
            row["status"] = response.status_code
            row["response"] = self.message(response)
            if response.timestamp_end:
                row["ms"] = round((response.timestamp_end - request.timestamp_start) * 1000)
        if flow.error is not None:
            row["error"] = str(flow.error.msg)[:300]
        if flow.websocket is not None:
            messages = flow.websocket.messages
            row["websocket"] = {
                "count": len(messages),
                "messages": [
                    {"from": "phone" if m.from_client else "server", **pack_body(m.content, "")}
                    for m in messages[:MAX_MESSAGES]
                ],
            }
        self.write(row)

    def request(self, flow) -> None:
        if seen := self.connections.get(flow.client_conn.id):
            seen["requests"] += 1

    def response(self, flow) -> None:
        # A connection that becomes a WebSocket is written when it ends.
        if flow.response.status_code != 101:
            self.flow(flow)

    def error(self, flow) -> None:
        if flow.id not in self.sockets:
            self.flow(flow)

    def websocket_start(self, flow) -> None:
        self.sockets[flow.id] = flow

    def websocket_message(self, flow) -> None:
        # Long-lived ones would fill the memory. Only a message that was already passed on may be emptied.
        if len(flow.websocket.messages) > MAX_MESSAGES + 1:
            flow.websocket.messages[-2].content = b""

    def websocket_end(self, flow) -> None:
        self.sockets.pop(flow.id, None)
        self.flow(flow)

    # MARK: Connections without a readable request

    @staticmethod
    def host_of(data) -> str:
        address = data.context.server.address
        return data.context.client.sni or data.conn.sni or (address[0] if address else "")

    def tls_established_client(self, data) -> None:
        self.connections[data.conn.id] = {"host": self.host_of(data), "requests": 0}

    def tls_failed_client(self, data) -> None:
        self.write({"type": "refused", "by": "phone", "host": self.host_of(data), "error": str(data.conn.error)[:300]})

    def tls_failed_server(self, data) -> None:
        self.write({"type": "refused", "by": "proxy", "host": self.host_of(data), "error": str(data.conn.error)[:300]})

    def client_disconnected(self, client) -> None:
        seen = self.connections.pop(client.id, None)
        if seen and not seen["requests"]:
            self.write({"type": "silent", "host": seen["host"]})

    def tcp_message(self, flow) -> None:
        flow.metadata["vphone_size"] = flow.metadata.get("vphone_size", 0) + len(flow.messages[-1].content)
        if len(flow.messages) > 1:
            flow.messages[-2].content = b""

    def tcp_end(self, flow) -> None:
        self.other(flow)

    def tcp_error(self, flow) -> None:
        self.other(flow)

    def other(self, flow) -> None:
        address = flow.server_conn.address or ("", 0)
        host = flow.client_conn.sni or address[0]
        size = flow.metadata.get("vphone_size", 0)
        self.write({"type": "other", "host": host, "port": address[1], "size": size})

    def done(self) -> None:
        for flow in list(self.sockets.values()):
            self.flow(flow)
        self.sockets.clear()
        if self.stream is not None:
            self.write({"type": "end"})
            self.stream.close()
            self.stream = None


addons = [Recorder()]
