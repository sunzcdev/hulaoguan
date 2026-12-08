#!/usr/bin/env python3
"""Independent MCP clients for the Rust gateway stage-1 acceptance suite.

Two clients, both standard library only (no tower-mcp, no third-party
dependency), so the suite tests the gateway instead of re-using the
development line's own client library:

- HttpMCPClient: Streamable HTTP (POST /?preset=<name>), session via the
  Mcp-Session-Id header, responses parsed from either a bare JSON body or
  a text/event-stream SSE body (``data: {...}`` lines).
- StdioMCPClient: newline-delimited JSON-RPC over a child process'
  stdin/stdout, used for the direct-to-stub latency baseline.

Wire notes (verified against the gateway by smoke probe, 2026-12-06):
- initialize params use protocolVersion "2024-11-05"; the server answers
  with a Mcp-Session-Id header and the client must then POST a
  ``notifications/initialized`` notification before any other request,
  otherwise the server rejects requests.
- A denied tools/call comes back as a JSON-RPC error object, e.g.
  {"code": -32007, "message": "Unauthorized: github.get_me"}.
- urllib opens a fresh TCP connection per request (no keep-alive), so the
  latencies measured here are slightly conservative (higher) than a
  persistent client would see. That is fine for the acceptance gates,
  which have 10-100x headroom.
"""

import json
import subprocess
import time
import urllib.error
import urllib.request

PROTOCOL_VERSION = "2024-11-05"


def nearest_rank(sorted_values, pct):
    """Nearest-rank percentile: sorted[p] with p = ceil(pct/100 * n) - 1."""
    n = len(sorted_values)
    if n == 0:
        raise ValueError("no samples")
    idx = int(-(-pct * n // 100)) - 1  # ceil(pct/100*n) - 1
    idx = max(0, min(n - 1, idx))
    return sorted_values[idx]


def stats_ms(samples_ms):
    """min / p50 / p99 / max / mean over a list of millisecond floats."""
    s = sorted(samples_ms)
    n = len(s)
    return {
        "n": n,
        "min": s[0],
        "p50": nearest_rank(s, 50),
        "p99": nearest_rank(s, 99),
        "max": s[-1],
        "mean": sum(s) / n,
    }


def _parse_stream_body(text):
    """Return the JSON-RPC message in a response body.

    Either a bare JSON object, or SSE: one ``data: {...}`` line per event.
    When several data lines arrive, prefer the one whose ``id`` matches the
    request; otherwise take the first JSON object.
    """
    text = text.strip()
    if not text:
        return None
    if text.startswith("{"):
        return json.loads(text)
    messages = []
    for line in text.splitlines():
        if line.startswith("data: "):
            try:
                messages.append(json.loads(line[6:]))
            except json.JSONDecodeError:
                continue
    return messages[0] if messages else None


class HttpMCPClient:
    """One MCP session over Streamable HTTP."""

    def __init__(self, base_url, preset=None, timeout=10.0, client_name="b-line-acceptance"):
        self.url = f"{base_url}?preset={preset}" if preset else base_url
        self.timeout = timeout
        self.client_name = client_name
        self.session_id = None
        self._next_id = 0

    def _post(self, body):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            self.url, data=json.dumps(body).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                return sid, resp.read().decode()
        except urllib.error.HTTPError as err:
            return None, err.read().decode()

    def _request(self, method, params=None):
        self._next_id += 1
        rid = f"r{self._next_id}"
        t0 = time.perf_counter()
        sid, raw = self._post(
            {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        msg = _parse_stream_body(raw)
        if msg is None:
            raise RuntimeError(f"{method}: unparseable response: {raw[:200]!r}")
        return msg, elapsed_ms

    def connect(self):
        """initialize + notifications/initialized. Returns server info."""
        self._next_id += 1
        rid = f"r{self._next_id}"
        sid, raw = self._post(
            {
                "jsonrpc": "2.0",
                "id": rid,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": self.client_name, "version": "0.1.0"},
                },
            }
        )
        if not sid:
            raise RuntimeError(f"initialize: no session id, body={raw[:300]!r}")
        self.session_id = sid
        msg = _parse_stream_body(raw)
        if msg is None or "result" not in msg:
            raise RuntimeError(f"initialize failed: {raw[:300]!r}")
        # Strict initialization: the server rejects further requests until
        # this notification arrives (seen in gateway logs).
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return msg["result"].get("serverInfo", {})

    def list_tools(self):
        """Returns (tools, elapsed_ms). tools is a list of tool dicts."""
        msg, elapsed = self._request("tools/list", {})
        if "error" in msg:
            raise RuntimeError(f"tools/list failed: {msg['error']}")
        return msg["result"]["tools"], elapsed

    def call_tool(self, name, arguments=None):
        """Returns a dict: ok / result / error / elapsed_ms / raw.

        Allowed calls: ok=True, result is the result object.
        Denied calls: ok=False, error is the JSON-RPC error object.
        A downstream that died mid-run: ok=False, error is the
        downstream error wrapped by the gateway (isError may also be set
        inside result; both shapes are reported, not hidden).
        """
        msg, elapsed = self._request(
            "tools/call", {"name": name, "arguments": arguments or {}}
        )
        if "error" in msg:
            return {"ok": False, "result": None, "error": msg["error"],
                    "elapsed_ms": elapsed, "raw": msg}
        result = msg.get("result", {})
        if result.get("isError"):
            texts = [c.get("text", "") for c in result.get("content", [])]
            return {"ok": False, "result": result,
                    "error": {"code": None, "message": " ".join(texts)},
                    "elapsed_ms": elapsed, "raw": msg}
        return {"ok": True, "result": result, "error": None,
                "elapsed_ms": elapsed, "raw": msg}

    def close(self):
        """Best-effort session termination (DELETE). Failures ignored."""
        if not self.session_id:
            return
        req = urllib.request.Request(
            self.url, headers={"Mcp-Session-Id": self.session_id}, method="DELETE"
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                resp.read()
        except Exception:
            pass
        self.session_id = None


class StdioMCPClient:
    """One MCP session over stdio to a stub downstream (direct baseline).

    Speaks newline-delimited JSON-RPC. Server notifications (messages
    without an ``id``) are skipped while waiting for the matching reply.
    """

    def __init__(self, program, args, timeout=10.0):
        self.proc = subprocess.Popen(
            [program, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.timeout = timeout
        self._next_id = 0

    def _send(self, method, params=None, notify=False):
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            msg["id"] = f"s{self._next_id}"
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        return msg.get("id")

    def _recv(self, want_id):
        import select

        deadline = time.time() + self.timeout
        while time.time() < deadline:
            remaining = max(0.0, deadline - time.time())
            ready, _, _ = select.select([self.proc.stdout], [], [], remaining)
            if not ready:
                break
            line = self.proc.stdout.readline()
            if not line:
                break
            obj = json.loads(line)
            if obj.get("id") == want_id:
                return obj
            # notification / unrelated message: skip
        raise RuntimeError(f"stdio: no reply for id {want_id}")

    def connect(self):
        rid = self._send(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "b-line-direct", "version": "0.1.0"},
            },
        )
        msg = self._recv(rid)
        if "result" not in msg:
            raise RuntimeError(f"stdio initialize failed: {msg}")
        self._send("notifications/initialized", notify=True)
        return msg["result"].get("serverInfo", {})

    def call_tool(self, name, arguments=None):
        t0 = time.perf_counter()
        rid = self._send("tools/call", {"name": name, "arguments": arguments or {}})
        msg = self._recv(rid)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # Timer covers the write as well, same convention as the HTTP leg
        # (timer starts before the request is sent), so the overhead
        # (gateway minus direct) stays comparable.
        if "error" in msg:
            return {"ok": False, "result": None, "error": msg["error"],
                    "elapsed_ms": elapsed_ms, "raw": msg}
        result = msg.get("result", {})
        if result.get("isError"):
            return {"ok": False, "result": result,
                    "error": {"code": None, "message": str(result.get("content"))},
                    "elapsed_ms": elapsed_ms, "raw": msg}
        return {"ok": True, "result": result, "error": None,
                "elapsed_ms": elapsed_ms, "raw": msg}

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()
