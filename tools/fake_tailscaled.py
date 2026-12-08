#!/usr/bin/env python3
"""Fake tailscaled local API for stage-3 A-line self-test (NOT production).

Listens on a unix socket and answers GET /localapi/v0/whois?addr=<ip>
with a fixed node identity, mimicking the real tailscaled response
shape ({"Node": {"Name", "StableID"}, ...}). The gateway under test is
pointed at this socket with --tailscale-socket.

Why a fake: this machine has no local tailscaled (/var/run/tailscale/
does not exist), so the real whois path cannot answer here. One fake
identity per run (the gateway always connects from 127.0.0.1).

Options:
  --socket PATH       unix socket to listen on (required)
  --name NAME         Node.Name to return, e.g. gateway.tail123456.ts.net.
  --stable-id ID      Node.StableID to return
  --status CODE       HTTP status to return (default 200; 500 simulates
                      a whois failure, which must 401 fail-closed)
  --login-name NAME   if given, include UserProfile.LoginName (to prove
                      the gateway never uses LoginName for identity)
  --delay-ms N        sleep N ms before responding (3000 simulates a
                      whois timeout, which must 401 fail-closed)
  --hits-file PATH    append one line per request: "<ts> <addr>" (the
                      whois hit counter; two MCP requests inside the
                      60 s cache window must produce exactly 1 hit)

Usage:
  python3 tools/fake_tailscaled.py --socket /tmp/fake-tailscaled.sock \\
      --name gateway.tail123456.ts.net. --stable-id n0Ab1Cd2Ef3Gh4Ij5Kl6M
"""

import argparse
import json
import os
import signal
import socket
import sys
import threading
import time
import urllib.parse


def log(msg):
    print(f"[fake-tailscaled] {msg}", flush=True)


def handle(conn, args):
    try:
        conn.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        head = data.decode("utf-8", "replace")
        line = head.splitlines()[0] if head.splitlines() else ""
        parts = line.split(" ")
        path = parts[1] if len(parts) > 1 else "/"
        query = urllib.parse.urlparse(path).query
        addr = urllib.parse.parse_qs(query).get("addr", [""])[0]
        log(f"whois addr={addr}")
        if args.hits_file:
            with open(args.hits_file, "a") as f:
                f.write(f"{time.time():.3f} {addr}\n")
        if args.delay_ms:
            time.sleep(args.delay_ms / 1000.0)
        if args.status != 200:
            body = b"{}"
            resp = (
                f"HTTP/1.1 {args.status} Internal Server Error\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode() + body
            conn.sendall(resp)
            return
        node = {"Name": args.name, "StableID": args.stable_id}
        payload = {"Node": node}
        if args.login_name:
            payload["UserProfile"] = {"LoginName": args.login_name}
        body = json.dumps(payload).encode()
        resp = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode() + body
        conn.sendall(resp)
    except Exception as exc:  # noqa: BLE001 - fake server must not die
        log(f"handler error: {exc}")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--name", default="gateway.tail123456.ts.net.")
    ap.add_argument("--stable-id", default="n0Ab1Cd2Ef3Gh4Ij5Kl6M")
    ap.add_argument("--status", type=int, default=200)
    ap.add_argument("--login-name", default=None)
    ap.add_argument("--delay-ms", type=int, default=0)
    ap.add_argument("--hits-file", default=None)
    args = ap.parse_args()

    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket)
    srv.listen(16)
    srv.settimeout(0.5)
    log(
        f"listening on {args.socket} name={args.name} "
        f"stable_id={args.stable_id} status={args.status}"
    )

    stop = threading.Event()

    def _sig(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle, args=(conn, args), daemon=True).start()
    srv.close()
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    log("stopped")


if __name__ == "__main__":
    main()
