#!/usr/bin/env python3
"""Workaround bridge: stock roat app (raw TCP host:port) <-> roat-cf Worker (HTTPS).

Run:  python3 ~/Projects/roat-cf/local-bridge.py
Then in the app add node:  127.0.0.1:4001

Listens loopback-only. Speaks the relay wire protocol (4-byte BE length +
JSON frame, both ways) and forwards each JSON body as POST /relay to the
Worker, framing its JSON response back. Mailbox signatures are verified by
the Worker, untouched by this bridge.

Configuration: worker URL from $ROAT_CF_WORKER or the first CLI arg
(default: the deployed roat-cf /relay URL); port from $ROAT_CF_PORT or the
second CLI arg (default: 4001).
"""
import concurrent.futures
import json
import os
import socketserver
import sys
import urllib.error
import urllib.request

DEFAULT_WORKER = "https://roat-cf.vedantpakwane90.workers.dev/relay"
WORKER = os.environ.get("ROAT_CF_WORKER") or (sys.argv[1] if len(sys.argv) > 1 else DEFAULT_WORKER)
PORT = int(os.environ.get("ROAT_CF_PORT") or (sys.argv[2] if len(sys.argv) > 2 else 4001))
MAX_FRAME = 2 * 1024 * 1024
MAX_WORKERS = 32


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(30)
        while True:
            hdr = read_exact(self.connection, 4)
            if hdr is None:
                return
            length = int.from_bytes(hdr, "big")
            if length > MAX_FRAME:
                return
            body = read_exact(self.connection, length)
            if body is None:
                return
            try:
                req = urllib.request.Request(
                    WORKER,
                    data=body,
                    # urllib's default UA gets CF-edge error 1010 before the Worker.
                    headers={"content-type": "application/json", "user-agent": "roat-cf-local-bridge/1.0"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    out = resp.read(MAX_FRAME + 1)
                if len(out) > MAX_FRAME:
                    print("bridge: worker response exceeds MAX_FRAME, truncating", file=sys.stderr, flush=True)
                    out = json.dumps({"kind": "err", "error": "bridge error"}).encode()
            except urllib.error.HTTPError as e:
                out = e.read(MAX_FRAME + 1)
                if len(out) > MAX_FRAME:
                    print("bridge: worker error response exceeds MAX_FRAME", file=sys.stderr, flush=True)
                    out = json.dumps({"kind": "err", "error": "bridge error"}).encode()
            except Exception as e:  # URLError etc: answer in relay protocol, don't drop
                print(f"bridge error: {e}", file=sys.stderr, flush=True)
                out = json.dumps({"kind": "err", "error": "bridge error"}).encode()
            self.connection.sendall(len(out).to_bytes(4, "big") + out)


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    # Bounded worker pool (<= MAX_WORKERS handlers at once) instead of one
    # fresh thread per connection; the accept loop hands each request to
    # the pool via process_request_thread.
    _executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS)

    def process_request_thread(self, request, client_address):
        def run():
            try:
                self.finish_request(request, client_address)
            except Exception as e:
                print(f"bridge error: {e}", file=sys.stderr, flush=True)
                self.shutdown_request(request)

        try:
            self._executor.submit(run).result()
        except Exception:
            pass


if __name__ == "__main__":
    with Server(("127.0.0.1", PORT), Handler) as srv:
        print(f"roat-cf bridge on 127.0.0.1:{PORT} -> {WORKER} (Ctrl-C to stop)", flush=True)
        srv.serve_forever()
