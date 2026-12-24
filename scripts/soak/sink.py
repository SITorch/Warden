#!/usr/bin/env python3
"""Local WardenCloud ingest sink for the soak driver (rc.2 onward).

Accepts every POST with 200 (the delivery code treats any 2xx as accepted),
counts requests/bytes, and writes a stats file the sampler can read. It is a
test double, not a WardenCloud endpoint: no finding is stored, validated or
forwarded. Counters survive a restart so a planned outage does not reset them.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()


def load_stats(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("stats is not an object")
    except (OSError, ValueError):
        return {}
    return data


def write_stats(path: str, stats: dict) -> None:
    tmp = f"{path}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(stats, fh, sort_keys=True)
            fh.flush()
        os.replace(tmp, path)
    except OSError as exc:  # pragma: no cover - disk full is reported by the log
        print(f"sink: cannot write stats: {exc}", file=sys.stderr, flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    stats: dict = {}
    stats_path: str = ""
    quiet: bool = True

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        if not self.quiet:
            super().log_message(fmt, *args)

    def _reply(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def do_POST(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > 8 * 1024 * 1024:
            with LOCK:
                self.stats["errors"] = self.stats.get("errors", 0) + 1
            self._reply(400, b'{"accepted":false}')
            return
        body = self.rfile.read(length)
        with LOCK:
            self.stats["requests"] = self.stats.get("requests", 0) + 1
            self.stats["accepted"] = self.stats.get("accepted", 0) + 1
            self.stats["bytes"] = self.stats.get("bytes", 0) + len(body)
            self.stats["last_request_at"] = int(time.time())
        self._reply(200, b'{"accepted":true}')

    def do_GET(self) -> None:  # noqa: N802
        with LOCK:
            snapshot = dict(self.stats)
        self._reply(200, json.dumps(snapshot, sort_keys=True).encode())

    def do_PUT(self) -> None:  # noqa: N802
        self._reply(405, b'{"error":"POST only"}')

    do_DELETE = do_PUT


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--stats", required=True)
    parser.add_argument("--log", default="/dev/null")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    stats = load_stats(args.stats)
    stats.setdefault("started_at", int(time.time()))
    stats.setdefault("sessions", 0)
    for key in ("requests", "accepted", "bytes", "errors"):
        stats.setdefault(key, 0)
    stats["sessions"] += 1

    Handler.stats = stats
    Handler.stats_path = args.stats
    Handler.quiet = not args.verbose
    write_stats(args.stats, stats)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    stop = threading.Event()

    def snapshot_loop() -> None:
        while not stop.wait(2.0):
            with LOCK:
                write_stats(args.stats, dict(stats))

    def on_signal(_signum: int, _frame: object) -> None:
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    log = open(args.log, "a", encoding="utf-8") if args.log != "/dev/null" else sys.stderr
    print(
        f"sink: listening on 127.0.0.1:{args.port} session={stats['sessions']} "
        f"requests={stats['requests']} accepted={stats['accepted']}",
        file=log,
        flush=True,
    )

    writer = threading.Thread(target=snapshot_loop, daemon=True)
    writer.start()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        with LOCK:
            write_stats(args.stats, dict(stats))
            final = dict(stats)
        print(
            f"sink: stopped accepted={final['accepted']} bytes={final['bytes']} "
            f"errors={final['errors']}",
            file=log,
            flush=True,
        )
        server.server_close()
        stop.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
