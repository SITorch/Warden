#!/usr/bin/env python3
"""Hardened stdlib-only reference plugin implementing `warden.plugin.v1`."""

import json
import os
import socket
import struct
import sys

PROTOCOL_VERSION = "warden.plugin.v1"
MAX_FRAME_BYTES = 256 * 1024
PLUGIN_ID = "python-echo"
PLUGIN_VERSION = "0.1.0"
DEFAULT_SOCKET = "/run/warden-plugins/python-echo.sock"
IO_TIMEOUT_SECS = 5.0


def verify_peer_uid(conn: socket.socket, expected_uid: int) -> bool:
    """Authenticate connecting peer via Linux SO_PEERCRED (WRD-P-11)."""
    if not hasattr(socket, "SO_PEERCRED"):
        return False
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid == expected_uid


def read_frame(conn: socket.socket) -> dict:
    header = b""
    while len(header) < 4:
        chunk = conn.recv(4 - len(header))
        if not chunk:
            raise EOFError("connection closed")
        header += chunk
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"invalid frame length: {length}")
    body = b""
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            raise EOFError("truncated frame body")
        body += chunk
    return json.loads(body.decode("utf-8"))


def write_frame(conn: socket.socket, msg: dict) -> None:
    payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    if not payload or len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large: {len(payload)}")
    conn.sendall(struct.pack(">I", len(payload)) + payload)


def handle_connection(conn: socket.socket, expected_uid: int) -> None:
    with conn:
        conn.settimeout(IO_TIMEOUT_SECS)
        if not verify_peer_uid(conn, expected_uid):
            return
        hello = read_frame(conn)
        if hello.get("type") != "hello" or hello.get("protocol_version") != PROTOCOL_VERSION:
            write_frame(conn, {"type": "error", "code": "bad_hello", "message": "unsupported protocol"})
            return
        write_frame(
            conn,
            {
                "type": "hello_ack",
                "protocol_version": PROTOCOL_VERSION,
                "plugin_id": hello["plugin_id"],
                "plugin_version": PLUGIN_VERSION,
                "requested_events": hello.get("subscribed_events", ["on_finding"]),
                "requested_capabilities": ["enrich_metadata"],
            },
        )
        while True:
            try:
                msg = read_frame(conn)
            except (EOFError, socket.timeout):
                return
            mtype = msg.get("type")
            if mtype == "ping":
                write_frame(conn, {"type": "pong", "seq": msg["seq"]})
            elif mtype == "event":
                event_id = msg["event_id"]
                write_frame(
                    conn,
                    {
                        "type": "response",
                        "event_id": event_id,
                        "ok": True,
                        "proposals": [
                            {
                                "action": "enrich_metadata",
                                "event_id": event_id,
                                "entries": {"triaged_by": PLUGIN_ID},
                            }
                        ],
                    },
                )
            else:
                write_frame(conn, {"type": "error", "code": "unknown_msg", "message": str(mtype)})


def main() -> None:
    sock_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SOCKET
    expected_uid = int(os.environ.get("WARDEN_HOST_UID", str(os.geteuid())))
    # Set umask before bind() to eliminate any bind()->chmod() race (WRD-P-11).
    os.umask(0o077)
    if os.path.exists(sock_path) and not os.path.islink(sock_path):
        os.unlink(sock_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    os.chmod(sock_path, 0o600)
    server.listen(4)
    print(f"listening on {sock_path}", flush=True)
    while True:
        conn, _ = server.accept()
        handle_connection(conn, expected_uid)


if __name__ == "__main__":
    main()
