#!/usr/bin/env python3
"""Live multi-language E2E smoke test for Python and Go `warden.plugin.v1` plugins."""

import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time

PROTOCOL = "warden.plugin.v1"


def send_frame(conn: socket.socket, msg: dict) -> None:
    raw = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    conn.sendall(struct.pack(">I", len(raw)) + raw)


def recv_frame(conn: socket.socket) -> dict:
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            raise EOFError("closed")
        hdr += chunk
    (n,) = struct.unpack(">I", hdr)
    body = b""
    while len(body) < n:
        chunk = conn.recv(n - len(body))
        if not chunk:
            raise EOFError("truncated")
        body += chunk
    return json.loads(body.decode("utf-8"))


def wait_for_socket(path: str, timeout: float = 3.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise TimeoutError(f"socket not created: {path}")


def test_plugin(name: str, cmd: list[str], sock_path: str, expect_emit_on_critical: bool) -> None:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_for_socket(sock_path)
        mode = os.stat(sock_path).st_mode & 0o777
        assert mode == 0o600, f"{name}: expected socket mode 0600, got {oct(mode)}"

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2.0)
            client.connect(sock_path)

            send_frame(
                client,
                {
                    "type": "hello",
                    "protocol_version": PROTOCOL,
                    "host_version": "0.1.0-test",
                    "plugin_id": name,
                    "subscribed_events": ["on_finding"],
                    "granted_capabilities": ["enrich_metadata", "emit_finding"],
                },
            )
            ack = recv_frame(client)
            assert ack["type"] == "hello_ack", f"{name}: bad ack {ack}"
            assert ack["protocol_version"] == PROTOCOL
            assert ack["plugin_id"] == name

            send_frame(client, {"type": "ping", "seq": 99})
            pong = recv_frame(client)
            assert pong == {"type": "pong", "seq": 99}, f"{name}: bad pong {pong}"

            send_frame(
                client,
                {
                    "type": "event",
                    "event_id": 7,
                    "kind": "on_finding",
                    "timestamp_unix_ms": 1796227200000,
                    "payload": {"severity": "critical", "summary": "rwx mmap detected"},
                },
            )
            resp = recv_frame(client)
            assert resp["type"] == "response" and resp["event_id"] == 7 and resp["ok"] is True
            actions = [p["action"] for p in resp["proposals"]]
            assert "enrich_metadata" in actions, f"{name}: missing enrich_metadata"
            if expect_emit_on_critical:
                assert "emit_finding" in actions, f"{name}: missing emit_finding"

            print(f"PASS {name}: socket=0600, ack=ok, ping=ok, proposals={actions}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def main() -> None:
    root = os.path.dirname(os.path.abspath(__file__))
    tmpdir = tempfile.mkdtemp(prefix="warden-multilang-")
    try:
        py_script = os.path.join(root, "python", "warden_echo_plugin.py")
        py_sock = os.path.join(tmpdir, "python.sock")
        test_plugin("python-echo", ["python3", py_script, py_sock], py_sock, False)

        go_src = os.path.join(root, "go", "main.go")
        go_bin = os.path.join(tmpdir, "go-triage")
        subprocess.check_call(["go", "build", "-o", go_bin, go_src])
        go_sock = os.path.join(tmpdir, "go.sock")
        test_plugin("go-triage", [go_bin, go_sock], go_sock, True)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
