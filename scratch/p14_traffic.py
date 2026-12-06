#!/usr/bin/env python3
"""One bounded loopback TCP transfer, for the W2K-31 volume-gate witness.

The volume hooks sit on tcp_sendmsg / tcp_cleanup_rbuf, so the only traffic that
proves a bump landed is a real socket pair. Loopback is inside the counter (the
coverage line says so), and nothing here opens a port on any interface.
"""
import socket
import threading
import time

MB = 1 << 20
TOTAL_MB = 20

server = socket.socket()
server.bind(("127.0.0.1", 0))
server.listen(1)
port = server.getsockname()[1]

received = 0


def serve():
    global received
    conn, _ = server.accept()
    while True:
        chunk = conn.recv(MB)
        if not chunk:
            break
        received += len(chunk)
    conn.close()


threading.Thread(target=serve, daemon=True).start()

client = socket.socket()
client.connect(("127.0.0.1", port))
payload = b"p" * (1 << 16)
sent = 0
for _ in range(TOTAL_MB * MB // len(payload)):
    client.sendall(payload)
    sent += len(payload)
client.close()
time.sleep(0.5)

print(f"traffic: sent={sent} received={received} over 127.0.0.1:{port}")
