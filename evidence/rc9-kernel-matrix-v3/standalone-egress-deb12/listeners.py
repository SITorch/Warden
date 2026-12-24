
import json
import socket
import sys
import threading

specs_path, ready_path, error_path = sys.argv[1], sys.argv[2], sys.argv[3]

def serve_tcp(sock):
    while True:
        try:
            conn, _ = sock.accept()
            try:
                conn.close()
            except OSError:
                pass
        except OSError:
            return

def serve_udp(sock):
    while True:
        try:
            sock.recvfrom(65535)
        except OSError:
            return

socks = []
try:
    with open(specs_path, "r", encoding="utf-8") as fh:
        specs = json.load(fh)
    for spec in specs:
        family_name = spec["family"]
        kind = spec["kind"]
        addr = spec["addr"]
        port = int(spec["port"])
        family = socket.AF_INET6 if family_name == "6" else socket.AF_INET
        kind_opt = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
        sock = socket.socket(family, kind_opt)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        sock.bind((addr, port))
        if kind == "tcp":
            sock.listen(32)
        socks.append((kind, sock))
    with open(ready_path, "w", encoding="utf-8") as fh:
        fh.write("ready\n")
    for kind, sock in socks:
        target = serve_tcp if kind == "tcp" else serve_udp
        threading.Thread(target=target, args=(sock,), daemon=True).start()
    while True:
        threading.Event().wait(3600)
except Exception as exc:
    try:
        with open(error_path, "w", encoding="utf-8") as fh:
            fh.write(repr(exc) + "\n")
    except OSError:
        pass
    sys.exit(1)
