import os, socket, subprocess, sys, threading, time
base, port_file, duration = sys.argv[1], sys.argv[2], float(sys.argv[3])
stop = threading.Event()
counts = {"exec": 0, "file": 0, "conn": 0, "errors": 0}

def server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(64)
    open(port_file, "w").write(str(s.getsockname()[1]))
    s.settimeout(0.5)
    while not stop.is_set():
        try:
            c, _ = s.accept()
            c.settimeout(0.2)
            try:
                c.recv(64)
                c.sendall(b"ok")
            finally:
                c.close()
        except socket.timeout:
            pass
        except OSError:
            break
    s.close()

th = threading.Thread(target=server, daemon=True)
th.start()
for _ in range(100):
    if os.path.exists(port_file) and os.path.getsize(port_file):
        break
    time.sleep(0.02)
port = int(open(port_file).read())
path_a = os.path.join(base, "file-a")
path_b = os.path.join(base, "file-b")
payload = b"w" * 4096
end = time.monotonic() + duration
next_exec = next_file = next_conn = 0.0
last_report = 0
while time.monotonic() < end:
    now = time.monotonic()
    try:
        if now >= next_exec:
            next_exec = now + 0.25
            subprocess.run(["/bin/bash", "-c", ":"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=3)
            counts["exec"] += 1
        if now >= next_file:
            next_file = now + 0.05
            with open(path_a, "wb") as f:
                f.write(payload)
            if counts["file"] % 20 == 0:
                os.replace(path_a, path_b)
                os.unlink(path_b)
            counts["file"] += 1
        if now >= next_conn:
            next_conn = now + 0.10
            c = socket.create_connection(("127.0.0.1", port), timeout=1)
            try:
                c.sendall(b"x" * 32)
                c.recv(8)
            finally:
                c.close()
            counts["conn"] += 1
    except Exception:
        counts["errors"] += 1
        time.sleep(0.02)
    if now - last_report >= 30:
        print(f"activity t={int(now)} exec={counts['exec']} file={counts['file']} "
              f"conn={counts['conn']} errors={counts['errors']}", flush=True)
        last_report = now
    time.sleep(0.005)
stop.set()
print(f"activity done exec={counts['exec']} file={counts['file']} conn={counts['conn']} "
      f"errors={counts['errors']}", flush=True)
