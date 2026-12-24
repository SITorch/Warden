
import errno
import json
import socket
import sys

op, target, port_s = sys.argv[1], sys.argv[2], sys.argv[3]
port = int(port_s)
try:
    cg = open("/proc/self/cgroup", "r", encoding="utf-8").read().strip()
except OSError:
    cg = "<unreadable>"

result = {"op": op, "target": target, "port": port, "cgroup": cg}
try:
    if op == "tcp4":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((target, port))
        s.close()
        result["ok"] = True
    elif op == "tcp6":
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((target, port))
        s.close()
        result["ok"] = True
    elif op == "udp4":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(b"warden-egress-matrix", (target, port))
        s.close()
        result["ok"] = True
    elif op == "udp6":
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(b"warden-egress-matrix", (target, port))
        s.close()
        result["ok"] = True
    else:
        result["ok"] = False
        result["error"] = "unknown op"
except OSError as exc:
    result["ok"] = False
    result["errno"] = exc.errno
    result["errno_name"] = errno.errorcode.get(exc.errno, str(exc.errno))
    result["error"] = str(exc)
except Exception as exc:
    result["ok"] = False
    result["error"] = repr(exc)
print(json.dumps(result))
