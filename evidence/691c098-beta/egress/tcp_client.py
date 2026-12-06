import os, socket, sys
print("CLIENT_CGROUP=" + open("/proc/self/cgroup").read().strip(), file=sys.stderr)
family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
try:
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect((sys.argv[1], int(sys.argv[2])))
    s.close()
    print("CONNECT_OK")
except OSError as e:
    print(f"CONNECT_ERR:{getattr(e, 'errno', 0)}:{e}")
