import socket, sys
print("CLIENT_CGROUP=" + open("/proc/self/cgroup").read().strip(), file=sys.stderr)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
    print("SEND_OK")
except OSError as e:
    print(f"SEND_ERR:{getattr(e, 'errno', 0)}:{e}")
