import mmap, os, sys, time
secret, control, ready, go = sys.argv[1:5]
fd_s = os.open(secret, os.O_RDONLY)
fd_c = os.open(control, os.O_RDONLY)

def attempt(label, fd):
    try:
        m = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        m.close()
        print(f"{label}=ALLOWED", flush=True)
    except OSError as e:
        print(f"{label}=DENIED:{e.errno}", flush=True)

attempt("shadow_file_mmap_secret", fd_s)
attempt("shadow_file_mmap_control", fd_c)
open(ready, "w").write("ready\n")
while not os.path.exists(go):
    time.sleep(0.05)
attempt("armed_file_mmap_secret", fd_s)
attempt("armed_file_mmap_control", fd_c)
