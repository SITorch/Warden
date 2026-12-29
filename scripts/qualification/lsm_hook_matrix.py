#!/usr/bin/env python3
"""WARDEN-PRQ-01 - live thirty-hook BPF-LSM armed matrix (rc.14).

Runs inside a disposable guest as root against the rc.14 candidate `warden`
artifact and exercises the 30 BPF-LSM programs in the embedded object:

  Base guards (7): file_open, mmap_file, inode_unlink, inode_rename,
    inode_setattr (dual ABI), file_permission, file_mprotect
  Critical additive (22): inode_getattr, inode_rmdir, inode_link,
    bprm_check_security, bprm_committing_creds, task_alloc, task_prctl,
    ptrace_access_check, ptrace_traceme, bpf_map, task_kill, bpf (dual ABI),
    sb_mount, move_mount, sb_umount, sb_pivotroot, inode_setxattr (dual ABI),
    inode_removexattr (dual ABI), file_ioctl, socket_create,
    socket_sendmsg, netlink_send
  Optional (1): file_receive

Guarded-file hooks are run through the full shadow -> armed -> disarm cycle:
  * shadow (arm=false): unauthorised operation allowed, medium
    `endpoint:access_denied` finding with `reason=guarded_access_shadow`,
    correct `hook`/`guarded_ino`/`intent`, `denied=false`;
  * SIGHUP arm=true: same operation returns EPERM with inode/file state
    unchanged and a HIGH finding `reason=guarded_access_denied`, `denied=true`;
  * authorised uid 65534 allowed and an unrelated control allowed while armed;
  * SIGHUP arm=false: operation allowed again with a fresh shadow finding.

Taint and process hooks are exercised behaviourally (no access event is
emitted for them): unsafe-exec tainting (`bprm_check_security` /
`bprm_committing_creds`) plus fork propagation (`task_alloc`) denies guarded
`authorized_exe` access; a clean exec clears taint; `task_prctl` taints and
denies protected tgids; `ptrace_access_check`, `ptrace_traceme` and `task_kill`
deny protected targets while armed and allow unprotected controls; `bpf_map`
denies foreign writes to Warden-owned maps even in shadow (with BPFLOAD event
`bpf_cmd=2`); `bpf` gates `BPF_MAP_FREEZE` and lifecycle commands (BPFLOAD
events, shadow allow, armed EPERM).  Mount guards (`sb_mount`, `move_mount`,
`sb_umount`, `sb_pivotroot`) deny root even with `allow_root=true`, emit the
`mount` access finding, and allow unguarded mount targets.

`socket_create`, `socket_sendmsg` and `netlink_send` are verified attached and
`lsm.socket_create` is allowed when host containment is not armed.  Arming `CFG_CONTAINMENT_ARM` requires the signed containment control
path, which this local harness does not possess; that branch is printed as
`NOT_RUN` (never PASS) and recorded in summary.txt.

Findings come from the bridge JSON envelope delivered to a local 127.0.0.1 HTTP
sink, because the redacted journal carries severity/type only.  The shipped
`warden` binary is executed unmodified; no BPF object is loaded by this script.

Exit codes: 0 all executed checks PASS, 2 a precondition/optional hook was
BLOCKED by the environment, 1 FAIL.  A BLOCKED row is never a PASS.

SAFETY: run only inside a disposable isolated VM with console recovery; mount
and pivot_root probes run in private mount namespaces and throwaway /tmp or
/dev/shm directories, and file/permission/pid probes stay inside throwaway
paths/processes.
"""

from __future__ import annotations

import array
import ctypes
import errno
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EXPECTED_SHA = "25208d210e6592b3ea354b6eb3320e4da82c91767e41cc81185b9ac660dee4a1"
AUTHORIZED_UID = 65534
UNPROTECTED_UID = 12345

BASE_PROGRAMS = (
    ("warden_guard_file_open", "file_open"),
    ("warden_guard_mmap_file", "mmap_file"),
    ("warden_guard_inode_unlink", "inode_unlink"),
    ("warden_guard_inode_rename", "inode_rename"),
    ("warden_guard_inode_setattr", "inode_setattr"),
    ("warden_guard_file_permission", "file_permission"),
    ("warden_guard_file_mprotect", "file_mprotect"),
)
ADDITIVE_PROGRAMS = (
    ("warden_guard_inode_getattr", "inode_getattr"),
    ("warden_guard_inode_rmdir", "inode_rmdir"),
    ("warden_guard_inode_link", "inode_link"),
    ("warden_guard_bprm_check", "bprm_check_security"),
    ("warden_guard_bprm_commit", "bprm_committing_creds"),
    ("warden_guard_task_alloc", "task_alloc"),
    ("warden_guard_task_prctl", "task_prctl"),
    ("warden_guard_ptrace_access", "ptrace_access_check"),
    ("warden_guard_ptrace_traceme", "ptrace_traceme"),
    ("warden_guard_bpf_map", "bpf_map"),
    ("warden_guard_task_kill", "task_kill"),
    ("warden_guard_bpf", "bpf"),
    ("warden_guard_sb_mount", "sb_mount"),
    ("warden_guard_move_mount", "move_mount"),
    ("warden_guard_sb_umount", "sb_umount"),
    ("warden_guard_sb_pivotroot", "sb_pivotroot"),
    ("warden_guard_inode_setxattr", "inode_setxattr"),
    ("warden_guard_inode_removexattr", "inode_removexattr"),
    ("warden_guard_file_ioctl", "file_ioctl"),
    ("warden_guard_socket_create", "socket_create"),
    ("warden_guard_socket_sendmsg", "socket_sendmsg"),
    ("warden_guard_netlink_send", "netlink_send"),
)
OPTIONAL_PROGRAMS = (
    ("warden_on_file_receive", "file_receive"),
)

DIRECT_HOOKS = (
    "file_open",
    "mmap_file",
    "inode_unlink",
    "inode_rename",
    "inode_link",
    "inode_setattr",
    "file_permission",
    "file_mprotect",
    "inode_rmdir",
    "inode_setxattr",
    "inode_removexattr",
    "file_ioctl",
    "inode_getattr",
    "file_receive",
)

# Kernel hook name -> userspace AccessHook string serialized in finding.detail.hook.
WIRE_HOOK = {
    "file_open": "open",
    "mmap_file": "mmap",
    "inode_unlink": "unlink",
    "inode_rmdir": "unlink",
    "inode_rename": "rename",
    "inode_link": "rename",
    "inode_setattr": "setattr",
    "inode_setxattr": "setattr",
    "inode_removexattr": "setattr",
    "file_ioctl": "setattr",
    "file_permission": "permission",
    "file_mprotect": "mprotect",
    "inode_getattr": "getattr",
    "file_receive": "open",
    "sb_mount": "mount",
    "move_mount": "mount",
    "sb_umount": "mount",
    "sb_pivotroot": "mount",
}

PROT_NONE = 0
PROT_READ = 1
PROT_WRITE = 2
PROT_EXEC = 4
MAP_SHARED = 1
MAP_PRIVATE = 2
MAP_ANONYMOUS = 0x20
MAP_FAILED = ctypes.c_void_p(-1).value

MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
OPEN_TREE_CLONE = 1
OPEN_TREE_CLOEXEC = 0o2000000
AT_FDCWD = -100
MOVE_MOUNT_F_EMPTY_PATH = 4
SYS_OPEN_TREE = 428
SYS_MOVE_MOUNT = 429
SYS_PIVOT_ROOT = 155

BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_GET_FD_BY_ID = 14
BPF_MAP_FREEZE = 22
BPF_LINK_UPDATE = 29
BPF_LINK_DETACH = 34
BPF_MAP_TYPE_ARRAY = 2
PR_SET_NO_NEW_PRIVS = 38
PR_SET_MM = 35
PR_SET_MM_EXE_FILE = 13
PTRACE_TRACEME = 0
PTRACE_ATTACH = 16
PTRACE_DETACH = 17

MINIMAL_CHILD = r'''
import json
import os
import sys
import time

def main():
    mode = sys.argv[1]
    if mode == "sleep_stdin":
        sys.stdin.buffer.read()
        return
    if mode == "sleep":
        time.sleep(float(sys.argv[2]))
        return
    print(json.dumps({"ok": True, "uid": os.getuid()}), flush=True)

main()
'''

# Interactive PTRACE_TRACEME probe: it waits until the parent has sent a
# SIGHUP reload (so a protected child is in `protected_pids`) before calling
# ptrace(PTRACE_TRACEME).
TRACEME_PROBE = r'''
import ctypes
import json
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long

print("READY", flush=True)
if not sys.stdin.readline():
    raise SystemExit(0)
ctypes.set_errno(0)
rc = libc.ptrace(0, 0, None, None)
err = ctypes.get_errno() if rc != 0 else 0
print(json.dumps({"uid": os.getuid(), "ok": rc == 0, "errno": err}), flush=True)
'''

# Probe executed as uid 65534 (or root) for guarded-file operations.
CHILD_PROBE = r'''
import array
import ctypes
import json
import os
import socket
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
libc.ioctl.restype = ctypes.c_int
libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.umount2.restype = ctypes.c_int
MAP_FAILED = ctypes.c_void_p(-1).value
PROT_READ = 1
PROT_WRITE = 2
MAP_PRIVATE = 2
FS_IOC_SETFLAGS = 0x40086602
MS_BIND = 4096

def raise_errno():
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err))

def main():
    op = sys.argv[1]
    uid = os.getuid()
    try:
        if op == "open_rw":
            path = sys.argv[2]
            fd = os.open(path, os.O_RDWR)
            try:
                data = os.pread(fd, 4, 0)
                if len(data) != 4:
                    raise OSError("short read")
                os.pwrite(fd, data[:1], 0)
            finally:
                os.close(fd)
        elif op == "open_ro":
            fd = os.open(sys.argv[2], os.O_RDONLY)
            os.close(fd)
        elif op == "mmap":
            path = sys.argv[2]
            fd = os.open(path, os.O_RDONLY)
            try:
                ctypes.set_errno(0)
                ptr = libc.mmap(None, 4096, PROT_READ, MAP_PRIVATE, fd, 0)
                if ptr == MAP_FAILED:
                    raise_errno()
                if libc.munmap(ptr, 4096) != 0:
                    raise_errno()
            finally:
                os.close(fd)
        elif op == "mprotect":
            path = sys.argv[2]
            fd = os.open(path, os.O_RDONLY)
            try:
                ctypes.set_errno(0)
                ptr = libc.mmap(None, 4096, PROT_READ, MAP_PRIVATE, fd, 0)
                if ptr == MAP_FAILED:
                    raise_errno()
                ctypes.set_errno(0)
                if libc.mprotect(ptr, 4096, PROT_READ | PROT_WRITE) != 0:
                    raise_errno()
                if libc.munmap(ptr, 4096) != 0:
                    raise_errno()
            finally:
                os.close(fd)
        elif op == "unlink":
            os.unlink(sys.argv[2])
        elif op == "rename":
            os.rename(sys.argv[2], sys.argv[3])
        elif op == "link":
            os.link(sys.argv[2], sys.argv[3])
        elif op == "link_unlink":
            os.link(sys.argv[2], sys.argv[3])
            os.unlink(sys.argv[3])
        elif op == "setattr":
            path = sys.argv[2]
            os.chmod(path, 0o640)
            os.truncate(path, 4)
        elif op == "rmdir":
            os.rmdir(sys.argv[2])
        elif op == "setxattr":
            name = (sys.argv[3] if len(sys.argv) > 3 else "user.warden_auth").encode()
            os.setxattr(sys.argv[2], name, b"1")
        elif op == "removexattr":
            name = (sys.argv[3] if len(sys.argv) > 3 else "user.warden_auth").encode()
            os.removexattr(sys.argv[2], name)
        elif op == "getxattr":
            name = (sys.argv[3] if len(sys.argv) > 3 else "user.warden_auth").encode()
            value = os.getxattr(sys.argv[2], name)
            print(json.dumps({"uid": uid, "ok": True, "value_hex": value.hex()}))
            return
        elif op == "mount_bind":
            ctypes.set_errno(0)
            if libc.mount(sys.argv[2].encode(), sys.argv[3].encode(), None,
                          MS_BIND, None) != 0:
                raise_errno()
        elif op == "umount":
            ctypes.set_errno(0)
            if libc.umount2(sys.argv[2].encode(), 0) != 0:
                raise_errno()
        elif op == "ioctl":
            path = sys.argv[2]
            fd = os.open(path, os.O_RDONLY)
            try:
                flags = ctypes.c_long(0)
                ctypes.set_errno(0)
                if libc.ioctl(fd, FS_IOC_SETFLAGS, ctypes.byref(flags)) != 0:
                    raise_errno()
            finally:
                os.close(fd)
        elif op == "stat":
            st = os.stat(sys.argv[2])
            if st.st_ino == 0:
                raise OSError("bad stat")
        elif op == "stat_state":
            st = os.stat(sys.argv[2])
            print(json.dumps({
                "uid": uid,
                "ok": True,
                "ino": st.st_ino,
                "mode": st.st_mode & 0o777,
                "size": st.st_size,
            }))
            return
        elif op == "read_hex":
            fd = os.open(sys.argv[2], os.O_RDONLY)
            try:
                data = os.pread(fd, 256, 0)
            finally:
                os.close(fd)
            print(json.dumps({"uid": uid, "ok": True, "hex": data.hex()}))
            return
        elif op == "fd_rw":
            path = sys.argv[2]
            fd = os.open(path, os.O_RDWR)
            try:
                data = os.pread(fd, 4, 0)
                if len(data) != 4:
                    raise OSError("short read")
                os.pwrite(fd, data[:1], 0)
            finally:
                os.close(fd)
        elif op == "recv_fd":
            fd = int(sys.argv[2])
            s = socket.socket(fileno=fd)
            fds = array.array("i")
            msg, anc, flags, addr = s.recvmsg(16, socket.CMSG_SPACE(struct.calcsize("i")))
            for level, ctype, cdata in anc:
                if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                    fds.frombytes(cdata[:len(cdata) - (len(cdata) % fds.itemsize)])
            if not fds:
                # Linux reports an LSM denial of SCM_RIGHTS by dropping the fd
                # and setting MSG_CTRUNC (scm_detach_fds returns void); keep the
                # raw recvmsg outcome instead of inventing an errno here.
                print(json.dumps({
                    "uid": uid,
                    "ok": False,
                    "delivered": False,
                    "msg_flags": flags,
                    "anc_len": len(anc),
                    "msg_len": len(msg),
                    "error": "no_fd_received",
                }))
                return
            os.close(fds[0])
        elif op == "traceme":
            ctypes.set_errno(0)
            if libc.ptrace(0, 0, 0, 0) != 0:
                raise_errno()
        elif op == "prctl_mm":
            libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                                   ctypes.c_ulong, ctypes.c_ulong]
            out = ctypes.c_uint(0)
            ctypes.set_errno(0)
            if libc.prctl(35, 15, ctypes.addressof(out), 0, 0) != 0:
                raise_errno()
        else:
            print(json.dumps({"uid": uid, "ok": False, "error": "unknown op"}))
            return
        print(json.dumps({"uid": uid, "ok": True}))
    except OSError as exc:
        print(json.dumps({
            "uid": uid,
            "ok": False,
            "errno": exc.errno,
            "error": str(exc) or exc.__class__.__name__,
        }))
    except Exception as exc:
        print(json.dumps({"uid": uid, "ok": False, "error": repr(exc)}))

main()
'''

# Unsafe exec (PR_SET_NO_NEW_PRIVS) then direct open and forked-child open.
TAINT_UNSAFE_PROBE = r'''
import ctypes
import json
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                       ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int


def open_result(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)
        return {"ok": True}
    except OSError as exc:
        return {"ok": False, "errno": exc.errno}


def main():
    path = sys.argv[1]
    if len(sys.argv) > 2 and sys.argv[2] == "inner":
        direct = open_result(path)
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            res = open_result(path)
            os.write(w, json.dumps(res).encode())
            os._exit(0)
        os.close(w)
        data = b""
        while True:
            chunk = os.read(r, 4096)
            if not chunk:
                break
            data += chunk
        os.close(r)
        os.waitpid(pid, 0)
        child = json.loads(data.decode()) if data else {"ok": False, "error": "no child result"}
        print(json.dumps({"uid": os.getuid(), "direct": direct, "child": child}))
        return
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        print(json.dumps({"ok": False, "errno": err}))
        return
    os.execv(sys.executable, [sys.executable, sys.argv[0], path, "inner"])


main()
'''

# task_prctl PR_SET_MM taint/deny probe.  The candidate object matches its own
# PR_SET_MM_EXE_FILE constant 15 (kernel UAPI PR_SET_MM_MAP_SIZE) or kernel
# PR_SET_MM_MAP 14; passing 15 with a writable u32 pointer hits the LSM hook
# first (security_task_prctl runs before prctl_set_mm) and returns 0 on kernels
# with CONFIG_CHECKPOINT_RESTORE.  This avoids replace_mm_exe_file()'s EBUSY on
# a still-mapped executable while still proving taint and protected-tgid
# denial.  `mode=open` opens immediately; `mode=exec_open` performs a clean exec
# first so bprm_committing_creds clears the taint.
TAINT_PRCTL_PROBE = r'''
import ctypes
import json
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                       ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int

PR_SET_MM = 35
PR_SET_MM_SUBCMD = 15


def call_prctl():
    out = ctypes.c_uint(0)
    ctypes.set_errno(0)
    rc = libc.prctl(PR_SET_MM, PR_SET_MM_SUBCMD, ctypes.addressof(out), 0, 0)
    err = ctypes.get_errno() if rc != 0 else 0
    return {
        "prctl_rc": rc,
        "prctl_errno": err,
        "prctl_denied": rc != 0 and err == 1,
        "subcmd": PR_SET_MM_SUBCMD,
    }


def open_result(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)
        return {"ok": True}
    except OSError as exc:
        return {"ok": False, "errno": exc.errno}


def main():
    path = sys.argv[1]
    mode = sys.argv[2]
    if mode == "inner":
        # Forward the outer PR_SET_MM result across execv instead of printing
        # placeholder prctl fields or re-calling prctl after the clean exec.
        outer = {}
        raw = os.environ.get("WARDEN_PRCTL_RESULT")
        if raw:
            try:
                outer = json.loads(raw)
            except ValueError:
                outer = {}
        print(json.dumps({
            "uid": os.getuid(),
            "prctl_ok": True,
            "prctl_rc": outer.get("prctl_rc"),
            "prctl_errno": outer.get("prctl_errno"),
            "prctl_denied": outer.get("prctl_denied"),
            "subcmd": outer.get("subcmd"),
            "open": open_result(path),
        }))
        return
    if mode == "protected_wait":
        print("READY", flush=True)
        if not sys.stdin.readline():
            return
        res = call_prctl()
        res["uid"] = os.getuid()
        print(json.dumps(res), flush=True)
        return
    if mode == "prctl_only":
        res = call_prctl()
        res["uid"] = os.getuid()
        print(json.dumps(res))
        return
    res = call_prctl()
    if res["prctl_denied"]:
        res["uid"] = os.getuid()
        print(json.dumps(res))
        return
    if mode == "open":
        res["uid"] = os.getuid()
        res["open"] = open_result(path)
        print(json.dumps(res))
        return
    if mode == "exec_open":
        os.environ["WARDEN_PRCTL_RESULT"] = json.dumps(res)
        os.execv(sys.executable, [sys.executable, sys.argv[0], path, "inner"])
        return
    res["uid"] = os.getuid()
    res["error"] = "unknown mode"
    print(json.dumps(res))


main()
'''

# Private-mount-namespace pivot_root helper.  It pre-mounts a throwaway tmpfs
# during the shadow phase, waits for a "pivot" command, then calls pivot_root.
PIVOT_HELPER = r'''
import ctypes
import json
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
libc.pivot_root.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
libc.pivot_root.restype = ctypes.c_int
CLONE_NEWNS = 0x00020000

def errno_or_zero(rc):
    return 0 if rc == 0 else ctypes.get_errno()

def main():
    if libc.unshare(CLONE_NEWNS) != 0:
        print("READY " + json.dumps({"prep_ok": False, "errno": ctypes.get_errno()}), flush=True)
        return
    if libc.mount(None, b"/", None, 16384 | (1 << 18), None) != 0:
        print("READY " + json.dumps({"prep_ok": False, "errno": ctypes.get_errno()}), flush=True)
        return
    old = b"/dev/shm/warden-rc8-pivot/old"
    try:
        os.makedirs(old, mode=0o755, exist_ok=True)
    except OSError as exc:
        print("READY " + json.dumps({"prep_ok": False, "errno": exc.errno}), flush=True)
        return
    ctypes.set_errno(0)
    if libc.mount(b"tmpfs", old, b"tmpfs", 0, None) != 0:
        print("READY " + json.dumps({"prep_ok": False, "errno": ctypes.get_errno()}), flush=True)
        return
    print("READY " + json.dumps({"prep_ok": True}), flush=True)
    line = sys.stdin.readline().strip()
    if line != "pivot":
        return
    ctypes.set_errno(0)
    rc = libc.pivot_root(b"/dev/shm", old)
    print("PIVOT " + json.dumps({"ok": rc == 0, "errno": errno_or_zero(rc)}), flush=True)
    sys.stdin.readline()

main()
'''

class Sink:
    """Local loopback HTTP sink capturing bridge finding envelopes."""

    def __init__(self) -> None:
        self.findings: list[dict] = []
        self.lock = threading.Lock()
        sink = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length)
                try:
                    obj = json.loads(body)
                except Exception:
                    obj = {"_unparsed": body.decode("utf-8", "replace")}
                with sink.lock:
                    if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
                        for item in obj["findings"]:
                            if isinstance(item, dict):
                                sink.findings.append(item)
                    elif isinstance(obj, dict) and "event_type" in obj:
                        sink.findings.append(obj)
                    else:
                        sink.findings.append({"_unexpected": obj})
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def mark(self) -> int:
        with self.lock:
            return len(self.findings)

    def wait_matching(self, start: int, predicate, timeout: float = 12.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                for item in self.findings[start:]:
                    if predicate(item):
                        return item
            time.sleep(0.05)
        return None

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_long,
]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.umount2.restype = ctypes.c_int
libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long


def libc_mmap_fd(fd: int) -> int:
    ctypes.set_errno(0)
    ptr = libc.mmap(None, 4096, PROT_READ, MAP_PRIVATE, fd, 0)
    if ptr == MAP_FAILED:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(ptr)


def libc_mmap_read(path: str) -> int:
    fd = os.open(path, os.O_RDONLY)
    try:
        return libc_mmap_fd(fd)
    finally:
        os.close(fd)


def libc_mprotect(ptr: int, prot: int) -> None:
    ctypes.set_errno(0)
    if libc.mprotect(ctypes.c_void_p(ptr), 4096, prot) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def libc_munmap(ptr: int) -> None:
    ctypes.set_errno(0)
    if libc.munmap(ctypes.c_void_p(ptr), 4096) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def syscall3(nr: int, a1: int, a2: int, a3: int) -> int:
    ctypes.set_errno(0)
    rc = libc.syscall(ctypes.c_long(nr), ctypes.c_long(a1), ctypes.c_long(a2), ctypes.c_long(a3))
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(rc)


def syscall5(nr: int, a1: int, a2: int, a3: int, a4: int, a5: int) -> int:
    ctypes.set_errno(0)
    rc = libc.syscall(
        ctypes.c_long(nr),
        ctypes.c_long(a1),
        ctypes.c_long(a2),
        ctypes.c_long(a3),
        ctypes.c_long(a4),
        ctypes.c_long(a5),
    )
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(rc)


def sys_open_tree(path: Path, flags: int = OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC) -> int:
    ctypes.set_errno(0)
    rc = libc.syscall(
        ctypes.c_long(SYS_OPEN_TREE),
        ctypes.c_long(AT_FDCWD),
        ctypes.c_char_p(str(path).encode()),
        ctypes.c_long(flags),
    )
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(rc)


def sys_move_mount(tree_fd: int, target: Path) -> None:
    ctypes.set_errno(0)
    rc = libc.syscall(
        ctypes.c_long(SYS_MOVE_MOUNT),
        ctypes.c_long(tree_fd),
        ctypes.c_char_p(b""),
        ctypes.c_long(AT_FDCWD),
        ctypes.c_char_p(str(target).encode()),
        ctypes.c_long(MOVE_MOUNT_F_EMPTY_PATH),
    )
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def mount_bind(src: Path, dst: Path) -> None:
    ctypes.set_errno(0)
    if libc.mount(str(src).encode(), str(dst).encode(), None, MS_BIND, None) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def mount_tmpfs(dst: Path) -> None:
    ctypes.set_errno(0)
    if libc.mount(b"tmpfs", str(dst).encode(), b"tmpfs", 0, None) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def umount2(path: Path, flags: int = 0) -> None:
    ctypes.set_errno(0)
    if libc.umount2(str(path).encode(), flags) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def is_mounted(path: Path) -> bool:
    try:
        text = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    target = str(path)
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 4 and fields[4] == target:
            return True
    return False


MSG_CTRUNC = getattr(socket, "MSG_CTRUNC", 0x8)


class ScmFdNotDelivered(OSError):
    """recvmsg succeeded but delivered no descriptor (e.g. LSM denied SCM_RIGHTS)."""

    def __init__(self, detail: dict) -> None:
        self.detail = detail
        self.msg_flags = int(detail.get("msg_flags") or 0)
        super().__init__(
            "SCM_RIGHTS fd not delivered "
            f"(msg_flags=0x{self.msg_flags:x}, anc_len={detail.get('anc_len')}, "
            f"child={json.dumps(detail, sort_keys=True)})"
        )


def attempt(fn):
    """Run fn and return (ok, errno, value_or_exception)."""
    try:
        return True, None, fn()
    except OSError as exc:
        return False, exc.errno, exc


def is_eperm(result) -> bool:
    ok, err, _ = result
    return (not ok) and err == errno.EPERM


def is_success(result) -> bool:
    return bool(result[0])


def is_rmdir_allowed(result) -> bool:
    ok, err, _ = result
    return ok or err in (errno.ENOTEMPTY, errno.EEXIST, errno.ENOTDIR)


def is_removexattr_allowed(result) -> bool:
    ok, err, _ = result
    return ok or err == errno.ENODATA


def is_non_guard_error(result) -> bool:
    ok, err, _ = result
    return ok or err != errno.EPERM


def severity_matches(actual: str | None, expected: str) -> bool:
    if actual == expected:
        return True
    # KillChainCorrelator::correlate_and_enrich (src/threat_intel.rs) raises a
    # finding to Critical once cumulative tactics classify a kill chain.  That
    # documented upward escalation is legitimate; a downgrade never is.
    return expected in ("medium", "high") and actual == "critical"


def finding_matches(
    item: dict,
    *,
    hook: str,
    ino: int,
    denied: bool,
    intent_token: str,
    severity: str,
    authorized_uid: int = AUTHORIZED_UID,
    actor_uid: int = 0,
    reason: str | None = None,
) -> bool:
    if item.get("event_type") != "endpoint:access_denied":
        return False
    if not severity_matches(item.get("severity"), severity):
        return False
    detail = item.get("detail") or {}
    if detail.get("hook") != hook:
        return False
    if detail.get("denied") is not denied:
        return False
    expected_reason = reason or (
        "guarded_access_denied" if denied else "guarded_access_shadow"
    )
    if detail.get("reason") != expected_reason:
        return False
    if detail.get("guarded_ino") != ino:
        return False
    if detail.get("actor_uid") != actor_uid:
        return False
    if detail.get("authorized_uid") != authorized_uid:
        return False
    intent = str(detail.get("intent", ""))
    tokens = [t for t in intent.split("|") if t]
    if intent_token not in tokens:
        return False
    return True


def file_tamper_supersedes(item: dict, *, hook: str, ino: int) -> bool:
    """A non-denied guarded access can be replaced by the ransomware FileTamper.

    judge_access() in src/detect.rs returns `endpoint:file_tamper`
    (`reason=abnormal_truncate_burst`, hook/guarded_ino of the guarded ACCESS
    event, canary_hit=false) instead of `endpoint:access_denied` once the same
    actor's synthetic/real truncate burst crosses the documented threshold.
    Only accept that exact supersession for non-denied phases; denials
    (`a.denied == true`) are never suppressed and must remain access_denied.
    """
    if item.get("event_type") != "endpoint:file_tamper":
        return False
    if item.get("severity") not in ("high", "critical"):
        return False
    detail = item.get("detail") or {}
    if detail.get("reason") != "abnormal_truncate_burst":
        return False
    if detail.get("hook") != hook or detail.get("guarded_ino") != ino:
        return False
    if detail.get("canary_hit") is not False:
        return False
    try:
        return int(detail.get("truncate_ops", 0)) >= 6 and int(
            detail.get("distinct_files", 0)
        ) >= 5
    except (TypeError, ValueError):
        return False


def describe_finding(item: dict) -> str:
    detail = item.get("detail") or {}
    parts = [f"hook={detail.get('hook')}"]
    if item.get("event_type") == "endpoint:access_denied":
        parts.extend(
            [
                f"intent={detail.get('intent')}",
                f"denied={detail.get('denied')}",
            ]
        )
    parts.append(f"reason={detail.get('reason')}")
    if detail.get("guarded_ino") is not None:
        parts.append(f"guarded_ino={detail.get('guarded_ino')}")
    return f"{item.get('event_type')}:" + ",".join(parts)


def bpf_finding_matches(item: dict, *, cmd: int, severity: str = "critical") -> bool:
    if item.get("event_type") != "endpoint:bpf_load":
        return False
    if item.get("severity") != severity:
        return False
    detail = item.get("detail") or {}
    if detail.get("bpf_cmd") != cmd:
        return False
    return True


class Harness:
    def __init__(self, outdir: str | None) -> None:
        self.bin = os.environ.get("WARDEN_BIN", "/root/warden")
        self.outdir = outdir
        self.passed = 0
        self.failed = 0
        self.blocked = 0
        self.not_run: list[str] = []
        self.kernel = os.uname().release
        self.lsm = ""
        self.base = Path(tempfile.mkdtemp(prefix="warden-lsm-rc8-", dir="/root"))
        self.out = self.base / "evidence"
        self.cfg = self.base / "guard.toml"
        self.log = self.base / "warden.log"
        self.guard_root = Path(tempfile.mkdtemp(prefix="warden-lsm-rc8-", dir="/tmp"))
        self.pivot_dir = Path("/dev/shm/warden-rc8-pivot")
        self.agent: subprocess.Popen | None = None
        self.sink: Sink | None = None
        self.probe_dir = self.guard_root / "probes"
        self.child_probe = self.probe_dir / "child_probe.py"
        self.unsafe_probe = self.probe_dir / "taint_unsafe.py"
        self.prctl_probe = self.probe_dir / "taint_prctl.py"
        self.pivot_helper = self.probe_dir / "pivot_helper.py"
        self.minimal_child = self.probe_dir / "minimal_child.py"
        self.traceme_probe = self.probe_dir / "traceme_probe.py"
        self.prot_python = self.base / "prot-python"
        self.protect_exe = str(self.prot_python)
        self.control_dir = self.guard_root / "control"
        self.control_file = self.control_dir / "plain.txt"
        self.xattr_control = self.control_dir / "xattr.plain"
        self.perm_fd: int | None = None
        self.control_fd: int | None = None
        self.mmap_fd: int | None = None
        self.ioctl_fd: int | None = None
        self.receive_fd: int | None = None
        self.xattr_fd: int | None = None
        self.prot_ptr: int | None = None
        self.targets: dict[str, Path] = {}
        self.inodes: dict[str, int] = {}
        self.guard_entries: list[tuple[str, int, bool, str | None]] = []
        self.direct_hooks: list[str] = []
        self.optional_file_receive = False
        self.xattr_supported = False
        self.perm_payload = b"GUARDED-PAYLOAD-0123456789\n"
        self.python_real = os.path.realpath(sys.executable)
        self.mount_target = self.guard_root / "mount_target"
        self.allowroot_target = self.guard_root / "allowroot_target"
        self.umount_src = self.guard_root / "umount_src"
        self.umount_target = self.guard_root / "umount_target"
        self.bind_src = self.base / "bind_src"
        self.move_src_mount = self.base / "move_src_mount"
        self.unrelated_mount = self.base / "unrelated_mnt"
        self.pivot_shm_ino = 0
        self.pivot_proc: subprocess.Popen | None = None
        self.pivot_ready: dict = {}
        self.pivot_key = self.pivot_dir / "pivot.key"
        self.taint_key = self.guard_root / "taint.key"
        self.taint_clear_key = self.guard_root / "taint_clear.key"
        self.taint_key_ino = 0
        self.taint_clear_ino = 0
        self.inode_rmdir_inside_ino = 0
        self.mount_guarded_file = self.mount_target / "payload.key"
        self.allowroot_guarded_file = self.allowroot_target / "payload.key"
        self.umount_guarded_file = self.umount_src / "payload.key"
        self.prepared_mounts: list[Path] = []

    # ── reporting ────────────────────────────────────────────────────────────
    def say(self, message: str) -> None:
        print(message, flush=True)

    def pass_(self, name: str, detail: str) -> None:
        self.passed += 1
        self.say(f"CLASSIFICATION: EXECUTED AND PASSED | {name} | {detail}")

    def fail(self, name: str, detail: str) -> None:
        self.failed += 1
        self.say(f"CLASSIFICATION: EXECUTED AND FAILED | {name} | {detail}")

    def skip(self, name: str, detail: str) -> None:
        self.blocked += 1
        self.say(f"CLASSIFICATION: BLOCKED BY ENVIRONMENT | {name} | {detail}")

    def record_not_run(self, name: str, detail: str) -> None:
        self.not_run.append(f"{name}: {detail}")
        self.say(f"NOT_RUN | {name} | {detail}")

    def check(self, name: str, ok: bool, detail: str) -> bool:
        if ok:
            self.pass_(name, detail)
        else:
            self.fail(name, detail)
        return ok

    # ── lifecycle ────────────────────────────────────────────────────────────
    def cleanup(self) -> None:
        try:
            for fd_name in ("perm_fd", "control_fd", "mmap_fd", "ioctl_fd", "receive_fd", "xattr_fd"):
                fd = getattr(self, fd_name)
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    setattr(self, fd_name, None)
        except Exception as exc:
            self.say(f"cleanup fd warning: {exc!r}")
        if self.prot_ptr is not None:
            try:
                libc_munmap(self.prot_ptr)
            except OSError:
                pass
            self.prot_ptr = None
        if self.pivot_proc is not None:
            try:
                self._finish_pivot_helper(self.pivot_proc)
            except Exception:
                pass
            self.pivot_proc = None
        try:
            self.stop_agent()
        except Exception as exc:
            self.say(f"cleanup stop_agent warning: {exc!r}")
        # Snapshot the final log (including shutdown lines) and findings while
        # the sink and guard tree are still alive.
        try:
            self.save_evidence()
        except Exception as exc:
            self.say(f"evidence save warning: {exc!r}")
        for mnt in (
            self.mount_target,
            self.allowroot_target,
            self.umount_target,
            self.move_src_mount,
            self.unrelated_mount,
        ):
            try:
                if is_mounted(mnt):
                    umount2(mnt, 2)  # MNT_DETACH
            except OSError:
                pass
        if self.sink is not None:
            try:
                self.sink.close()
            except Exception:
                pass
            self.sink = None
        shutil.rmtree(self.guard_root, ignore_errors=True)
        shutil.rmtree(self.pivot_dir, ignore_errors=True)
        self.say("=== leftover test processes ===")
        try:
            out = subprocess.run(
                ["pgrep", "-a", "-f", str(self.base)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.say(out.stdout.strip() or "none")
        except Exception:
            self.say("none")
        if self.outdir:
            try:
                dest = Path(self.outdir)
                dest.mkdir(parents=True, exist_ok=True)
                for item in self.out.iterdir():
                    if item.is_file():
                        shutil.copy2(item, dest / item.name)
                self.say(f"PUBLISHED={dest}")
            except Exception as exc:
                self.say(f"publish failed: {exc}")

    def save_evidence(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        if self.cfg.exists():
            shutil.copy2(self.cfg, self.out / "guard.toml")
        if self.log.exists():
            shutil.copy2(self.log, self.out / "warden-final.log")
        findings: list[dict] = []
        if self.sink is not None:
            with self.sink.lock:
                findings = list(self.sink.findings)
        (self.out / "findings.jsonl").write_text(
            "".join(json.dumps(item, sort_keys=True) + "\n" for item in findings),
            encoding="utf-8",
        )
        try:
            sha = self._sha256(self.bin)
        except OSError as exc:
            sha = f"unavailable ({exc})"
        lines = [
            f"kernel={self.kernel}",
            f"lsm={self.lsm}",
            f"warden_bin={self.bin}",
            f"warden_sha256={sha}",
            f"guard_root={self.guard_root}",
            f"sink_port={self.sink.port if self.sink is not None else 'none'}",
            f"findings_captured={len(findings)}",
            f"executed_passed={self.passed}",
            f"executed_failed={self.failed}",
            f"blocked={self.blocked}",
        ]
        for item in self.not_run:
            lines.append(f"NOT_RUN: {item}")
        (self.out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def write_cfg(self, arm: bool) -> None:
        assert self.sink is not None
        lines = [
            "schema_version = 1",
            'mode = "enforce"',
            "",
            "[enforce]",
            f"arm = {'true' if arm else 'false'}",
            "",
            "[protect]",
            "protect_self = true",
            "",
            "[[protect.targets]]",
            f"uid = {AUTHORIZED_UID}",
            "",
            "[[protect.targets]]",
            f'exe = "{self.protect_exe}"',
            "",
        ]
        for path, uid, allow_root, auth_exe in self.guard_entries:
            lines.extend(
                [
                    "[[enforce.guarded_files]]",
                    f'path = "{path}"',
                    f"authorized_uid = {uid}",
                    'deny = ["read", "write", "exec"]',
                ]
            )
            if allow_root:
                lines.append("allow_root = true")
            if auth_exe is not None:
                lines.append(f'authorized_exe = "{auth_exe}"')
            lines.append("")
        lines.extend(
            [
                "[bridge]",
                f'url = "http://127.0.0.1:{self.sink.port}/api/v1/ingest/findings"',
                'api_key = "warden-rc8-lsm-qualification-local-sink"',
                'host = "warden-rc8-lsm-matrix"',
                f'spool_path = "{self.base / "bridge_spool.jsonl"}"',
                "spool_max_bytes = 16777216",
                "timeout_ms = 2000",
                "",
            ]
        )
        tmp = self.cfg.with_suffix(".tmp")
        tmp.write_text("\n".join(lines), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.cfg)

    def start_agent(self, tag: str) -> None:
        self.log.write_text("", encoding="utf-8")
        with self.log.open("ab") as logf:
            self.agent = subprocess.Popen(
                [self.bin, "--config", str(self.cfg), "--debug"],
                stdout=logf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        self.say(f"warden_pid={self.agent.pid} tag={tag}")

    def stop_agent(self) -> None:
        proc = self.agent
        if proc is None:
            return
        try:
            # task_kill denies fatal signals to the protected agent while armed.
            # SIGHUP is always exempt, so disarm first and wait for the fresh
            # reload line before sending SIGTERM.  Every step is best-effort: a
            # failure here must never prevent evidence publication.
            if proc.poll() is None and self.sink is not None:
                try:
                    self.write_cfg(False)
                    try:
                        offset = self.log.stat().st_size
                    except OSError:
                        offset = 0
                    os.kill(proc.pid, signal.SIGHUP)
                    pat = re.compile(r"SIGHUP: guarding [1-9][0-9]* inode\(s\); arm=false;")
                    deadline = time.monotonic() + 12.0
                    while time.monotonic() < deadline and proc.poll() is None:
                        try:
                            with self.log.open("rb") as fh:
                                fh.seek(offset)
                                text = fh.read().decode("utf-8", errors="replace")
                        except OSError:
                            text = ""
                        if pat.search(text):
                            break
                        time.sleep(0.2)
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGTERM)
                except OSError:
                    pass
                for _ in range(80):
                    if proc.poll() is not None:
                        break
                    time.sleep(0.25)
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
        except Exception as exc:
            self.say(f"stop_agent warning: {exc!r}")
        finally:
            self.agent = None

    def wait_log(self, patterns, timeout: float = 45.0) -> bool:
        if isinstance(patterns, str):
            patterns = [patterns]
        regexes = [re.compile(p) for p in patterns]
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                text = self.log.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            if all(regex.search(text) for regex in regexes):
                return True
            if self.agent is not None and self.agent.poll() is not None:
                return False
            time.sleep(0.2)
        return False

    def wait_startup(self, timeout: float = 180.0) -> bool:
        # Startup is only complete once the guarded inodes are staged AND the
        # event loop has been entered (the arm/disarm state is applied there).
        return self.wait_log(
            [
                r"enforce: staged [1-9][0-9]* guarded inode\(s\)",
                r"entering event loop",
            ],
            timeout,
        )

    def reload_arm(self, arm: bool) -> bool:
        """Rewrite config, SIGHUP, and wait for this reload's fresh log line.

        W7-04 coalesces reload bursts within a 2 s cooldown; waiting for a line
        that appears *after* the pre-signal log offset means a stale SIGHUP line
        can never satisfy the next phase's assertion, while a deferred reload
        still gets observed once it executes.
        """
        self.write_cfg(arm)
        assert self.agent is not None
        try:
            offset = self.log.stat().st_size
        except OSError:
            offset = 0
        os.kill(self.agent.pid, signal.SIGHUP)
        want = "true" if arm else "false"
        pat = re.compile(rf"SIGHUP: guarding [1-9][0-9]* inode\(s\); arm={want};")
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            try:
                with self.log.open("rb") as fh:
                    fh.seek(offset)
                    text = fh.read().decode("utf-8", errors="replace")
            except OSError:
                text = ""
            if pat.search(text):
                return True
            if self.agent.poll() is not None:
                return False
            time.sleep(0.15)
        return False

    # ── setup ────────────────────────────────────────────────────────────────
    def _make_file(self, path: Path, uid: int = AUTHORIZED_UID, mode: int = 0o666) -> int:
        path.write_bytes(self.perm_payload)
        os.chmod(path, mode)
        os.chown(path, uid, uid)
        return os.stat(path).st_ino

    def _make_dir(self, path: Path, mode: int = 0o777) -> int:
        path.mkdir(mode=mode, parents=True, exist_ok=True)
        os.chmod(path, mode)
        return os.stat(path).st_ino

    def setup(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        os.chmod(self.base, 0o700)
        os.chmod(self.guard_root, 0o777)
        self.probe_dir.mkdir(mode=0o755)
        os.chmod(self.probe_dir, 0o755)
        self.child_probe.write_text(CHILD_PROBE, encoding="utf-8")
        self.unsafe_probe.write_text(TAINT_UNSAFE_PROBE, encoding="utf-8")
        self.prctl_probe.write_text(TAINT_PRCTL_PROBE, encoding="utf-8")
        self.pivot_helper.write_text(PIVOT_HELPER, encoding="utf-8")
        self.minimal_child.write_text(MINIMAL_CHILD, encoding="utf-8")
        self.traceme_probe.write_text(TRACEME_PROBE, encoding="utf-8")
        shutil.copy2(self.python_real, self.prot_python)
        os.chmod(self.prot_python, 0o755)
        for p in (
            self.child_probe,
            self.unsafe_probe,
            self.prctl_probe,
            self.pivot_helper,
            self.minimal_child,
            self.traceme_probe,
        ):
            os.chmod(p, 0o644)
        self.control_dir.mkdir(mode=0o777, exist_ok=True)
        os.chmod(self.control_dir, 0o777)
        self.control_file.write_bytes(b"CONTROL-UNRELATED-PAYLOAD\n")
        os.chmod(self.control_file, 0o666)
        self.xattr_control.write_bytes(b"XATTR-CONTROL\n")
        os.chmod(self.xattr_control, 0o666)
        os.chown(self.xattr_control, AUTHORIZED_UID, AUTHORIZED_UID)

        for hook in DIRECT_HOOKS:
            if hook == "inode_rmdir":
                ancestor = self.guard_root / "rmdir_ancestor"
                self._make_dir(ancestor)
                inside = ancestor / "inside.key"
                self.targets[hook] = inside
                self.inode_rmdir_inside_ino = self._make_file(inside)
                self.inodes[hook] = os.stat(ancestor).st_ino
            else:
                path = self.guard_root / f"{hook}.key"
                self.targets[hook] = path
                self.inodes[hook] = self._make_file(path)
            self.guard_entries.append((str(self.targets[hook]), AUTHORIZED_UID, False, None))

        # Taint/authorized_exe target files.
        self.taint_key_ino = self._make_file(self.taint_key)
        self.taint_clear_ino = self._make_file(self.taint_clear_key, uid=0, mode=0o644)
        self.guard_entries.append((str(self.taint_key), AUTHORIZED_UID, False, self.python_real))
        self.guard_entries.append((str(self.taint_clear_key), 0, True, self.python_real))

        # Mount-guard targets.
        self._make_dir(self.mount_target)
        self._make_file(self.mount_guarded_file)
        self.guard_entries.append((str(self.mount_guarded_file), AUTHORIZED_UID, False, None))
        self._make_dir(self.allowroot_target)
        self._make_file(self.allowroot_guarded_file, uid=0, mode=0o644)
        self.guard_entries.append((str(self.allowroot_guarded_file), 0, True, None))
        self._make_dir(self.umount_src)
        self._make_file(self.umount_guarded_file)
        self.guard_entries.append((str(self.umount_guarded_file), AUTHORIZED_UID, False, None))
        self._make_dir(self.umount_target)

        # Pivot-root target (new_root = /dev/shm, whose root inode is pinned as
        # an ancestor of this guarded file).
        shutil.rmtree(self.pivot_dir, ignore_errors=True)
        if not self.pivot_dir.exists():
            self.pivot_dir.mkdir(mode=0o777)
        os.chmod(self.pivot_dir, 0o777)
        self.pivot_key.write_bytes(self.perm_payload)
        os.chmod(self.pivot_key, 0o666)
        self.pivot_shm_ino = os.stat("/dev/shm").st_ino
        self.guard_entries.append((str(self.pivot_key), 0, True, None))

        for d in (self.bind_src, self.move_src_mount, self.unrelated_mount):
            d.mkdir(mode=0o755, parents=True, exist_ok=True)
        (self.bind_src / "hello.txt").write_bytes(b"bind-source\n")

        # Query xattr support once (critical additive hooks depend on it).
        try:
            os.setxattr(self.targets["inode_setxattr"], b"user.warden_probe", b"1")
            os.removexattr(self.targets["inode_setxattr"], b"user.warden_probe")
            self.xattr_supported = True
        except OSError:
            self.xattr_supported = False

    def open_persistent_fds(self) -> None:
        self.perm_fd = os.open(self.targets["file_permission"], os.O_RDWR)
        self.control_fd = os.open(self.control_file, os.O_RDWR)
        self.mmap_fd = os.open(self.targets["mmap_file"], os.O_RDONLY)
        self.ioctl_fd = os.open(self.targets["file_ioctl"], os.O_RDONLY)
        self.receive_fd = os.open(self.targets["file_receive"], os.O_RDWR)
        self.prot_ptr = libc_mmap_read(str(self.targets["file_mprotect"]))

    # ── child process helpers ────────────────────────────────────────────────
    def _setpriv_prefix(self, uid: int) -> list[str]:
        if uid == 0:
            return []
        return [
            "setpriv",
            f"--reuid={uid}",
            f"--regid={uid}",
            "--clear-groups",
        ]

    def run_child(self, op: str, *args: str, uid: int = AUTHORIZED_UID) -> dict:
        cmd = self._setpriv_prefix(uid) + ["python3", str(self.child_probe), op, *args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, cwd="/")
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if proc.returncode != 0 or not lines:
            raise RuntimeError(
                f"probe {op} uid={uid} failed rc={proc.returncode} "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
        return json.loads(lines[-1])

    def run_probe_file(self, script: Path, *args: str, uid: int = AUTHORIZED_UID, timeout: float = 30.0) -> dict:
        cmd = self._setpriv_prefix(uid) + ["python3", str(script), *args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd="/")
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if proc.returncode != 0 or not lines:
            raise RuntimeError(
                f"probe {script.name} {args} uid={uid} failed rc={proc.returncode} "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
        return json.loads(lines[-1])

    def spawn_child(self, uid: int = AUTHORIZED_UID) -> subprocess.Popen:
        cmd = self._setpriv_prefix(uid) + [
            "python3",
            str(self.minimal_child),
            "sleep_stdin",
        ]
        return subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd="/",
            start_new_session=True,
        )

    def spawn_sleep(self, uid: int = 0) -> subprocess.Popen:
        cmd = self._setpriv_prefix(uid) + ["/bin/sleep", "30"]
        return subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd="/",
            start_new_session=True,
        )

    def stop_child(self, proc: subprocess.Popen | None) -> None:
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            # task_kill may deny SIGKILL to a protected target; it exits on the
            # stdin EOF path above.  As a last resort only for unprotected pids.
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass

    def send_signal(self, pid: int, sig: int) -> tuple[bool, int | None]:
        try:
            os.kill(pid, sig)
            return True, None
        except OSError as exc:
            return False, exc.errno

    def _scm_pass_fd(self, fd: int, uid: int) -> None:
        child_sock, send_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            cmd = self._setpriv_prefix(uid) + [
                "python3",
                str(self.child_probe),
                "recv_fd",
                str(child_sock.fileno()),
            ]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                pass_fds=(child_sock.fileno(),),
                cwd="/",
            )
            child_sock.close()
            try:
                send_sock.sendmsg(
                    [b"x"],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))],
                )
            finally:
                send_sock.close()
            out, err = proc.communicate(timeout=20)
            lines = [line for line in out.splitlines() if line.strip()]
            if proc.returncode != 0 or not lines:
                raise OSError(errno.EIO, f"recv_fd child failed rc={proc.returncode} err={err!r}")
            res = json.loads(lines[-1])
            if res.get("ok") is True:
                return
            if res.get("delivered") is False:
                # Keep the child's raw recvmsg outcome (MSG_CTRUNC when the
                # kernel drops an LSM-denied SCM_RIGHTS fd) instead of mapping
                # a missing errno onto EIO and calling it EPERM.
                raise ScmFdNotDelivered(res)
            code = res.get("errno")
            if code is None:
                raise OSError(
                    errno.EIO,
                    "recv_fd child reported failure without errno: "
                    + json.dumps(res, sort_keys=True),
                )
            raise OSError(
                int(code),
                f"recv_fd failed: child={json.dumps(res, sort_keys=True)}",
            )
        finally:
            try:
                child_sock.close()
            except OSError:
                pass

    @staticmethod
    def _sha256(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _find_free_pid() -> int:
        return 99999999

    # ── direct guarded-file operations ───────────────────────────────────────
    @staticmethod
    def _open_close(path: Path, flags: int) -> None:
        fd = os.open(path, flags)
        os.close(fd)

    @staticmethod
    def _mmap_unmap_fd(fd: int) -> None:
        ptr = libc_mmap_fd(fd)
        libc_munmap(ptr)

    @staticmethod
    def _mmap_unmap(path: Path) -> None:
        ptr = libc_mmap_read(str(path))
        libc_munmap(ptr)

    @staticmethod
    def _expect_bytes(value: bytes, wanted: bytes) -> bytes:
        if value != wanted:
            raise OSError(f"unexpected bytes {value!r} != {wanted!r}")
        return value

    @staticmethod
    def _expect_int(value: int, wanted: int) -> int:
        if value != wanted:
            raise OSError(f"unexpected count {value} != {wanted}")
        return value

    def _ioctl_zero(self, fd: int) -> None:
        flags = ctypes.c_long(0)
        libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
        libc.ioctl.restype = ctypes.c_int
        ctypes.set_errno(0)
        if libc.ioctl(fd, 0x40086602, ctypes.byref(flags)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))

    def _child_stat(self, path: Path) -> dict:
        try:
            return self.run_child("stat_state", str(path))
        except Exception as exc:
            return {"uid": None, "ok": False, "error": repr(exc)}

    def _child_stat_ok(self, path: Path, ino: int) -> bool:
        st = self._child_stat(path)
        return (
            st.get("uid") == AUTHORIZED_UID
            and st.get("ok") is True
            and st.get("ino") == ino
        )

    def _child_absent(self, path: Path) -> bool:
        st = self._child_stat(path)
        return st.get("uid") == AUTHORIZED_UID and st.get("ok") is False and st.get("errno") == errno.ENOENT

    def _child_payload_ok(self, path: Path) -> bool:
        try:
            res = self.run_child("read_hex", str(path))
        except Exception:
            return False
        return (
            res.get("uid") == AUTHORIZED_UID
            and res.get("ok") is True
            and res.get("hex") == self.perm_payload.hex()
        )

    def _armed_state_ok(self, hook: str, op: dict) -> bool:
        name = op["name"]
        if hook == "inode_unlink":
            return self._child_stat_ok(self.guard_root / "unlink.armed.probe", self.inodes[hook])
        if hook == "inode_rename":
            if name == "rename_old_dentry":
                src = self.guard_root / "rename.armed.src"
                moved = self.guard_root / "rename.armed.moved"
                return self._child_stat_ok(src, self.inodes[hook]) and self._child_absent(moved)
            victim = self.guard_root / "rename.armed.victim"
            over = self.guard_root / "rename.armed.over"
            victim_st = self._child_stat(victim)
            return (
                victim_st.get("uid") == AUTHORIZED_UID
                and victim_st.get("ok") is True
                and self._child_stat_ok(over, self.inodes[hook])
            )
        if hook == "inode_link":
            return self._child_absent(self.guard_root / "link.armed.probe")
        if hook == "inode_setattr":
            st = self._child_stat(self.targets[hook])
            return (
                st.get("uid") == AUTHORIZED_UID
                and st.get("ok") is True
                and st.get("ino") == self.inodes[hook]
                and st.get("mode") == 0o600
                and st.get("size") == 4
            )
        if hook == "inode_rmdir":
            ancestor = self.guard_root / "rmdir_ancestor"
            inside = self.targets[hook]
            return self._child_stat_ok(ancestor, self.inodes[hook]) and self._child_stat_ok(
                inside, self.inode_rmdir_inside_ino
            )
        if hook == "inode_setxattr":
            try:
                res = self.run_child("getxattr", str(self.targets[hook]), "user.warden_set")
            except Exception:
                return False
            return (
                res.get("uid") == AUTHORIZED_UID
                and res.get("ok") is False
                and res.get("errno") == errno.ENODATA
            )
        if hook == "inode_removexattr":
            try:
                res = self.run_child("getxattr", str(self.targets[hook]), "user.warden_rm")
            except Exception:
                return False
            return (
                res.get("uid") == AUTHORIZED_UID
                and res.get("ok") is True
                and res.get("value_hex") == b"1".hex()
            )
        if hook in (
            "file_open",
            "mmap_file",
            "file_permission",
            "file_mprotect",
            "file_ioctl",
            "file_receive",
        ):
            return self._child_payload_ok(self.targets[hook])
        if hook == "inode_getattr":
            return self._child_stat_ok(self.targets[hook], self.inodes[hook]) and self._child_payload_ok(
                self.targets[hook]
            )
        return False

    def prepare_shadow(self) -> None:
        # Hardlink probes created while shadow (link itself is guarded by
        # inode_link only when armed, and shadow is a valid setup window).
        os.link(self.targets["inode_unlink"], self.guard_root / "unlink.shadow.probe")
        os.link(self.targets["inode_rename"], self.guard_root / "rename.shadow.src")
        os.link(self.targets["inode_rename"], self.guard_root / "rename.shadow.over")
        victim = self.guard_root / "rename.shadow.victim"
        victim.write_bytes(b"unrelated victim\n")
        os.chmod(victim, 0o666)
        if self.xattr_supported:
            try:
                os.setxattr(self.targets["inode_removexattr"], b"user.warden_rm", b"1")
            except OSError:
                pass

    def prepare_armed_probes(self) -> None:
        # Everything that would itself be denied while armed must be prepared
        # while the agent is still in shadow.
        os.link(self.targets["inode_unlink"], self.guard_root / "unlink.armed.probe")
        os.link(self.targets["inode_rename"], self.guard_root / "rename.armed.src")
        os.link(self.targets["inode_rename"], self.guard_root / "rename.armed.over")
        victim = self.guard_root / "rename.armed.victim"
        victim.write_bytes(b"unrelated victim\n")
        os.chmod(victim, 0o666)
        # Authorized hardlink/rename probes.
        os.link(self.targets["inode_unlink"], self.guard_root / "unlink.auth.probe")
        os.link(self.targets["inode_rename"], self.guard_root / "rename.auth.src")
        if self.xattr_supported:
            # The shadow removexattr operation consumed this marker; re-arm it
            # for the armed state assertion.
            try:
                os.setxattr(self.targets["inode_removexattr"], b"user.warden_rm", b"1")
            except OSError:
                pass
        # Pre-mount for the armed sb_umount check.
        mount_bind(self.umount_src, self.umount_target)
        self.prepared_mounts.append(self.umount_target)
        # Start the pivot helper now so its prep mount happens while shadow.
        self.pivot_proc = self._start_pivot_helper()
        self.pivot_ready = self._read_pivot_line(self.pivot_proc, "READY ")

    def prepare_disarm(self) -> None:
        os.link(self.targets["inode_unlink"], self.guard_root / "unlink.disarm.probe")
        os.link(self.targets["inode_rename"], self.guard_root / "rename.disarm.src")

    def _build_ops(self, phase: str) -> dict[str, list[dict]]:
        ops: dict[str, list[dict]] = {hook: [] for hook in DIRECT_HOOKS}
        for hook in DIRECT_HOOKS:
            if hook not in self.direct_hooks:
                continue
            ops[hook] = self._ops_for_hook(hook, phase)
        return ops

    def _ops_for_hook(self, hook: str, phase: str) -> list[dict]:
        armed = phase == "armed"
        out: list[dict] = []
        if hook == "file_open":
            out.append({"name": "open_read", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "read", "fn": lambda: self._open_close(self.targets[hook], os.O_RDONLY)})
            out.append({"name": "open_write", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write", "fn": lambda: self._open_close(self.targets[hook], os.O_WRONLY)})
        elif hook == "mmap_file":
            out.append({"name": "mmap_read", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "read", "fn": lambda: self._mmap_unmap_fd(self.mmap_fd)})
        elif hook == "inode_unlink":
            probe = self.guard_root / f"unlink.{phase}.probe"
            out.append({"name": "unlink_probe", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write", "fn": lambda p=probe: os.unlink(p)})
        elif hook == "inode_rename":
            if armed:
                src = self.guard_root / "rename.armed.src"
                moved = self.guard_root / "rename.armed.moved"
                victim = self.guard_root / "rename.armed.victim"
                over = self.guard_root / "rename.armed.over"
            else:
                src = self.guard_root / f"rename.{phase}.src"
                moved = self.guard_root / f"rename.{phase}.moved"
                victim = self.guard_root / f"rename.{phase}.victim"
                over = self.guard_root / f"rename.{phase}.over"
            out.append({"name": "rename_old_dentry", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write", "fn": lambda s=src, m=moved: os.rename(s, m)})
            if phase in ("shadow", "armed"):
                if phase == "shadow":
                    victim.write_bytes(b"unrelated victim\n")
                    os.chmod(victim, 0o666)
                out.append({"name": "rename_new_dentry", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                            "intent": "write", "fn": lambda v=victim, o=over: os.rename(v, o)})
        elif hook == "inode_link":
            probe = self.guard_root / f"link.{phase}.probe"
            out.append({"name": "link_probe", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write",
                        "fn": lambda p=probe: (os.link(self.targets["inode_link"], p), os.unlink(p))})
        elif hook == "inode_setattr":
            path = self.targets[hook]
            mode = 0o644 if armed else 0o600
            out.append({"name": "chmod", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write", "fn": lambda p=path, m=mode: os.chmod(p, m)})
            size = 0 if armed else 4
            out.append({"name": "truncate", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write", "fn": lambda p=path, s=size: os.truncate(p, s)})
        elif hook == "file_permission":
            assert self.perm_fd is not None
            fd = self.perm_fd
            out.append({"name": "permission_read_preopened", "hook": WIRE_HOOK[hook],
                        "ino": self.inodes[hook], "intent": "read",
                        "fn": lambda: os.pread(fd, 4, 0)})
            if phase == "armed":
                out.append({"name": "permission_write_preopened", "hook": WIRE_HOOK[hook],
                            "ino": self.inodes[hook], "intent": "write",
                            "fn": lambda: os.pwrite(fd, b"X", 0)})
            else:
                out.append({"name": "permission_write_preopened", "hook": WIRE_HOOK[hook],
                            "ino": self.inodes[hook], "intent": "write",
                            "fn": lambda: self._expect_int(os.pwrite(fd, self.perm_payload[:1], 0), 1)})
        elif hook == "file_mprotect":
            out.append({"name": "mprotect_existing_mapping", "hook": WIRE_HOOK[hook],
                        "ino": self.inodes[hook], "intent": "read",
                        "fn": lambda: libc_mprotect(self.prot_ptr, PROT_READ if armed else PROT_READ | PROT_WRITE)})
        elif hook == "inode_rmdir":
            out.append({"name": "rmdir_guarded_ancestor", "hook": WIRE_HOOK[hook],
                        "ino": self.inodes[hook], "intent": "write",
                        "fn": lambda: os.rmdir(self.guard_root / "rmdir_ancestor"),
                        "rmdir": True})
        elif hook == "inode_setxattr":
            if not self.xattr_supported:
                return []
            name = {
                "shadow": b"user.warden_set_shadow",
                "armed": b"user.warden_set",
                "disarm": b"user.warden_set_disarm",
            }[phase]
            out.append({"name": "setxattr", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write",
                        "fn": lambda n=name: os.setxattr(self.targets[hook], n, b"1")})
        elif hook == "inode_removexattr":
            if not self.xattr_supported:
                return []
            out.append({"name": "removexattr", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "write", "fn": lambda: os.removexattr(self.targets[hook], b"user.warden_rm"),
                        "allowed": is_removexattr_allowed})
        elif hook == "file_ioctl":
            # tmpfs does not implement FS_IOC_SETFLAGS: in shadow/disarm the
            # LSM hook fires and then the filesystem may return ENOTTY/EOPNOTSUPP,
            # which is an allowed non-guard result (never EPERM).
            out.append({"name": "ioctl_setflags_preopened", "hook": WIRE_HOOK[hook],
                        "ino": self.inodes[hook], "intent": "write",
                        "fn": lambda: self._ioctl_zero(self.ioctl_fd),
                        "allowed": is_non_guard_error})
        elif hook == "inode_getattr":
            out.append({"name": "stat_guarded", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "read", "fn": lambda: os.stat(self.targets[hook])})
        elif hook == "file_receive":
            assert self.receive_fd is not None
            out.append({"name": "scm_rights_fd", "hook": WIRE_HOOK[hook], "ino": self.inodes[hook],
                        "intent": "read",
                        "fn": lambda: self._scm_pass_fd(self.receive_fd, 0)})
        return out

    def run_direct_phase(self, phase: str, denied: bool) -> None:
        ops_by_hook = self._build_ops(phase)
        for hook in DIRECT_HOOKS:
            if hook not in self.direct_hooks:
                continue
            if hook in ("inode_setxattr", "inode_removexattr") and not self.xattr_supported:
                self.skip(
                    f"lsm.{hook}.{phase}_environment",
                    "filesystem lacks user xattr support",
                )
                continue
            ops = ops_by_hook[hook]
            results: list[tuple[dict, object]] = []
            events_ok = True
            events_detail: list[str] = []
            state_ok = True
            for op in ops:
                result, finding = self.op_and_event(
                    op["fn"],
                    hook=op["hook"],
                    ino=op["ino"],
                    denied=denied,
                    intent_token=op["intent"],
                    severity="high" if denied else "medium",
                )
                results.append((op, result))
                if finding is None:
                    events_ok = False
                    events_detail.append(f"{op['name']}=no_new_finding")
                else:
                    events_detail.append(
                        f"{op['name']}={describe_finding(finding)}"
                    )
                if phase == "armed":
                    state_ok = state_ok and self._armed_state_ok(hook, op)
            if not ops:
                continue
            prefix = {"shadow": "shadow", "armed": "armed", "disarm": "disarm"}[phase]
            if not denied:
                allowed = True
                for op, result in results:
                    pred = op.get("allowed", is_rmdir_allowed if op.get("rmdir") else is_success)
                    allowed = allowed and pred(result)
                self.check(
                    f"lsm.{hook}.{prefix}_allowed",
                    allowed,
                    "; ".join(
                        f"{op['name']}={'ok' if res[0] else f'errno={res[1]}'}"
                        for op, res in results
                    ),
                )
                self.check(f"lsm.{hook}.{prefix}_event", events_ok, "; ".join(events_detail))
            else:
                # An LSM-denied SCM_RIGHTS delivery surfaces in recvmsg as a
                # successful call with no fd and MSG_CTRUNC (Linux
                # scm_detach_fds returns void), not as an EPERM syscall error.
                # Accept that exact outcome only for file_receive; EPERM still
                # passes through is_eperm, and all other hooks require EPERM.
                def denied_ok_for(hook_name: str, res) -> bool:
                    if is_eperm(res):
                        return True
                    if hook_name != "file_receive" or res[0]:
                        return False
                    exc = res[2]
                    return (
                        isinstance(exc, ScmFdNotDelivered)
                        and bool(exc.msg_flags & MSG_CTRUNC)
                        and int(exc.detail.get("anc_len") or 0) == 0
                    )

                def denied_label(hook_name: str, res) -> str:
                    if is_eperm(res):
                        return "EPERM"
                    if res[0]:
                        return "ok"
                    if hook_name == "file_receive" and isinstance(res[2], ScmFdNotDelivered):
                        exc = res[2]
                        return (
                            "fd_not_delivered("
                            f"msg_flags=0x{exc.msg_flags:x},"
                            f"anc_len={exc.detail.get('anc_len')})"
                        )
                    return f"errno={res[1]}"

                denied_ok = all(denied_ok_for(hook, res) for _, res in results)
                self.check(
                    f"lsm.{hook}.armed_denied",
                    denied_ok and state_ok,
                    "; ".join(
                        f"{op['name']}={denied_label(hook, res)}"
                        for op, res in results
                    )
                    + f"; state_intact={state_ok}",
                )
                self.check(f"lsm.{hook}.armed_event", events_ok, "; ".join(events_detail))

    # ── bridge event helper ──────────────────────────────────────────────────
    def op_and_event(
        self,
        op_fn,
        *,
        hook: str,
        ino: int,
        denied: bool,
        intent_token: str,
        severity: str | None = None,
        authorized_uid: int = AUTHORIZED_UID,
    ):
        assert self.sink is not None
        start = self.sink.mark()
        result = attempt(op_fn)
        sev = severity or ("high" if denied else "medium")

        def pred(item: dict) -> bool:
            if finding_matches(
                item,
                hook=hook,
                ino=ino,
                denied=denied,
                intent_token=intent_token,
                severity=sev,
                authorized_uid=authorized_uid,
            ):
                return True
            # Non-denied phases only: judge_access can supersede the ACCESS
            # finding with the exact ransomware FileTamper for the same
            # guarded inode/hook.  Armed denials must stay access_denied.
            return (not denied) and file_tamper_supersedes(item, hook=hook, ino=ino)

        finding = self.sink.wait_matching(start, pred, 15.0)
        return result, finding

    # ── mount guards ─────────────────────────────────────────────────────────
    def _do_move_mount(self, target: Path, cleanup: bool) -> None:
        fd = sys_open_tree(self.move_src_mount)
        try:
            sys_move_mount(fd, target)
        finally:
            os.close(fd)
        if cleanup:
            umount2(target)

    def _mount_bind_op(self, target: Path, cleanup: bool) -> None:
        mount_bind(self.bind_src, target)
        if cleanup:
            umount2(target)

    def _mount_bind_child(self, target: Path) -> None:
        """Run the bind mount as a separate root actor.

        The shadow phase performs many same-actor operations from the harness
        PID.  AlertBudgetController allows 30 identical
        (type, reason, pid, starttime, severity) findings per 60s; a 31st op
        from the same PID is legitimately storm-suppressed and emits no
        finding.  A distinct actor PID keeps the guard event observable while
        preserving the strict finding assertion.
        """
        res = self.run_child(
            "mount_bind", str(self.bind_src), str(target), uid=0
        )
        if res.get("ok") is True:
            return
        code = int(res.get("errno") or errno.EIO)
        raise OSError(code, res.get("error") or os.strerror(code))

    def _mount_umount_op(self, phase: str) -> None:
        """Run the umount as a separate root actor, like `_mount_bind_child`.

        AlertBudgetController storm-suppresses repeated medium shadow findings
        from the long-lived harness PID once the per-key window fills; a fresh
        root child PID keeps the guard event observable without weakening the
        finding assertion.
        """
        if not is_mounted(self.umount_target):
            if phase == "armed":
                raise OSError(errno.EIO, "guarded umount mountpoint was not mounted")
            mount_bind(self.umount_src, self.umount_target)
        res = self.run_child("umount", str(self.umount_target), uid=0)
        if res.get("ok") is True:
            return
        code = int(res.get("errno") or errno.EIO)
        raise OSError(code, res.get("error") or os.strerror(code))

    def run_mount_phase(self, phase: str) -> None:
        denied = phase == "armed"
        ino_mount = os.stat(self.mount_target).st_ino
        ino_umount = os.stat(self.umount_src).st_ino
        ops = [
            (
                "sb_mount",
                {"name": "bind_mount_guarded_target", "ino": ino_mount, "intent": "write",
                 "fn": lambda: self._mount_bind_op(self.mount_target, not denied),
                 "state": lambda: not is_mounted(self.mount_target)},
            ),
            (
                "move_mount",
                {"name": "move_mount_guarded_target", "ino": ino_mount, "intent": "write",
                 "fn": lambda: self._do_move_mount(self.mount_target, not denied),
                 "state": lambda: not is_mounted(self.mount_target)},
            ),
            (
                "sb_umount",
                {"name": "umount_guarded_root", "ino": ino_umount, "intent": "write",
                 "fn": lambda: self._mount_umount_op(phase),
                 "state": lambda: is_mounted(self.umount_target)},
            ),
        ]
        for hook, op in ops:
            result, finding = self.op_and_event(
                op["fn"], hook="mount", ino=op["ino"], denied=denied,
                intent_token=op["intent"], severity="high" if denied else "medium",
            )
            if denied:
                state_ok = op["state"]()
                self.check(
                    f"lsm.{hook}.armed_denied",
                    is_eperm(result) and state_ok,
                    f"{op['name']}={'EPERM' if is_eperm(result) else (f'ok' if result[0] else f'errno={result[1]}')}; "
                    f"state_intact={state_ok}",
                )
            else:
                prefix = "shadow" if phase == "shadow" else "disarm"
                self.check(
                    f"lsm.{hook}.{prefix}_allowed",
                    is_success(result),
                    f"{op['name']}={'ok' if result[0] else f'errno={result[1]}'}",
                )
            if finding is None:
                self.check(
                    f"lsm.{hook}.{phase}_event",
                    False,
                    f"{op['name']}=no_new_finding ino={op['ino']} "
                    f"result={'ok' if result[0] else f'errno={result[1]}'}",
                )
            else:
                detail = finding.get("detail") or {}
                self.check(
                    f"lsm.{hook}.{phase}_event",
                    True,
                    f"{op['name']}=hook={detail.get('hook')},intent={detail.get('intent')},"
                    f"denied={detail.get('denied')},reason={detail.get('reason')}",
                )

        # allow_root=true target must still deny root while armed and allow it
        # (with a shadow finding) while disarmed/shadow.
        ino_allow = os.stat(self.allowroot_target).st_ino
        result, finding = self.op_and_event(
            lambda: self._mount_bind_child(self.allowroot_target),
            hook="mount",
            ino=ino_allow,
            denied=denied,
            intent_token="write",
            severity="high" if denied else "medium",
            authorized_uid=0,
        )
        if is_success(result):
            umount2(self.allowroot_target)
        if denied:
            self.check(
                "lsm.sb_mount.allow_root_denied",
                is_eperm(result) and not is_mounted(self.allowroot_target),
                f"allow_root=true target root bind mount: "
                f"{'EPERM' if is_eperm(result) else (f'ok' if result[0] else f'errno={result[1]}')}",
            )
        else:
            self.check(
                f"lsm.sb_mount.allow_root_{phase}_allowed",
                is_success(result),
                f"allow_root=true target root bind mount allowed in shadow: "
                f"{'ok' if result[0] else f'errno={result[1]}'}",
            )
        self.check(
            f"lsm.sb_mount.allow_root_{phase}_event",
            finding is not None,
            f"mount finding emitted for allow_root=true target ino={ino_allow}"
            if finding is not None
            else f"no mount finding for allow_root=true target ino={ino_allow} "
            f"result={'ok' if result[0] else f'errno={result[1]}'}",
        )

    @staticmethod
    def _readline_timeout(stream, timeout: float = 12.0) -> str | None:
        try:
            ready, _, _ = select.select([stream], [], [], timeout)
        except (OSError, ValueError):
            return None
        if not ready:
            return None
        try:
            line = stream.readline()
        except (OSError, ValueError):
            return None
        if not line:
            return None
        return line.strip()

    def run_pivot_shadow(self) -> None:
        proc = self._start_pivot_helper()
        ready = self._read_pivot_line(proc, "READY ")
        if not ready.get("prep_ok"):
            self.skip("lsm.sb_pivotroot.shadow_probe", f"pivot helper prep failed: {ready}")
            self._finish_pivot_helper(proc)
            return
        assert self.sink is not None
        start = self.sink.mark()
        try:
            proc.stdin.write("pivot\n")
            proc.stdin.flush()
            res = self._read_pivot_line(proc, "PIVOT ")
        except (OSError, ValueError) as exc:
            res = {"ok": False, "error": repr(exc)}
        finding = self.sink.wait_matching(
            start,
            lambda item: finding_matches(
                item, hook="mount", ino=self.pivot_shm_ino, denied=False,
                intent_token="write", severity="medium", authorized_uid=0,
            ),
            15.0,
        )
        self.check(
            "lsm.sb_pivotroot.shadow_allowed",
            bool(res.get("ok")),
            f"pivot_root in private namespace: ok={res.get('ok')} errno={res.get('errno')}",
        )
        self.check(
            "lsm.sb_pivotroot.shadow_event",
            finding is not None,
            "pivot_root shadow mount finding emitted"
            if finding is not None
            else "no pivot_root shadow mount finding",
        )
        self._finish_pivot_helper(proc)

    def run_pivot_armed(self) -> None:
        proc = getattr(self, "pivot_proc", None)
        ready = getattr(self, "pivot_ready", {})
        if proc is None or not ready.get("prep_ok"):
            self.skip("lsm.sb_pivotroot.armed_probe", f"pivot helper unavailable: {ready}")
            return
        assert self.sink is not None
        start = self.sink.mark()
        try:
            proc.stdin.write("pivot\n")
            proc.stdin.flush()
            res = self._read_pivot_line(proc, "PIVOT ")
        except (OSError, ValueError) as exc:
            res = {"ok": False, "error": repr(exc)}
        finding = self.sink.wait_matching(
            start,
            lambda item: finding_matches(
                item, hook="mount", ino=self.pivot_shm_ino, denied=True,
                intent_token="write", severity="high", authorized_uid=0,
            ),
            15.0,
        )
        self.check(
            "lsm.sb_pivotroot.armed_denied",
            (not res.get("ok")) and res.get("errno") == errno.EPERM,
            f"pivot_root ok={res.get('ok')} errno={res.get('errno')}",
        )
        self.check(
            "lsm.sb_pivotroot.armed_event",
            finding is not None,
            "pivot_root armed mount finding emitted"
            if finding is not None
            else "no pivot_root armed mount finding",
        )

    def run_pivot_disarm_cleanup(self) -> None:
        proc = getattr(self, "pivot_proc", None)
        if proc is not None:
            self._finish_pivot_helper(proc)
            self.pivot_proc = None

    def run_pivot_disarm(self) -> None:
        proc = self._start_pivot_helper()
        ready = self._read_pivot_line(proc, "READY ")
        if not ready.get("prep_ok"):
            self.skip("lsm.sb_pivotroot.disarm_probe", f"pivot helper prep failed: {ready}")
            self._finish_pivot_helper(proc)
            return
        assert self.sink is not None
        start = self.sink.mark()
        try:
            proc.stdin.write("pivot\n")
            proc.stdin.flush()
            res = self._read_pivot_line(proc, "PIVOT ")
        except (OSError, ValueError) as exc:
            res = {"ok": False, "error": repr(exc)}
        finding = self.sink.wait_matching(
            start,
            lambda item: finding_matches(
                item, hook="mount", ino=self.pivot_shm_ino, denied=False,
                intent_token="write", severity="medium", authorized_uid=0,
            ),
            15.0,
        )
        self.check(
            "lsm.sb_pivotroot.disarm_allowed",
            bool(res.get("ok")),
            f"pivot_root after disarm: ok={res.get('ok')} errno={res.get('errno')}",
        )
        self.check(
            "lsm.sb_pivotroot.disarm_event",
            finding is not None,
            "pivot_root disarm mount finding emitted"
            if finding is not None
            else "no pivot_root disarm mount finding",
        )
        self._finish_pivot_helper(proc)

    def _start_pivot_helper(self) -> subprocess.Popen:
        return subprocess.Popen(
            ["python3", str(self.pivot_helper)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd="/",
        )

    @staticmethod
    def _read_pivot_line(proc: subprocess.Popen, prefix: str, timeout: float = 12.0) -> dict:
        if proc.stdout is None:
            return {}
        line = Harness._readline_timeout(proc.stdout, timeout)
        if not line or not line.startswith(prefix):
            return {}
        try:
            parsed = json.loads(line[len(prefix):].strip() or "{}")
        except Exception:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    @staticmethod
    def _finish_pivot_helper(proc: subprocess.Popen) -> None:
        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.write("\n")
                    proc.stdin.flush()
                except (OSError, ValueError):
                    pass
                try:
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass

    # ── authorised / unrelated direct controls ───────────────────────────────
    def run_authorized_and_unrelated(self) -> None:
        for hook in DIRECT_HOOKS:
            if hook not in self.direct_hooks:
                continue
            if hook in ("inode_setxattr", "inode_removexattr") and not self.xattr_supported:
                self.skip(f"lsm.{hook}.authorized", "filesystem lacks user xattr support")
                self.skip(f"lsm.{hook}.unrelated", "filesystem lacks user xattr support")
                continue
            auth_ok = False
            auth_detail = ""
            unrel_ok = False
            unrel_detail = ""
            try:
                if hook == "file_open":
                    child = self.run_child("open_rw", str(self.targets[hook]))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')} errno={child.get('errno')}"
                    res = attempt(lambda: self._open_close(self.control_file, os.O_RDWR))
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated open O_RDWR allowed"
                elif hook == "mmap_file":
                    child = self.run_child("mmap", str(self.targets[hook]))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')} errno={child.get('errno')}"
                    res = attempt(lambda: self._mmap_unmap(self.control_file))
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated mmap PROT_READ allowed"
                elif hook == "inode_unlink":
                    probe = self.guard_root / "unlink.auth.probe"
                    child = self.run_child("unlink", str(probe))
                    gone = self._child_absent(probe)
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and gone
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} "
                        f"errno={child.get('errno')} stat_absent={gone}"
                    )
                    plain = self.control_dir / "unlink.plain"
                    plain.write_bytes(b"x")
                    res = attempt(lambda: os.unlink(plain))
                    unrel_ok = is_success(res) and not plain.exists()
                    unrel_detail = "unrelated unlink allowed and removed"
                elif hook == "inode_rename":
                    auth_src = self.guard_root / "rename.auth.src"
                    auth_dst = self.guard_root / "rename.auth.dst"
                    child = self.run_child("rename", str(auth_src), str(auth_dst))
                    src_absent = self._child_absent(auth_src)
                    dst_ok = self._child_stat_ok(auth_dst, self.inodes[hook])
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and src_absent
                        and dst_ok
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} src_absent={src_absent} "
                        f"dst_ino_ok={dst_ok}"
                    )
                    unrel_src = self.control_dir / "rename.plain"
                    unrel_dst = self.control_dir / "rename.plain.moved"
                    unrel_src.write_bytes(b"y")
                    res = attempt(lambda: os.rename(unrel_src, unrel_dst))
                    unrel_ok = is_success(res) and unrel_dst.exists()
                    unrel_detail = "unrelated rename allowed"
                elif hook == "inode_link":
                    probe = self.guard_root / "link.auth.probe"
                    child = self.run_child(
                        "link_unlink", str(self.targets[hook]), str(probe)
                    )
                    absent = self._child_absent(probe)
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and absent
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} probe_absent={absent}"
                    )
                    unrel = self.control_dir / "link.plain"
                    res = attempt(lambda: os.link(self.control_file, unrel))
                    if is_success(res) and unrel.exists():
                        os.unlink(unrel)
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated hardlink allowed"
                elif hook == "inode_setattr":
                    child = self.run_child("setattr", str(self.targets[hook]))
                    st = self._child_stat(self.targets[hook])
                    st_ok = (
                        st.get("uid") == AUTHORIZED_UID
                        and st.get("ok") is True
                        and st.get("ino") == self.inodes[hook]
                        and st.get("mode") == 0o640
                        and st.get("size") == 4
                    )
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and st_ok
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} "
                        f"mode={oct(st.get('mode', 0))} size={st.get('size')} stat_ok={st_ok}"
                    )
                    unrel = self.control_dir / "setattr.plain"
                    unrel.write_bytes(b"control-setattr")
                    res = attempt(lambda: (os.chmod(unrel, 0o640), os.truncate(unrel, 4)))
                    st2 = os.stat(unrel)
                    unrel_ok = (
                        is_success(res)
                        and (st2.st_mode & 0o777) == 0o640
                        and st2.st_size == 4
                    )
                    unrel_detail = "unrelated chmod+truncate allowed"
                elif hook == "file_permission":
                    child = self.run_child("fd_rw", str(self.targets[hook]))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')} errno={child.get('errno')}"
                    assert self.control_fd is not None
                    res = attempt(
                        lambda: (
                            self._expect_bytes(os.pread(self.control_fd, 4, 0), b"CONT"),
                            self._expect_int(os.pwrite(self.control_fd, b"C", 0), 1),
                        )
                    )
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated pre-opened fd read+write allowed"
                elif hook == "file_mprotect":
                    child = self.run_child("mprotect", str(self.targets[hook]))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')} errno={child.get('errno')}"
                    res = attempt(lambda: self._mprotect_unrelated())
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated mmap+mprotect allowed" if unrel_ok else f"ref={res[1]}"
                elif hook == "inode_rmdir":
                    ancestor = self.guard_root / "rmdir_ancestor"
                    child = self.run_child("rmdir", str(ancestor))
                    st_ok = self._child_stat_ok(ancestor, self.inodes[hook]) and self._child_stat_ok(
                        self.targets[hook], self.inode_rmdir_inside_ino
                    )
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is False
                        and child.get("errno") in (errno.ENOTEMPTY, errno.EEXIST)
                        and st_ok
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} "
                        f"errno={child.get('errno')} state_ok={st_ok}"
                    )
                    empty = self.control_dir / "rmdir.empty"
                    if empty.exists():
                        os.rmdir(empty)
                    empty.mkdir()
                    res = attempt(lambda: os.rmdir(empty))
                    unrel_ok = is_success(res) and not empty.exists()
                    unrel_detail = "unrelated rmdir of empty dir allowed"
                elif hook == "inode_setxattr":
                    name = "user.warden_auth"
                    child = self.run_child("setxattr", str(self.targets[hook]), name)
                    got = self.run_child("getxattr", str(self.targets[hook]), name)
                    present = (
                        got.get("uid") == AUTHORIZED_UID
                        and got.get("ok") is True
                        and got.get("value_hex") == b"1".hex()
                    )
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and present
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} errno={child.get('errno')} "
                        f"child_get={got.get('ok')} value={got.get('value_hex')}"
                    )
                    uname = "user.warden_unrel"
                    try:
                        os.removexattr(self.xattr_control, uname)
                    except OSError:
                        pass
                    res = attempt(lambda: os.setxattr(self.xattr_control, uname, b"1"))
                    try:
                        present2 = os.getxattr(self.xattr_control, uname) == b"1"
                    except OSError:
                        present2 = False
                    unrel_ok = is_success(res) and present2
                    unrel_detail = "unrelated setxattr allowed"
                elif hook == "inode_removexattr":
                    name = "user.warden_auth"
                    set_res = self.run_child("setxattr", str(self.targets[hook]), name)
                    rm_res = self.run_child("removexattr", str(self.targets[hook]), name)
                    got = self.run_child("getxattr", str(self.targets[hook]), name)
                    gone = (
                        got.get("uid") == AUTHORIZED_UID
                        and got.get("ok") is False
                        and got.get("errno") == errno.ENODATA
                    )
                    auth_ok = (
                        set_res.get("uid") == AUTHORIZED_UID
                        and set_res.get("ok") is True
                        and rm_res.get("uid") == AUTHORIZED_UID
                        and rm_res.get("ok") is True
                        and gone
                    )
                    auth_detail = (
                        f"set_ok={set_res.get('ok')} remove_ok={rm_res.get('ok')} "
                        f"get_ok={got.get('ok')} get_errno={got.get('errno')}"
                    )
                    uname = "user.warden_unrel"
                    try:
                        os.setxattr(self.xattr_control, uname, b"1")
                    except OSError:
                        pass
                    res = attempt(lambda: os.removexattr(self.xattr_control, uname))
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated removexattr allowed"
                elif hook == "file_ioctl":
                    child = self.run_child("ioctl", str(self.targets[hook]))
                    ioctl_non_guard = (
                        child.get("ok") is True
                        or child.get("errno") in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL)
                    )
                    auth_ok = child.get("uid") == AUTHORIZED_UID and ioctl_non_guard
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')} errno={child.get('errno')}"
                    assert self.control_fd is not None
                    res = attempt(lambda: self._ioctl_zero(self.control_fd))
                    unrel_ok = is_non_guard_error(res)
                    unrel_detail = f"unrelated FS_IOC_SETFLAGS(0) non-guard result={res}"
                elif hook == "inode_getattr":
                    st = self._child_stat(self.targets[hook])
                    auth_ok = (
                        st.get("uid") == AUTHORIZED_UID
                        and st.get("ok") is True
                        and st.get("ino") == self.inodes[hook]
                    )
                    auth_detail = (
                        f"uid={st.get('uid')} ok={st.get('ok')} ino={st.get('ino')} "
                        f"expected_ino={self.inodes[hook]}"
                    )
                    res = attempt(lambda: os.stat(self.control_file))
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated stat allowed"
                elif hook == "file_receive":
                    assert self.receive_fd is not None
                    res = attempt(lambda: self._scm_pass_fd(self.receive_fd, AUTHORIZED_UID))
                    auth_ok = is_success(res)
                    auth_detail = f"uid={AUTHORIZED_UID} fd_received={is_success(res)} errno={res[1]}"
                    if not is_success(res) and res[2] is not None:
                        auth_detail += f" detail={res[2]}"
                    assert self.control_fd is not None
                    res2 = attempt(lambda: self._scm_pass_fd(self.control_fd, 0))
                    unrel_ok = is_success(res2)
                    unrel_detail = "unrelated SCM_RIGHTS descriptor delivered"
            except Exception as exc:
                auth_detail = f"{auth_detail}; error={exc!r}" if auth_detail else f"error={exc!r}"
                unrel_detail = f"{unrel_detail}; error={exc!r}" if unrel_detail else f"error={exc!r}"
                auth_ok = False
                unrel_ok = False
            self.check(f"lsm.{hook}.authorized_allowed", auth_ok, auth_detail)
            self.check(f"lsm.{hook}.unrelated_allowed", unrel_ok, unrel_detail)

    @staticmethod
    def _mprotect_unrelated() -> None:
        ptr = libc.mmap(None, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
        if ptr == MAP_FAILED:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        try:
            ctypes.set_errno(0)
            if libc.mprotect(ptr, 4096, PROT_READ | PROT_WRITE) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
        finally:
            libc.munmap(ptr, 4096)

    # ── taint / process / bpf / socket hooks ────────────────────────────────
    def _wait_finding(self, start: int, pred, timeout: float = 15.0):
        assert self.sink is not None
        return self.sink.wait_matching(start, pred, timeout)

    def _count_matching(self, start: int, pred) -> int:
        assert self.sink is not None
        with self.sink.lock:
            return sum(1 for item in self.sink.findings[start:] if pred(item))

    def run_taint_phase(self, phase: str) -> None:
        denied = phase == "armed"
        sev = "high" if denied else "medium"
        ino = self.taint_key_ino
        clean_ino = self.taint_clear_ino

        # Baseline: an untainted authorised_exe actor (uid 65534, exact exe) is
        # allowed with no shadow/denial finding; denial is taint-specific.
        start = self.sink.mark()
        baseline = self.run_child("open_ro", str(self.taint_key))
        base_ok = baseline.get("uid") == AUTHORIZED_UID and baseline.get("ok") is True
        time.sleep(0.6)
        base_events = self._count_matching(
            start,
            lambda item: finding_matches(
                item, hook="open", ino=ino, denied=False, intent_token="read",
                severity="medium", actor_uid=AUTHORIZED_UID,
            ) or finding_matches(
                item, hook="open", ino=ino, denied=True, intent_token="read",
                severity="high", actor_uid=AUTHORIZED_UID,
            ),
        )
        self.check(
            f"lsm.taint.clean_authorized_exe_allowed_{phase}",
            base_ok and base_events == 0,
            f"clean authorized_exe open ok={baseline.get('ok')} unexpected_findings={base_events}",
        )

        # Unsafe exec (PR_SET_NO_NEW_PRIVS) sets taint via bprm_check_security /
        # bprm_committing_creds; direct open and forked-child open (task_alloc)
        # are denied when armed and emit shadow findings when not armed.
        start = self.sink.mark()
        try:
            res = self.run_probe_file(self.unsafe_probe, str(self.taint_key), uid=AUTHORIZED_UID)
        except Exception as exc:
            self.fail(f"lsm.bprm_check_security.unsafe_exec_taint_{phase}", repr(exc))
            self.fail(f"lsm.bprm_committing_creds.unsafe_exec_taint_{phase}", repr(exc))
            self.fail(f"lsm.task_alloc.fork_taint_propagation_{phase}", repr(exc))
            return
        direct = res.get("direct") or {}
        child = res.get("child") or {}
        expect_ok = not denied
        if expect_ok:
            direct_good = direct.get("ok") is True
            child_good = child.get("ok") is True
        else:
            direct_good = direct.get("ok") is False and direct.get("errno") == errno.EPERM
            child_good = child.get("ok") is False and child.get("errno") == errno.EPERM

        def pred(item: dict) -> bool:
            return finding_matches(
                item, hook="open", ino=ino, denied=denied, intent_token="read",
                severity=sev, actor_uid=AUTHORIZED_UID,
            )

        ev_count = 0
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            ev_count = self._count_matching(start, pred)
            if ev_count >= 2:
                break
            time.sleep(0.1)
        self.check(
            f"lsm.bprm_check_security.unsafe_exec_taint_{phase}",
            direct_good and ev_count >= 1,
            f"uid={res.get('uid')} direct={direct} findings={ev_count}",
        )
        self.check(
            f"lsm.bprm_committing_creds.unsafe_exec_taint_{phase}",
            direct_good and ev_count >= 1,
            f"unsafe-exec taint set/retained -> guarded open {'EPERM' if denied else 'allowed+shadow'}",
        )
        self.check(
            f"lsm.task_alloc.fork_taint_propagation_{phase}",
            child_good and ev_count >= 2,
            f"forked child={child} findings={ev_count}",
        )

        # task_prctl taint: root (unprotected, CAP_SYS_RESOURCE) PR_SET_MM
        # subcommand 15 (the candidate object's PR_SET_MM_EXE_FILE constant,
        # kernel PR_SET_MM_MAP_SIZE) reaches the LSM hook; open without a clean
        # exec is tainted (shadow event / armed EPERM).
        start = self.sink.mark()
        res = self.run_probe_file(self.prctl_probe, str(self.taint_clear_key), "open", uid=0)
        open_res = res.get("open") or {}
        if expect_ok:
            open_good = open_res.get("ok") is True
        else:
            open_good = open_res.get("ok") is False and open_res.get("errno") == errno.EPERM
        finding = self._wait_finding(
            start,
            lambda item: finding_matches(
                item, hook="open", ino=clean_ino, denied=denied, intent_token="read",
                severity=sev, actor_uid=0, authorized_uid=0,
            ),
        )
        self.check(
            f"lsm.task_prctl.prctl_mm_taints_tgid_{phase}",
            res.get("prctl_denied") is False and open_good and finding is not None,
            f"prctl_rc={res.get('prctl_rc')} prctl_errno={res.get('prctl_errno')} "
            f"open={open_res} finding={finding is not None}",
        )

        # A clean exec (no no_new_privs, not traced) clears taint in
        # bprm_committing_creds, so the post-exec open is allowed even armed.
        res = self.run_probe_file(self.prctl_probe, str(self.taint_clear_key), "exec_open", uid=0)
        inner = res.get("open") or {}
        self.check(
            f"lsm.bprm_committing_creds.clean_exec_clears_taint_{phase}",
            res.get("prctl_denied") is False and inner.get("ok") is True,
            f"prctl_rc={res.get('prctl_rc')} prctl_errno={res.get('prctl_errno')} "
            f"post_clean_exec_open={inner}",
        )

        # Protected-tgid task_prctl: run the probe through the copied
        # `prot-python` executable named in [[protect.targets]] exe, as root so
        # the kernel capability check passes and the LSM verdict is observable
        # in both states.  The child must be alive and synced by SIGHUP before
        # it calls the PR_SET_MM subcommand.
        name = (
            "lsm.task_prctl.protected_tgid_denied_armed"
            if denied
            else "lsm.task_prctl.protected_tgid_shadow_allowed"
        )
        proc: subprocess.Popen | None = None
        try:
            proc = subprocess.Popen(
                [
                    self.prot_python,
                    str(self.prctl_probe),
                    str(self.taint_clear_key),
                    "protected_wait",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                cwd="/",
                start_new_session=True,
            )
            ready_line = self._readline_timeout(proc.stdout, 12.0) if proc.stdout else None
            ready_ok = (ready_line or "").strip().startswith("READY")
            reloaded = self.reload_arm(denied) if ready_ok else False
            res_prot: dict = {}
            if ready_ok and reloaded and proc.stdin is not None:
                proc.stdin.write("go\n")
                proc.stdin.flush()
                line = self._readline_timeout(proc.stdout, 12.0) if proc.stdout else None
                if line:
                    try:
                        res_prot = json.loads(line)
                    except ValueError:
                        res_prot = {"error": line}
            if denied:
                prot_ok = reloaded and res_prot.get("prctl_denied") is True
            else:
                prot_ok = reloaded and res_prot.get("prctl_denied") is False
            self.check(
                name,
                prot_ok,
                f"exe={self.prot_python} ready={ready_ok} reloaded={reloaded} "
                f"prctl_rc={res_prot.get('prctl_rc')} "
                f"prctl_errno={res_prot.get('prctl_errno')} result={res_prot}",
            )
        except Exception as exc:
            self.fail(name, f"protected task_prctl probe error: {exc!r}")
        finally:
            if proc is not None:
                try:
                    self._finish_pivot_helper(proc)
                except Exception:
                    pass

    def _ptrace_call(self, request: int, pid: int, addr: int = 0, data: int = 0) -> tuple[int, int]:
        ctypes.set_errno(0)
        rc = libc.ptrace(ctypes.c_int(request), ctypes.c_int(pid),
                         ctypes.c_void_p(addr), ctypes.c_void_p(data))
        return rc, ctypes.get_errno()

    def _wait_child_settled(self, proc: subprocess.Popen, timeout: float = 6.0) -> str:
        """Wait until the helper has exec'd (comm is python/sleep), not setpriv."""
        deadline = time.monotonic() + timeout
        comm = ""
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                comm = Path(f"/proc/{proc.pid}/comm").read_text(
                    encoding="utf-8", errors="replace"
                ).strip()
            except OSError:
                comm = ""
            if comm.startswith("python") or comm in ("sleep", "prot-python"):
                return comm
            time.sleep(0.05)
        return comm

    def run_process_phase(self, phase: str) -> None:
        denied = phase == "armed"

        # ptrace_access_check: root attaches to a protected uid-65534 target.
        child = self.spawn_child(AUTHORIZED_UID)
        try:
            comm = self._wait_child_settled(child)
            reloaded = self.reload_arm(denied) if child.poll() is None else False
            if child.poll() is None and reloaded:
                rc, err = self._ptrace_call(PTRACE_ATTACH, child.pid)
                attached = rc == 0
                if attached:
                    time.sleep(0.2)
                    self._ptrace_call(PTRACE_DETACH, child.pid)
                if denied:
                    ok = (rc == -1 and err == errno.EPERM)
                    detail = f"comm={comm} reloaded={reloaded} ptrace_attach rc={rc} errno={err}"
                else:
                    ok = attached
                    detail = f"comm={comm} reloaded={reloaded} ptrace_attach shadow rc={rc} errno={err}"
            else:
                ok = False
                detail = f"comm={comm} child_poll={child.poll()} reloaded={reloaded}"
            self.check(f"lsm.ptrace_access_check.protected_target_{phase}", ok, detail)
        finally:
            self.stop_child(child)

        # Unprotected control target: root /bin/sleep, whose exe is neither a
        # configured protect target nor in authorized_exe_storage.
        if denied:
            child = self.spawn_sleep(0)
            try:
                comm = self._wait_child_settled(child)
                if child.poll() is None:
                    rc, err = self._ptrace_call(PTRACE_ATTACH, child.pid)
                    attached = rc == 0
                    if attached:
                        time.sleep(0.2)
                        self._ptrace_call(PTRACE_DETACH, child.pid)
                    self.check(
                        "lsm.ptrace_access_check.unrelated_allowed_armed",
                        attached,
                        f"comm={comm} unprotected root target ptrace_attach rc={rc} errno={err}",
                    )
                else:
                    self.check(
                        "lsm.ptrace_access_check.unrelated_allowed_armed",
                        False,
                        f"unprotected sleep target exited early comm={comm}",
                    )
            finally:
                self.stop_child(child)

        # ptrace_traceme: protected calling child (uid 65534) vs unprotected root.
        # The protected child announces READY before the SIGHUP sync, then calls
        # PTRACE_TRACEME only after the parent sends "go".
        name = f"lsm.ptrace_traceme.protected_child_{phase}"
        proc: subprocess.Popen | None = None
        try:
            cmd = self._setpriv_prefix(AUTHORIZED_UID) + ["python3", str(self.traceme_probe)]
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                cwd="/",
                start_new_session=True,
            )
            ready_line = self._readline_timeout(proc.stdout, 12.0) if proc.stdout else None
            ready_ok = (ready_line or "").strip().startswith("READY")
            reloaded = self.reload_arm(denied) if ready_ok else False
            res_tr: dict = {}
            if ready_ok and reloaded and proc.stdin is not None:
                proc.stdin.write("go\n")
                proc.stdin.flush()
                line = self._readline_timeout(proc.stdout, 12.0) if proc.stdout else None
                if line:
                    try:
                        res_tr = json.loads(line)
                    except ValueError:
                        res_tr = {"error": line}
            if denied:
                tr_ok = (
                    reloaded
                    and res_tr.get("uid") == AUTHORIZED_UID
                    and res_tr.get("ok") is False
                    and res_tr.get("errno") == errno.EPERM
                )
            else:
                tr_ok = (
                    reloaded
                    and res_tr.get("uid") == AUTHORIZED_UID
                    and res_tr.get("ok") is True
                )
            self.check(
                name,
                tr_ok,
                f"ready={ready_ok} reloaded={reloaded} result={res_tr}",
            )
        except Exception as exc:
            self.fail(name, f"ptrace_traceme probe error: {exc!r}")
        finally:
            if proc is not None:
                try:
                    self._finish_pivot_helper(proc)
                except Exception:
                    pass
        if denied:
            res_ctrl = self.run_child("traceme", uid=0)
            self.check(
                "lsm.ptrace_traceme.unrelated_allowed_armed",
                res_ctrl.get("ok") is True,
                f"unprotected root child ok={res_ctrl.get('ok')} errno={res_ctrl.get('errno')}",
            )

        # task_kill: signals to a protected uid-65534 child.
        child = self.spawn_child(AUTHORIZED_UID)
        try:
            comm = self._wait_child_settled(child)
            reloaded = self.reload_arm(denied) if child.poll() is None else False
            if child.poll() is not None or not reloaded:
                self.fail(
                    "lsm.task_kill.protected_fatal_denied_armed"
                    if denied
                    else "lsm.task_kill.protected_fatal_shadow_allowed",
                    f"comm={comm} child_poll={child.poll()} reloaded={reloaded}",
                )
            elif denied:
                ok_term, err_term = self.send_signal(child.pid, signal.SIGTERM)
                ok_kill, err_kill = self.send_signal(child.pid, signal.SIGKILL)
                ok_cont, err_cont = self.send_signal(child.pid, signal.SIGCONT)
                alive = child.poll() is None
                self.check(
                    "lsm.task_kill.protected_fatal_denied_armed",
                    (not ok_term and err_term == errno.EPERM
                     and not ok_kill and err_kill == errno.EPERM and alive),
                    f"comm={comm} SIGTERM ok={ok_term} errno={err_term}; "
                    f"SIGKILL ok={ok_kill} errno={err_kill}; alive={alive}",
                )
                self.check(
                    "lsm.task_kill.benign_sigcont_allowed_armed",
                    ok_cont and alive,
                    f"SIGCONT ok={ok_cont} errno={err_cont}; alive={alive}",
                )
            else:
                ok_term, err_term = self.send_signal(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=5)
                    died = child.poll() is not None
                except Exception:
                    died = False
                self.check(
                    "lsm.task_kill.protected_fatal_shadow_allowed",
                    ok_term and died,
                    f"comm={comm} SIGTERM ok={ok_term} errno={err_term}; died={died}",
                )
        finally:
            self.stop_child(child)

        if denied:
            child = self.spawn_sleep(0)
            try:
                comm = self._wait_child_settled(child)
                if child.poll() is None:
                    ok_term, err_term = self.send_signal(child.pid, signal.SIGTERM)
                    try:
                        child.wait(timeout=5)
                        died = child.poll() is not None
                    except Exception:
                        died = False
                    self.check(
                        "lsm.task_kill.unrelated_allowed_armed",
                        ok_term and died,
                        f"comm={comm} unprotected root /bin/sleep SIGTERM ok={ok_term} "
                        f"errno={err_term}; died={died}",
                    )
                else:
                    self.check(
                        "lsm.task_kill.unrelated_allowed_armed",
                        False,
                        f"unprotected sleep target exited early comm={comm}",
                    )
            finally:
                self.stop_child(child)

    # ── raw BPF syscall helpers ─────────────────────────────────────────────
    def _bpf_call(self, cmd: int, attr, size: int) -> tuple[int, int]:
        libc.syscall.restype = ctypes.c_long
        ctypes.set_errno(0)
        rc = libc.syscall(
            ctypes.c_long(321),
            ctypes.c_int(cmd),
            ctypes.c_void_p(ctypes.addressof(attr)),
            ctypes.c_size_t(size),
        )
        if rc < 0:
            return -1, ctypes.get_errno()
        return int(rc), 0

    def _bpf_new_map(self) -> int:
        # union bpf_attr for BPF_MAP_CREATE: map_type, key_size, value_size,
        # max_entries (first 16 bytes).
        attr = (ctypes.c_ubyte * 16)()
        struct.pack_into("<IIII", attr, 0, BPF_MAP_TYPE_ARRAY, 4, 4, 1)
        fd, err = self._bpf_call(BPF_MAP_CREATE, attr, 16)
        if fd < 0:
            raise OSError(err, os.strerror(err))
        return fd

    def _bpf_freeze_map(self, fd: int) -> tuple[int, int]:
        attr = (ctypes.c_ubyte * 4)()
        struct.pack_into("<I", attr, 0, fd)
        return self._bpf_call(BPF_MAP_FREEZE, attr, 4)

    @staticmethod
    def _hex_buf(hex_text: str):
        raw = bytes.fromhex(hex_text)
        return (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)

    def _bpf_update(
        self, fd: int, key_hex: str, value_hex: str, flags: int = 0
    ) -> tuple[int, int]:
        # union bpf_attr for BPF_MAP_UPDATE_ELEM: map_fd u32, pad 4, key ptr,
        # value ptr, flags (32 bytes).  Real key/value buffers of 4 bytes each.
        key = self._hex_buf(key_hex)
        value = self._hex_buf(value_hex)
        attr = (ctypes.c_ubyte * 32)()
        struct.pack_into(
            "<I4xQQQ",
            attr,
            0,
            fd,
            ctypes.addressof(key),
            ctypes.addressof(value),
            flags,
        )
        return self._bpf_call(BPF_MAP_UPDATE_ELEM, attr, 32)

    def _bpf_cmd_zero_attr(self, cmd: int) -> tuple[int, int]:
        attr = (ctypes.c_ubyte * 16)()
        return self._bpf_call(cmd, attr, 16)

    def _bpf_fd_by_id(self, map_id: int) -> tuple[int, int]:
        # BPF_MAP_GET_FD_BY_ID: map_id u32 + open_flags/pad u32 (8 bytes raw).
        attr = (ctypes.c_ubyte * 8)()
        struct.pack_into("<II", attr, 0, map_id, 0)
        return self._bpf_call(BPF_MAP_GET_FD_BY_ID, attr, 8)

    def _warden_map_id(self) -> int | None:
        assert self.agent is not None
        pid = self.agent.pid
        fd_dir = Path(f"/proc/{pid}/fd")
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            return None
        for fd_entry in fds:
            try:
                target = os.readlink(fd_entry)
                if target != "anon_inode:bpf-map":
                    continue
                info = Path(f"/proc/{pid}/fdinfo/{fd_entry.name}").read_text(
                    encoding="utf-8", errors="replace"
                )
            except OSError:
                continue
            match = re.search(r"^map_id:\s*(\d+)", info, re.MULTILINE)
            if match:
                return int(match.group(1))
        return None

    def run_bpf_phase(self, phase: str) -> None:
        denied = phase == "armed"
        # lsm/bpf_map: foreign write-capable access (GET_FD_BY_ID opens with
        # write intent) to a Warden-owned map is EPERM in BOTH shadow and armed
        # mode (W8-HI-01), with a critical BPFLOAD finding bpf_cmd=2.
        map_id = self._warden_map_id()
        if map_id is None:
            self.fail(
                f"lsm.bpf_map.warden_map_inventory_{phase}",
                "no Warden bpf-map fd found in /proc/<pid>/fd",
            )
        else:
            assert self.sink is not None
            start = self.sink.mark()
            rc, err = self._bpf_fd_by_id(map_id)
            if rc >= 0:
                try:
                    os.close(rc)
                except OSError:
                    pass
            finding = self._wait_finding(
                start, lambda item: bpf_finding_matches(item, cmd=BPF_MAP_UPDATE_ELEM)
            )
            self.check(
                f"lsm.bpf_map.foreign_map_write_denied_{phase}",
                rc < 0 and err == errno.EPERM,
                f"map_id={map_id} foreign BPF_MAP_GET_FD_BY_ID rc={rc} errno={err}",
            )
            self.check(
                f"lsm.bpf_map.foreign_map_write_event_{phase}",
                finding is not None,
                "BPFLOAD finding bpf_cmd=2 emitted"
                if finding is not None
                else "no BPFLOAD bpf_cmd=2 finding",
            )

        # Unrelated map update succeeds (not a Warden-owned map).
        try:
            own = self._bpf_new_map()
        except OSError as exc:
            self.skip(f"lsm.bpf_map.unrelated_allowed_{phase}", f"map create failed: {exc}")
        else:
            try:
                rc, err = self._bpf_update(own, "00000000", "2a000000", 0)
                self.check(
                    f"lsm.bpf_map.unrelated_allowed_{phase}",
                    rc == 0,
                    f"non-Warden map update rc={rc} errno={err}",
                )
            finally:
                os.close(own)

        # lsm/bpf: BPF_MAP_FREEZE on a harness-owned map (telemetry in shadow,
        # EPERM armed), and lifecycle command BPF_LINK_DETACH gated the same way.
        try:
            own = self._bpf_new_map()
        except OSError as exc:
            self.skip(f"lsm.bpf.freeze_{phase}", f"map create failed: {exc}")
        else:
            try:
                assert self.sink is not None
                start = self.sink.mark()
                rc, err = self._bpf_freeze_map(own)
                finding = self._wait_finding(
                    start, lambda item: bpf_finding_matches(item, cmd=BPF_MAP_FREEZE)
                )
                if denied:
                    ok = rc < 0 and err == errno.EPERM
                else:
                    ok = rc == 0
                self.check(
                    f"lsm.bpf.map_freeze_{phase}",
                    ok,
                    f"BPF_MAP_FREEZE rc={rc} errno={err}",
                )
                self.check(
                    f"lsm.bpf.map_freeze_event_{phase}",
                    finding is not None,
                    "BPFLOAD finding bpf_cmd=22 emitted"
                    if finding is not None
                    else "no BPFLOAD bpf_cmd=22 finding",
                )
            finally:
                os.close(own)

        assert self.sink is not None
        start = self.sink.mark()
        rc, err = self._bpf_cmd_zero_attr(BPF_LINK_DETACH)
        finding = self._wait_finding(
            start, lambda item: bpf_finding_matches(item, cmd=BPF_LINK_DETACH)
        )
        if denied:
            ok = rc < 0 and err == errno.EPERM
            detail = f"BPF_LINK_DETACH rc={rc} errno={err}"
        else:
            ok = not (rc < 0 and err == errno.EPERM)
            detail = f"BPF_LINK_DETACH shadow kernel-error rc={rc} errno={err} (not guard EPERM)"
        self.check(f"lsm.bpf.link_detach_{phase}", ok, detail)
        self.check(
            f"lsm.bpf.link_detach_event_{phase}",
            finding is not None,
            "BPFLOAD finding bpf_cmd=34 emitted"
            if finding is not None
            else "no BPFLOAD bpf_cmd=34 finding",
        )

    def _has_cap(self, bit: int) -> bool:
        try:
            for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("CapEff:"):
                    return (int(line.split()[1], 16) >> bit) & 1 == 1
        except (OSError, ValueError, IndexError):
            pass
        return False

    def run_socket_phase(self, phase: str) -> None:
        if not self._has_cap(13):  # CAP_NET_RAW
            self.skip(f"lsm.socket_create.no_containment_allowed_{phase}",
                      "CAP_NET_RAW absent; AF_PACKET create cannot distinguish guard from capability")
            return
        def attempt_raw() -> None:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            s.close()
        res = attempt(attempt_raw)
        self.check(
            f"lsm.socket_create.no_containment_allowed_{phase}",
            is_success(res),
            f"AF_PACKET SOCK_RAW without containment {'allowed' if is_success(res) else f'errno={res[1]}'}",
        )
        if phase == "armed":
            self.record_not_run(
                "lsm.socket_create.containment_armed_denied",
                "CFG_CONTAINMENT_ARM is set only through the signed containment control path; not engaged by this local harness",
            )

    # ── armed unrelated mount control ───────────────────────────────────────
    def run_unrelated_mount_armed(self) -> None:
        def op() -> None:
            mount_bind(self.bind_src, self.unrelated_mount)
            if not is_mounted(self.unrelated_mount):
                raise OSError(errno.EIO, "unrelated mount did not appear")
            umount2(self.unrelated_mount)

        res = attempt(op)
        self.check(
            "lsm.sb_mount.unrelated_allowed_armed",
            is_success(res),
            "unrelated mount+umount under /root allowed while armed"
            if is_success(res)
            else f"errno={res[1]}",
        )

    # ── preconditions / attachments / main flow ─────────────────────────────
    def check_preconditions(self) -> bool:
        try:
            lsm = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8").strip()
        except OSError:
            lsm = ""
        self.lsm = lsm
        if os.geteuid() != 0:
            self.skip("lsm.environment", "not root")
            return False
        tokens = [part.strip() for part in lsm.split(",") if part.strip()]
        if "bpf" not in tokens:
            self.skip(
                "lsm.environment",
                f"the bpf LSM is not active (lsm={lsm or 'unreadable'})",
            )
            return False
        if shutil.which("python3") is None or shutil.which("setpriv") is None:
            self.skip("lsm.environment", "python3 or setpriv missing")
            return False
        try:
            competing = subprocess.run(
                ["pgrep", "-x", "warden"], capture_output=True, text=True, timeout=5
            )
            if competing.returncode == 0 and competing.stdout.strip():
                self.skip(
                    "lsm.environment",
                    f"another warden process is already running: {competing.stdout.strip()}",
                )
                return False
        except Exception:
            pass
        self.pass_(
            "lsm.environment",
            f"root, active bpf LSM, python3, setpriv, no competing agent; "
            f"kernel={self.kernel} lsm={lsm}",
        )
        if not os.access(self.bin, os.X_OK):
            self.skip("lsm.artifact_identity", f"{self.bin} is not executable")
            return False
        try:
            artifact_sha = self._sha256(self.bin)
        except OSError as exc:
            self.skip("lsm.artifact_identity", f"cannot hash {self.bin}: {exc}")
            return False
        if artifact_sha != EXPECTED_SHA:
            self.skip(
                "lsm.artifact_identity",
                f"warden sha256 {artifact_sha} != expected {EXPECTED_SHA}",
            )
            return False
        self.pass_(
            "lsm.artifact_identity",
            f"warden sha256={artifact_sha} matches the rc.14 qualification candidate",
        )
        return True

    def check_attachments(self) -> bool:
        log_text = self.log.read_text(encoding="utf-8", errors="replace")
        dual_patterns = {
            "inode_setattr": r"warden_guard_inode_setattr(?:_legacy)?",
            "inode_setxattr": r"warden_guard_inode_setxattr(?:_legacy)?",
            "inode_removexattr": r"warden_guard_inode_removexattr(?:_legacy)?",
            "bpf": r"warden_guard_bpf(?:_kernel)?",
        }
        selected: dict[str, str] = {}
        btf_problems: list[str] = []
        for hook, allowed_re in dual_patterns.items():
            match = re.search(
                rf"enforce: BTF selected (\S+) for lsm/{re.escape(hook)}\b",
                log_text,
            )
            if match is None:
                btf_problems.append(f"{hook}=missing")
                continue
            actual = match.group(1)
            selected[hook] = actual
            if re.fullmatch(allowed_re, actual) is None:
                btf_problems.append(f"{hook}={actual} (unexpected variant)")
        self.check(
            "lsm.agent.btf_selected",
            not btf_problems,
            "; ".join(f"{h}={selected.get(h, '?')}" for h in dual_patterns)
            if not btf_problems
            else f"BTF selection problems: {'; '.join(btf_problems)}",
        )

        base_missing: list[str] = []
        for prog, _hook in BASE_PROGRAMS:
            if not re.search(
                rf"lsm hook {re.escape(prog)}: ATTACHED\b", log_text
            ):
                base_missing.append(prog)
        if "inode_setattr" not in selected:
            base_missing.append("BTF-selected inode_setattr variant")
        self.check(
            "lsm.agent.base_lsm_hooks",
            not base_missing,
            f"all {len(BASE_PROGRAMS)} base guarded-file hooks ATTACHED"
            if not base_missing
            else f"missing/not attached: {', '.join(base_missing)}",
        )

        critical_missing: list[str] = []
        for prog, hook in ADDITIVE_PROGRAMS:
            if hook in dual_patterns:
                actual = selected.get(hook)
                if actual is None:
                    critical_missing.append(f"lsm/{hook} (no BTF-selected variant)")
                    continue
                if re.fullmatch(dual_patterns[hook], actual) is None:
                    critical_missing.append(f"lsm/{hook} (unexpected variant {actual})")
                    continue
            else:
                actual = prog
            if not re.search(
                rf"enforce: attached critical additive {re.escape(actual)} on "
                rf"lsm/{re.escape(hook)}\b",
                log_text,
            ):
                critical_missing.append(f"{actual} on lsm/{hook}")
        self.check(
            "lsm.agent.critical_lsm_hooks",
            not critical_missing,
            f"all {len(ADDITIVE_PROGRAMS)} critical additive LSM hooks attached"
            if not critical_missing
            else f"missing/not attached: {', '.join(critical_missing)}",
        )

        if btf_problems or base_missing or critical_missing:
            return False

        optional_attached: dict[str, bool] = {}
        for prog, hook in OPTIONAL_PROGRAMS:
            attached = bool(
                re.search(
                    rf"enforce: attached optional {re.escape(prog)} on "
                    rf"lsm/{re.escape(hook)}\b",
                    log_text,
                )
            )
            optional_attached[hook] = attached
            if attached:
                self.pass_(
                    f"lsm.{hook}.optional_attached",
                    f"{prog} attached on lsm/{hook}",
                )
            else:
                self.skip(
                    f"lsm.{hook}.optional_attached",
                    f"optional {prog} on lsm/{hook} unavailable in debug log",
                )
        self.optional_file_receive = optional_attached.get("file_receive", False)
        self.direct_hooks = [
            hook
            for hook in DIRECT_HOOKS
            if hook != "file_receive" or optional_attached.get(hook, False)
        ]
        return True

    def run(self) -> int:
        self.out.mkdir(parents=True, exist_ok=True)
        self.say(
            f"base={self.base} guard_root={self.guard_root} "
            f"started={time.strftime('%Y-%m-%dT%H:%M:%S%z')}"
        )
        if not self.check_preconditions():
            self.say("PRECONDITION_BLOCKED")
            return 2
        self.say(f"kernel={self.kernel} lsm={self.lsm}")

        self.sink = Sink()
        self.setup()
        self.open_persistent_fds()
        self.say(f"sink_port={self.sink.port}")

        # Config check in both states with the local sink active.
        self.write_cfg(False)
        check_shadow = subprocess.run(
            [self.bin, "--config", str(self.cfg), "--check", "--strict"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.check(
            "lsm.config.shadow_check",
            check_shadow.returncode == 0,
            "warden --config ... --check --strict accepted arm=false"
            if check_shadow.returncode == 0
            else (check_shadow.stdout + check_shadow.stderr)[-300:],
        )
        self.write_cfg(True)
        check_armed = subprocess.run(
            [self.bin, "--config", str(self.cfg), "--check", "--strict"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.check(
            "lsm.config.armed_check",
            check_armed.returncode == 0,
            "warden --config ... --check --strict accepted arm=true"
            if check_armed.returncode == 0
            else (check_armed.stdout + check_armed.stderr)[-300:],
        )
        if check_shadow.returncode != 0 or check_armed.returncode != 0:
            return 1

        # Phase 1: shadow (arm=false).
        self.write_cfg(False)
        self.start_agent("shadow")
        ready = self.wait_startup(180.0)
        self.check(
            "lsm.agent.shadow_start",
            ready,
            "startup staged guarded inodes and entered event loop with arm=false"
            if ready
            else "startup staging/event-loop markers missing in warden.log",
        )
        if not ready:
            self.say("=== warden.log tail ===")
            try:
                self.say(self.log.read_text(encoding="utf-8", errors="replace")[-4000:])
            except OSError:
                pass
            return 1
        if not self.check_attachments():
            self.say("=== attachment verification failed ===")
            return 1

        self.prepare_shadow()
        self.run_direct_phase("shadow", False)
        self.run_mount_phase("shadow")
        self.run_pivot_shadow()
        self.run_taint_phase("shadow")
        self.run_process_phase("shadow")
        self.run_bpf_phase("shadow")
        self.run_socket_phase("shadow")
        self.say("shadow_phase=complete")

        # Prepare armed probes while still shadow, then SIGHUP arm=true.
        self.prepare_armed_probes()
        armed_reloaded = self.reload_arm(True)
        self.check(
            "lsm.reload.arm_true",
            armed_reloaded,
            "SIGHUP reload reported guarding with arm=true"
            if armed_reloaded
            else "no arm=true guarding line after SIGHUP",
        )
        if not armed_reloaded:
            return 1

        # Phase 2: armed (arm=true).
        self.run_direct_phase("armed", True)
        self.run_mount_phase("armed")
        self.run_pivot_armed()
        self.run_taint_phase("armed")
        self.run_process_phase("armed")
        self.run_bpf_phase("armed")
        self.run_socket_phase("armed")
        self.run_authorized_and_unrelated()
        self.run_unrelated_mount_armed()

        # Phase 3: SIGHUP arm=false (disarm).
        disarm_reloaded = self.reload_arm(False)
        self.check(
            "lsm.reload.arm_false",
            disarm_reloaded,
            "SIGHUP reload reported guarding with arm=false"
            if disarm_reloaded
            else "no arm=false guarding line after SIGHUP",
        )
        if not disarm_reloaded:
            return 1
        self.run_pivot_disarm_cleanup()
        self.prepare_disarm()
        self.run_direct_phase("disarm", False)
        self.run_mount_phase("disarm")
        self.run_pivot_disarm()

        # Verify the pre-opened permission descriptor's payload after disarm.
        assert self.perm_fd is not None
        expected = self.perm_payload
        try:
            os.lseek(self.perm_fd, 0, os.SEEK_SET)
            got = os.read(self.perm_fd, len(expected))
            content_ok = got == expected
        except OSError:
            content_ok = False
        self.check(
            "lsm.file_permission.content_intact",
            content_ok,
            "guarded payload readable and unchanged through pre-opened fd after disarm"
            if content_ok
            else "payload read through pre-opened fd did not match after disarm",
        )

        try:
            self.save_evidence()
        except Exception as exc:
            self.say(f"evidence save warning: {exc!r}")
        self.say(
            f"executed_passed={self.passed} executed_failed={self.failed} "
            f"blocked={self.blocked}"
        )
        self.say("RESULT thirty-hook-matrix DONE")
        return 0 if self.failed == 0 else 1


def main() -> int:
    outdir = sys.argv[1] if len(sys.argv) > 1 else None
    harness = Harness(outdir)
    rc = 1
    try:
        rc = harness.run()
    except Exception as exc:
        harness.fail("lsm.harness_exception", f"{exc!r}\n{traceback.format_exc()[-2000:]}")
        rc = 1
    finally:
        harness.cleanup()
    if harness.blocked:
        return 2
    if harness.failed:
        return 1
    return 0 if rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
