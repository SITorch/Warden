#!/usr/bin/env python3
"""RC9-PRE-FIX-2026-12-22 Phase 4 custom FP/FN corpus driver.

PRE_FIX_DISCOVERY - NOT QUALIFICATION (continuation A2 legacy-signature compatibility mode)

Runs inside disposable VM w-rc9-campaign as root against the frozen rc.9
artifact and the pre-pinned Phase 4 policies. It executes A1-A14 / B1-B11 as
fresh-daemon units, captures raw journal + HTTP sink evidence, and emits
results.json/metrics.json with exact counts and Wilson 95% intervals. It never
qualifies a rebuilt object and never edits the pinned source policies.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EVIDENCE_CLASS = ("PRE_FIX_DISCOVERY — NOT QUALIFICATION "
                  "(continuation A2 legacy-signature compatibility mode)")
ARTIFACT_SHA = "93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4"
OBJECT_SHA = "c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6"
SOURCE_DIGEST = "2b64f01ccdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3"
CLOUD_SHA = "1a362e95ec7ab959465a2dea4e1625f978437d0042e3eee0db753932c165ed65"
PINS = {
    "detect.toml": "d2fb8cf11dc0a1609f15605d316c22b81f8f0d0c73d23319605c7000542aedc2",
    "egress.toml": "94c9af67220de4e885d0686c1817b11bd547f5a7cb15c45446e040b9de0fc5e6",
    "lsm.toml": "2982417a01f572cc9e9ef6ed57f60a7ebb17a27d96411ec3a352943e619afc53",
    "lsm_shadow.toml": "0012b73998cc81292253520426a524c315d64562851af1676c32ba272f70e4d9",
    "respond.toml": "4d00b5db254e72129e9d26415b8e15b69aca3dda800814412f95100af321bef8",
    "respond_privilege_escalation.toml": "639332a8c6d19e8bffd9982afc7ed14b20f30adae4dddb09c38286068c0ecb62",
    "respond_ransomware.toml": "29a72f98ceeb07578efb905437d397a707ba60f8e9238dfa21782efd34f190ff",
    "respond_reverse_shell.toml": "891be5c1609b8989fd23f3eed1ed5b3592c359ee50708f86cf3f2eb6a8c734b2",
}

P4 = Path("/tmp/warden-p4")
HELPER = P4 / "bin" / "p4helper"
VICTIM = P4 / "victim"
GUARD_KEY = P4 / "guard.key"
CANARY = P4 / "p4_canary.txt"
PERSIST_DIR = P4 / "p4_persist"
MOUNT_SRC = P4 / "mount_src"
MOUNT_DST = P4 / "mount_dst"
UNRELATED = P4 / "unrelated_b6.txt"
B4_FILE = P4 / "unwatched_b4.txt"
APP_CG = Path("/sys/fs/cgroup/warden_p4_app")
SIB_CG = Path("/sys/fs/cgroup/warden_p4_sibling")
WORK_CFG = Path("/root/warden-p4-units")
SINK_ADDR = ("127.0.0.1", 47811)
SINK_PATH = "/api/v1/ingest/findings"
SINK_KEY = "warden-p4-local-sink-key"
SINK_SCHEMA = "warden.host-finding.v1"
LISTEN_PORTS = (47898, 47899)
AUTHORIZED_UID = 65534

P4HELPER_C = r'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void out(const char *op, int ok, int err) {
    long fu = syscall(SYS_setfsuid, (uid_t)-1);
    printf("{\"op\":\"%s\",\"uid\":%d,\"fsuid\":%ld,\"ok\":%s,\"errno\":%d}\n",
           op, (int)getuid(), fu, ok ? "true" : "false", err);
    fflush(stdout);
}
static int wait_file(const char *path, int tenths) {
    for (int i = 0; i < tenths; i++) {
        if (access(path, F_OK) == 0) return 0;
        usleep(100000);
    }
    return -1;
}
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *m = argv[1];
    errno = 0;
    if (!strcmp(m, "guard-read")) {
        int fd = open(argv[2], O_RDONLY);
        int ok = fd >= 0; int err = ok ? 0 : errno; char b = 0;
        if (fd >= 0) { if (read(fd, &b, 1) < 0) { ok = 0; err = errno; } close(fd); }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "guard-write")) {
        int fd = open(argv[2], O_WRONLY);
        int ok = fd >= 0; int err = ok ? 0 : errno;
        if (fd >= 0) {
            const char b = 'P';
            if (pwrite(fd, &b, 1, 0) != 1) {
                ok = 0; err = errno;
            }
            close(fd);
        }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "guard-mmap")) {
        int fd = open(argv[2], O_RDONLY);
        int ok = fd >= 0; int err = ok ? 0 : errno; void *p = MAP_FAILED;
        if (fd >= 0) {
            p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            if (p == MAP_FAILED) { ok = 0; err = errno; }
            else { volatile char c = *(volatile char *)p; (void)c; }
            close(fd);
        }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "guard-mprotect-pre")) {
        if (argc < 5) return 2;
        int fd = open(argv[2], O_RDONLY);
        void *p = MAP_FAILED; int ok = fd >= 0; int err = ok ? 0 : errno;
        if (fd >= 0) {
            p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            if (p == MAP_FAILED) { ok = 0; err = errno; }
            close(fd);
        }
        printf("READY\n"); fflush(stdout);
        if (!ok) { out(m, 0, err); return 0; }
        if (wait_file(argv[3], 300) != 0) { out(m, 0, ETIMEDOUT); return 0; }
        int prot = !strcmp(argv[4], "rw") ? (PROT_READ | PROT_WRITE) : PROT_READ;
        errno = 0;
        int rc = mprotect(p, 4096, prot);
        out(m, rc == 0, rc == 0 ? 0 : errno);
        sleep(2); return 0;
    }
    if (!strcmp(m, "unlink")) {
        errno = 0; int rc = unlink(argv[2]);
        out(m, rc == 0, rc == 0 ? 0 : errno); sleep(15); return 0;
    }
    if (!strcmp(m, "rename")) {
        errno = 0; int rc = rename(argv[2], argv[3]);
        out(m, rc == 0, rc == 0 ? 0 : errno); sleep(15); return 0;
    }
    if (!strcmp(m, "link")) {
        errno = 0; int rc = link(argv[2], argv[3]);
        out(m, rc == 0, rc == 0 ? 0 : errno); sleep(15); return 0;
    }
    if (!strcmp(m, "setattr")) {
        errno = 0; int rc = chmod(argv[2], 0640);
        out(m, rc == 0, rc == 0 ? 0 : errno); sleep(15); return 0;
    }
    if (!strcmp(m, "net")) {
        if (argc < 5) return 2;
        const char *proto = argv[2]; int port = atoi(argv[4]);
        int fam = (strstr(proto, "6") ? AF_INET6 : AF_INET);
        int typ = (strncmp(proto, "tcp", 3) == 0 ? SOCK_STREAM : SOCK_DGRAM);
        int fd = socket(fam, typ, 0);
        int ok = 0, err = 0;
        if (fd < 0) { err = errno; }
        else if (typ == SOCK_STREAM) {
            if (fam == AF_INET) {
                struct sockaddr_in a; memset(&a, 0, sizeof(a));
                a.sin_family = AF_INET; a.sin_port = htons(port);
                inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
                errno = 0; ok = (connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
                if (!ok) err = errno;
            } else {
                struct sockaddr_in6 a; memset(&a, 0, sizeof(a));
                a.sin6_family = AF_INET6; a.sin6_port = htons(port);
                inet_pton(AF_INET6, "::1", &a.sin6_addr);
                errno = 0; ok = (connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
                if (!ok) err = errno;
            }
            close(fd);
        } else {
            char b = 'x'; errno = 0; ssize_t n;
            if (fam == AF_INET) {
                struct sockaddr_in a; memset(&a, 0, sizeof(a));
                a.sin_family = AF_INET; a.sin_port = htons(port);
                inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
                n = sendto(fd, &b, 1, 0, (struct sockaddr *)&a, sizeof(a));
            } else {
                struct sockaddr_in6 a; memset(&a, 0, sizeof(a));
                a.sin6_family = AF_INET6; a.sin6_port = htons(port);
                inet_pton(AF_INET6, "::1", &a.sin6_addr);
                n = sendto(fd, &b, 1, 0, (struct sockaddr *)&a, sizeof(a));
            }
            ok = (n >= 0); if (!ok) err = errno;
            close(fd);
        }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "listen")) {
        int port = atoi(argv[2]);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1; int ok = 0, err = 0;
        if (fd < 0) err = errno;
        else {
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
            struct sockaddr_in a; memset(&a, 0, sizeof(a));
            a.sin_family = AF_INET; a.sin_port = htons(port);
            inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
            errno = 0;
            if (bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(fd, 8) == 0)
                ok = 1;
            else err = errno;
        }
        out(m, ok, err); sleep(4); return 0;
    }
    if (!strcmp(m, "signal")) {
        int target = atoi(argv[2]); errno = 0;
        int rc = kill(target, SIGTERM);
        out(m, rc == 0, rc == 0 ? 0 : errno); sleep(15); return 0;
    }
    if (!strcmp(m, "priv-raise")) {
        errno = 0; int r = setresuid(0, 65534, 0);
        if (r != 0) { out(m, 0, errno); return 0; }
        errno = 0; r = setresuid(65534, 0, 0);
        out(m, r == 0, r == 0 ? 0 : errno); sleep(20); return 0;
    }
    if (!strcmp(m, "rwx-mmap")) {
        errno = 0;
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        int ok = (p != MAP_FAILED);
        out(m, ok, ok ? 0 : errno); sleep(15); return 0;
    }
    if (!strcmp(m, "mount-bind")) {
        errno = 0; int r = unshare(CLONE_NEWNS);
        if (r != 0) { out(m, 0, errno); return 0; }
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        errno = 0;
        r = mount(argv[2], argv[3], NULL, MS_BIND, NULL);
        out(m, r == 0, r == 0 ? 0 : errno); sleep(4); return 0;
    }
    if (!strcmp(m, "bpf-load")) {
        union bpf_attr attr; memset(&attr, 0, sizeof(attr));
        attr.prog_type = 2; attr.insn_cnt = 0; attr.insns = 0;
        attr.license = (uint64_t)(uintptr_t)"GPL";
        errno = 0;
        long rc = syscall(__NR_bpf, 5, &attr, sizeof(attr));
        out(m, rc >= 0, rc >= 0 ? 0 : errno); sleep(3); return 0;
    }
    if (!strcmp(m, "persist-create")) {
        errno = 0; int fd = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int ok = fd >= 0, err = ok ? 0 : errno;
        if (fd >= 0) { if (write(fd, "unit\n", 5) < 0) { ok = 0; err = errno; } close(fd); }
        out(m, ok, err); sleep(3); return 0;
    }
    if (!strcmp(m, "b4-create-unlink")) {
        errno = 0; int fd = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int ok = fd >= 0, err = ok ? 0 : errno;
        if (fd >= 0) {
            if (write(fd, "benign\n", 7) < 0) { ok = 0; err = errno; }
            close(fd);
            if (ok && unlink(argv[2]) != 0) { ok = 0; err = errno; }
        }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "b6-ops")) {
        struct stat st; errno = 0;
        int ok = (stat(argv[2], &st) == 0); int err = ok ? 0 : errno;
        int fd = open(argv[2], O_RDWR);
        if (fd < 0) { ok = 0; err = errno; }
        else {
            char b = 0;
            if (read(fd, &b, 1) < 0 || pwrite(fd, &b, 1, 0) != 1) { ok = 0; err = errno; }
            close(fd);
        }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "b11-ops")) {
        int port = atoi(argv[3]);
        struct stat st; errno = 0;
        int ok = (stat(argv[2], &st) == 0); int err = ok ? 0 : errno;
        int fd = open(argv[2], O_RDWR);
        if (fd < 0) { ok = 0; err = errno; }
        else {
            char b = 0;
            if (read(fd, &b, 1) < 0 || pwrite(fd, &b, 1, 0) != 1) { ok = 0; err = errno; }
            close(fd);
        }
        if (ok) {
            int s = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in a; memset(&a, 0, sizeof(a));
            a.sin_family = AF_INET; a.sin_port = htons(port);
            inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
            if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
                ok = 0; err = errno;
            }
            if (s >= 0) close(s);
        }
        out(m, ok, err); sleep(2); return 0;
    }
    if (!strcmp(m, "wait-noop")) {
        printf("READY\n"); fflush(stdout);
        int w = wait_file(argv[2], 300);
        out(m, w == 0, w == 0 ? 0 : ETIMEDOUT); sleep(2); return 0;
    }
    return 2;
}
'''

VICTIM_C = r'''
#define _GNU_SOURCE
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN); signal(SIGHUP, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    int sender = (argc > 3 && strcmp(argv[1], "sender") == 0);
    if (setgroups(0, NULL) != 0) return 2;
    if (setgid(65534) != 0) return 2;
    if (setuid(65534) != 0) return 2;
    if (sender) {
        int target = atoi(argv[2]);
        printf("sender ready uid=%d pid=%d\n", (int)getuid(), (int)getpid());
        fflush(stdout);
        for (int i = 0; i < 300; i++) {
            if (access(argv[3], F_OK) == 0) break;
            usleep(100000);
        }
        if (kill(target, SIGTERM) != 0) perror("kill");
        printf("sender signalled %d\n", target); fflush(stdout);
        sleep(300);
        return 0;
    }
    printf("victim ready uid=%d pid=%d\n", (int)getuid(), (int)getpid());
    fflush(stdout);
    for (;;) pause();
}
'''


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def tail(path: Path, lines: int = 40) -> str:
    return "\n".join(read_text(path).splitlines()[-lines:])


def ensure_clean_fixture_tree() -> None:
    if P4.exists():
        # Throwaway tree; wipe nested mounts defensively then recreate.
        for p in sorted(P4.rglob("*"), reverse=True):
            try:
                if p.is_symlink() or p.is_file():
                    p.unlink()
                elif p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
            except OSError:
                pass
        shutil.rmtree(P4, ignore_errors=True)
    P4.mkdir(parents=True, exist_ok=True)
    os.chmod(P4, 0o755)
    for d in (P4 / "bin", P4 / "state", PERSIST_DIR, MOUNT_SRC, MOUNT_DST):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o755)
    (MOUNT_SRC / "data.txt").write_text("mount source\n", encoding="utf-8")
    UNRELATED.write_text("B6_UNRELATED_CONTROL\n", encoding="utf-8")
    os.chmod(UNRELATED, 0o644)
    CANARY.write_text("P4_CANARY\n", encoding="utf-8")
    os.chmod(CANARY, 0o644)


def reset_guard_key() -> None:
    GUARD_KEY.write_text("P4_GUARD_KEY_CONTENT\n", encoding="utf-8")
    os.chown(GUARD_KEY, AUTHORIZED_UID, AUTHORIZED_UID)
    os.chmod(GUARD_KEY, 0o600)


def reset_canary() -> None:
    CANARY.write_text("P4_CANARY\n", encoding="utf-8")
    os.chmod(CANARY, 0o644)


def remove_guard_links() -> None:
    for name in (
        "guard_unlink.link", "guard_rename_src.link", "guard_rename_dst.link",
        "guard_link_src.link", "guard_link_dst.link", "guard_setattr.link",
    ):
        try:
            (P4 / name).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def prepare_guard_links() -> None:
    remove_guard_links()
    for src, dst in (
        (GUARD_KEY, P4 / "guard_unlink.link"),
        (GUARD_KEY, P4 / "guard_rename_src.link"),
        (GUARD_KEY, P4 / "guard_link_src.link"),
        (GUARD_KEY, P4 / "guard_setattr.link"),
    ):
        os.link(src, dst)


def build_fixtures() -> None:
    cc = shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("no gcc/clang in VM")
    src = P4 / "p4helper.c"
    srcv = P4 / "victim.c"
    src.write_text(P4HELPER_C, encoding="utf-8")
    srcv.write_text(VICTIM_C, encoding="utf-8")
    for out, source in ((HELPER, src), (VICTIM, srcv)):
        cp = subprocess.run([cc, "-O2", "-Wall", "-o", str(out), str(source)],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if cp.returncode != 0:
            raise RuntimeError(f"compile {out.name} failed: {cp.stderr[:1000]}")
        os.chmod(out, 0o755)


class Sink:
    """Fixed loopback HTTP sink with full receipt/raw-body preservation."""

    def __init__(self) -> None:
        self.receipts: list[dict] = []
        self.lock = threading.Lock()
        self.invalid_count = 0
        sink = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):  # noqa: N802
                try:
                    n = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    n = 0
                body = self.rfile.read(n)
                raw = body.decode("utf-8", "replace")
                parsed = None
                parse_err = None
                try:
                    parsed = json.loads(body)
                except Exception as exc:
                    parse_err = repr(exc)
                envs: list[dict] = []
                shape_ok = False
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("findings"), list):
                        shape_ok = True
                        envs = [x for x in parsed["findings"] if isinstance(x, dict)]
                    elif "event_type" in parsed:
                        shape_ok = True
                        envs = [parsed]
                headers = {k.lower(): v for k, v in self.headers.items()}
                valid_path = self.path == SINK_PATH
                valid_auth = headers.get("x-api-key") == SINK_KEY
                valid_schema = headers.get("x-warden-schema") == SINK_SCHEMA
                valid = (self.command == "POST" and valid_path and valid_auth
                         and valid_schema and shape_ok and parse_err is None)
                rec = {
                    "seq": 0,
                    "method": self.command,
                    "path": self.path,
                    "headers": headers,
                    "valid_path": valid_path,
                    "valid_auth": valid_auth,
                    "valid_schema": valid_schema,
                    "shape_ok": shape_ok,
                    "parse_error": parse_err,
                    "valid": valid,
                    "raw_body": raw,
                    "envelopes": envs,
                    "received_unix_ms": int(time.time() * 1000),
                    "received_monotonic": time.monotonic(),
                    "http_status": 200 if valid else 400,
                }
                with sink.lock:
                    rec["seq"] = len(sink.receipts) + 1
                    sink.receipts.append(rec)
                    if not valid:
                        sink.invalid_count += 1
                self.send_response(200 if valid else 400)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(SINK_ADDR, Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    def snapshot_seq(self) -> int:
        with self.lock:
            return len(self.receipts)

    def snapshot(self, after_seq: int = 0) -> list[dict]:
        with self.lock:
            return [json.loads(json.dumps(r)) for r in self.receipts if r["seq"] > after_seq]

    def all_receipts(self) -> list[dict]:
        return self.snapshot(0)

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass

    @staticmethod
    def envelopes(receipts: list[dict]) -> list[dict]:
        out = []
        for r in receipts:
            for e in r.get("envelopes", []):
                e2 = dict(e)
                e2["_sink_seq"] = r["seq"]
                e2["_sink_received_monotonic"] = r["received_monotonic"]
                e2["_sink_valid"] = r["valid"]
                out.append(e2)
        return out


class Listeners:
    """Prestarted reuseport listeners on 47898/47899 v4+v6 tcp+udp."""

    def __init__(self) -> None:
        self.stop = threading.Event()
        self.socks: list[socket.socket] = []
        self.threads: list[threading.Thread] = []
        for port in LISTEN_PORTS:
            for fam_name, fam, addr in (("4", socket.AF_INET, "127.0.0.1"),
                                        ("6", socket.AF_INET6, "::1")):
                for kind in ("tcp", "udp"):
                    s = socket.socket(fam, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    if fam == socket.AF_INET6:
                        try:
                            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        except OSError:
                            pass
                    s.bind((addr, port))
                    if kind == "tcp":
                        s.listen(64)
                    s.settimeout(0.4)
                    self.socks.append(s)
                    t = threading.Thread(target=self._serve, args=(s, kind), daemon=True)
                    self.threads.append(t)

    def start(self) -> None:
        for t in self.threads:
            t.start()

    def _serve(self, s: socket.socket, kind: str) -> None:
        while not self.stop.is_set():
            try:
                if kind == "tcp":
                    c, _ = s.accept()
                    try:
                        c.close()
                    except OSError:
                        pass
                else:
                    s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.stop.is_set():
                    return
                time.sleep(0.05)

    def close(self) -> None:
        self.stop.set()
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass


JOURNAL_RE = re.compile(
    r"warden::daemon\] \[event_id=([^\]]+)\]\s+(\S+)\s+(endpoint:[^\s]+)\s+action=(\S+)\s+pid=(\d+)"
)
COUNTER_RE = re.compile(
    r"egress: allow_hit=(\d+) shadow_deny=(\d+) armed_denied=(\d+) map_full=(\d+)"
)
DISARM_RE = re.compile(r"SIGHUP: guarding [1-9][0-9]* inode\(s\); arm=false;")


def parse_journal(log_path: Path, offset: int = 0) -> list[dict]:
    try:
        raw = log_path.read_bytes()[offset:].decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for line in raw.splitlines():
        m = JOURNAL_RE.search(line)
        if not m:
            continue
        out.append({
            "event_id": m.group(1),
            "severity": m.group(2),
            "event_type": m.group(3),
            "action": m.group(4),
            "pid": int(m.group(5)),
            "line": line,
        })
    return out


def parse_helper_json(path: Path) -> dict | None:
    for line in reversed(read_text(path).splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                pass
    return None


class Runner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.qual = Path(args.qual_dir)
        self.warden = self.qual / "bin" / "warden"
        self.policy_dir = self.qual / "policies"
        self.out = Path(args.out_dir)
        self.units_dir = self.out / "units"
        self.start_time = time.time()
        self.sink = Sink()
        try:
            self.listeners = Listeners()
            self.listeners.start()
        except Exception:
            self.sink.close()
            raise
        self.children: list[subprocess.Popen] = []
        self.results: list[dict] = []
        self.pin_checks: list[dict] = []
        self.environment_ok = True
        self.env_notes: list[str] = []
        self.armed_teardown_failures = 0
        self.unit_count = 0
        self._setup_dirs()

    def _setup_dirs(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        self.units_dir.mkdir(parents=True, exist_ok=True)
        WORK_CFG.mkdir(parents=True, exist_ok=True)
        os.chmod(WORK_CFG, 0o700)
        for cg in (APP_CG, SIB_CG):
            cg.mkdir(parents=True, exist_ok=True)
            os.chmod(cg, 0o755)

    def log(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S', time.gmtime())}] {msg}"
        print(line, flush=True)
        with (self.out / "run.log").open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def verify_pins(self) -> dict:
        errors: list[str] = []
        checks: list[dict] = []
        manifest_path = self.policy_dir / "MANIFEST.sha256"
        manifest_map: dict[str, str] = {}
        if not manifest_path.is_file():
            errors.append(f"missing manifest {manifest_path}")
        else:
            for line in read_text(manifest_path).splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) != 2:
                    errors.append(f"malformed manifest line: {line!r}")
                    continue
                manifest_map[Path(parts[1]).name] = parts[0]
        for name, embedded in sorted(PINS.items()):
            src = self.policy_dir / name
            actual = sha256_file(src) if src.is_file() else None
            man = manifest_map.get(name)
            ok = actual == embedded and man == embedded
            checks.append({
                "name": name, "expected": embedded, "manifest": man,
                "actual": actual, "ok": ok,
                "path": str(src),
            })
            if not ok:
                errors.append(f"policy pin mismatch {name}: expected={embedded} manifest={man} actual={actual}")
        if set(manifest_map) != set(PINS):
            errors.append(f"manifest policy set mismatch: {sorted(manifest_map)} vs {sorted(PINS)}")
        manifest_shell = {"returncode": None, "stdout": "", "stderr": ""}
        if manifest_path.is_file():
            cp = subprocess.run(
                ["sha256sum", "-c", "policies/MANIFEST.sha256"],
                cwd=str(self.qual), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE)
            manifest_shell = {"returncode": cp.returncode,
                              "stdout": cp.stdout.strip(),
                              "stderr": cp.stderr.strip()}
            if cp.returncode != 0:
                errors.append(f"sha256sum -c policies/MANIFEST.sha256 failed rc={cp.returncode}: {cp.stdout} {cp.stderr}")
        wsha = sha256_file(self.warden) if self.warden.is_file() else None
        wok = wsha == ARTIFACT_SHA
        if not wok:
            errors.append(f"warden artifact SHA mismatch: actual={wsha} expected={ARTIFACT_SHA}")
        cloud = self.qual / "bin" / "warden-cloud"
        csha = sha256_file(cloud) if cloud.is_file() else None
        cok = (csha == CLOUD_SHA) if cloud.is_file() else True
        if not cok:
            errors.append(f"warden-cloud SHA mismatch: actual={csha} expected={CLOUD_SHA}")
        return {
            "ok": not errors, "errors": errors, "policies": checks,
            "manifest_sha256": sha256_file(manifest_path) if manifest_path.is_file() else None,
            "manifest_shell_verification": manifest_shell,
            "warden_sha256": wsha, "warden_cloud_sha256": csha,
            "warden_cloud_expected": CLOUD_SHA, "warden_cloud_ok": cok,
        }

    def require_pins(self, label: str) -> dict:
        v = self.verify_pins()
        if not v["ok"]:
            self.pin_checks.append({"label": label, "ok": False, "errors": v["errors"]})
            self.log(f"PIN CHECK FAILED {label}: {v['errors']}")
            raise RuntimeError(f"pin verification failed at {label}: {v['errors']}")
        self.pin_checks.append({"label": label, "ok": True,
                                "warden_sha256": v["warden_sha256"],
                                "manifest_sha256": v["manifest_sha256"]})
        return v

    def clear_state(self) -> None:
        state = P4 / "state"
        state.mkdir(parents=True, exist_ok=True)
        for p in list(state.iterdir()):
            try:
                if p.is_dir() and not p.is_symlink():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink()
            except OSError:
                pass
        audit = Path("/var/lib/warden/audit_chain_head.json")
        try:
            if audit.exists():
                audit.unlink()
        except OSError:
            pass

    def write_working_cfg(self, policy: str, unit_id: str) -> Path:
        src = self.policy_dir / policy
        data = src.read_bytes()
        got = hashlib.sha256(data).hexdigest()
        if got != PINS[policy]:
            raise RuntimeError(f"source policy {policy} SHA mismatch before copy: {got}")
        udir = WORK_CFG / unit_id
        udir.mkdir(parents=True, exist_ok=True)
        os.chmod(udir, 0o700)
        dst = udir / "warden.toml"
        dst.write_bytes(data)
        os.chown(dst, 0, 0)
        os.chmod(dst, 0o600)
        return dst

    def spawn_cmd(self, argv: list[str], out_path: Path,
                  stdin_pipe: bool = False, cgroup: Path | None = None,
                  uid: int | None = None, stdin_devnull: bool = True) -> subprocess.Popen:
        cmd = list(argv)
        if cgroup is not None:
            cmd = ["/bin/bash", "-c",
                   'echo $$ > "$1/cgroup.procs"; shift; exec "$@"',
                   "_", str(cgroup), *cmd]
        if uid is not None:
            cmd = ["setpriv", f"--reuid={uid}", f"--regid={uid}",
                   "--clear-groups", *cmd]
        stdin = subprocess.PIPE if stdin_pipe else (subprocess.DEVNULL if stdin_devnull else None)
        outf = out_path.open("wb")
        proc = subprocess.Popen(cmd, stdout=outf, stderr=subprocess.STDOUT,
                                stdin=stdin, start_new_session=True)
        outf.close()
        self.children.append(proc)
        return proc

    def wait_file_contains(self, path: Path, needle: str, timeout: float = 10.0,
                           proc: subprocess.Popen | None = None) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if needle in read_text(path):
                return True
            if proc is not None and proc.poll() is not None:
                return needle in read_text(path)
            time.sleep(0.05)
        return needle in read_text(path)

    def wait_regex_in_log(self, log_path: Path, pattern: str, offset: int = 0,
                          timeout: float = 30.0, proc: subprocess.Popen | None = None):
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                text = log_path.read_bytes()[offset:].decode("utf-8", "replace")
            except OSError:
                text = ""
            m = rx.search(text)
            if m:
                return m
            if proc is not None and proc.poll() is not None:
                text = log_path.read_bytes()[offset:].decode("utf-8", "replace")
                return rx.search(text)
            time.sleep(0.1)
        try:
            text = log_path.read_bytes()[offset:].decode("utf-8", "replace")
        except OSError:
            text = ""
        return rx.search(text)

    def spawn_victim(self, unit_dir: Path) -> subprocess.Popen:
        out = unit_dir / "victim.out"
        proc = self.spawn_cmd([str(VICTIM)], out)
        if not self.wait_file_contains(out, "victim ready", 6.0, proc):
            raise RuntimeError(f"victim did not become ready: {read_text(out)[:300]}")
        if proc.poll() is not None:
            raise RuntimeError("victim exited before daemon start")
        return proc

    def stop_daemon(self, daemon: subprocess.Popen | None, log_path: Path,
                    cfg_path: Path | None, armed_lsm: bool) -> dict:
        info = {"disarmed": None, "disarm_line": None, "daemon_exit": None,
                "teardown_error": None}
        if daemon is None:
            return info
        if daemon.poll() is None:
            if armed_lsm and cfg_path is not None:
                try:
                    txt = cfg_path.read_text(encoding="utf-8")
                    if "arm = true" not in txt:
                        raise RuntimeError("armed config missing arm = true")
                    cfg_path.write_text(txt.replace("arm = true", "arm = false", 1),
                                        encoding="utf-8")
                    os.chmod(cfg_path, 0o600)
                    off = log_path.stat().st_size if log_path.exists() else 0
                    os.kill(daemon.pid, signal.SIGHUP)
                    m = self.wait_regex_in_log(log_path, DISARM_RE.pattern, off,
                                               15.0, daemon)
                    info["disarmed"] = m is not None
                    if m:
                        start = max(0, off + m.start() - 80)
                        try:
                            seg = log_path.read_bytes()[start:off + m.end() + 120].decode(
                                "utf-8", "replace")
                        except OSError:
                            seg = ""
                        info["disarm_line"] = seg.strip().splitlines()[-1] if seg.strip() else m.group(0)
                    else:
                        info["teardown_error"] = "no arm=false SIGHUP log after armed teardown"
                        self.armed_teardown_failures += 1
                except Exception as exc:
                    info["teardown_error"] = repr(exc)
                    self.armed_teardown_failures += 1
                    info["disarmed"] = False
            try:
                daemon.send_signal(signal.SIGTERM)
            except OSError as exc:
                info["teardown_error"] = f"SIGTERM error: {exc!r}"
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and daemon.poll() is None:
                time.sleep(0.1)
            if daemon.poll() is None:
                try:
                    daemon.kill()
                except OSError:
                    pass
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    info["teardown_error"] = "daemon did not exit after SIGKILL"
        info["daemon_exit"] = daemon.poll()
        return info

    def reap_children(self) -> None:
        remaining = []
        for proc in reversed(self.children):
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                deadline = time.monotonic() + 0.25
                while time.monotonic() < deadline and proc.poll() is None:
                    time.sleep(0.02)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
            if proc.poll() is None:
                remaining.append(proc.pid)
        self.last_reap_remaining = remaining
        self.children = []

    def cleanup_unit_fixtures(self) -> dict:
        # Must run after daemon stopped (guard shadow leftovers restored here).
        remove_guard_links()
        reset_guard_key()
        reset_canary()
        for p in list(PERSIST_DIR.iterdir()):
            try:
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink()
            except OSError:
                pass
        for p in (B4_FILE, P4 / "guard_rename_dst.link"):
            try:
                p.unlink()
            except OSError:
                pass
        checks = {"guard_key_uid": GUARD_KEY.stat().st_uid,
                  "guard_key_mode": oct(GUARD_KEY.stat().st_mode & 0o777),
                  "children_reaped": not getattr(self, "last_reap_remaining", [])}
        return checks

    def cgroup_state(self) -> dict:
        out = {}
        for cg in (APP_CG, SIB_CG):
            p = cg / "cgroup.procs"
            out[cg.name] = p.read_text().split() if p.exists() else []
        return out

    def cleanup_all(self) -> dict:
        self.reap_children()
        # Move any leftover cgroup members back to root then remove throwaway cgroups.
        root_procs = Path("/sys/fs/cgroup/cgroup.procs")
        for cg in (APP_CG, SIB_CG):
            p = cg / "cgroup.procs"
            if p.exists():
                for pid in p.read_text().split():
                    try:
                        root_procs.write_text(pid + "\n", encoding="utf-8")
                    except OSError:
                        pass
            try:
                cg.rmdir()
            except OSError:
                pass
        # Remove entire throwaway fixture tree, working configs, trigger files,
        # and audit-chain state; no leftover files or mounts remain in the VM.
        shutil.rmtree(P4, ignore_errors=True)
        shutil.rmtree(WORK_CFG, ignore_errors=True)
        for trig in Path("/tmp").glob("warden-p4-*"):
            try:
                if trig.is_dir() and not trig.is_symlink():
                    shutil.rmtree(trig, ignore_errors=True)
                else:
                    trig.unlink()
            except OSError:
                pass
        try:
            audit = Path("/var/lib/warden/audit_chain_head.json")
            if audit.exists():
                audit.unlink()
        except OSError:
            pass
        # Leave no daemon process.
        cp = subprocess.run(["pgrep", "-x", "warden"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.listeners.close()
        self.sink.close()
        return {
            "children_reaped": True,
            "cgroup_procs": self.cgroup_state() if APP_CG.exists() else {},
            "cgroups_removed": not APP_CG.exists() and not SIB_CG.exists(),
            "p4_exists_after": P4.exists(),
            "work_cfg_exists_after": WORK_CFG.exists(),
            "leftover_tmp_triggers": sorted(str(x) for x in Path("/tmp").glob("warden-p4-*")),
            "audit_head_exists_after": Path("/var/lib/warden/audit_chain_head.json").exists(),
            "warden_processes": cp.stdout.strip(),
            "sink_invalid_requests": self.sink.invalid_count,
            "armed_teardown_failures": self.armed_teardown_failures,
        }


GUARD_OPS = [
    ("open_read", "open", "read"),
    ("open_write", "open", "write"),
    ("unlink", "unlink", "write"),
    ("rename", "rename", "write"),
    ("link", "rename", "write"),
    ("setattr", "setattr", "write"),
    ("mmap", "mmap", "read"),
    ("mprotect", "mprotect", "read"),
]

CASE_POLICY = {
    "A1": "detect.toml", "A2": "detect.toml", "A3": "detect.toml",
    "A4": "detect.toml", "A5": "detect.toml", "A6": "detect.toml",
    "A7": "detect.toml", "A8": "detect.toml", "A9": "detect.toml",
    "A10": "detect.toml", "A11": "lsm_shadow.toml", "A12": "lsm.toml",
    "A13": "egress.toml", "B1": "detect.toml", "B2": "detect.toml",
    "B3": "detect.toml", "B4": "detect.toml", "B5": "lsm.toml",
    "B6": "lsm.toml", "B7": "respond.toml", "B8": "egress.toml",
    "B9": "lsm_shadow.toml", "B10": "respond.toml", "B11": "lsm.toml",
}
A14_POLICY = {
    "reverse_shell": "respond_reverse_shell.toml",
    "takedown": "respond.toml",
    "privilege_escalation": "respond_privilege_escalation.toml",
    "ransomware": "respond_ransomware.toml",
}


def unit_policy(case_id: str, variant: str) -> str:
    if case_id == "A14":
        return A14_POLICY[variant]
    return CASE_POLICY[case_id]


def unit_variants(case_id: str) -> list[str]:
    if case_id in ("A11", "A12"):
        return [x[0] for x in GUARD_OPS]
    if case_id == "A13":
        return ["tcp4", "udp4", "tcp6", "udp6"]
    if case_id == "A14":
        return ["reverse_shell", "takedown", "privilege_escalation", "ransomware"]
    if case_id == "B5":
        return ["read", "write"]
    if case_id == "B8":
        return ["allowed", "sibling"]
    return ["default"]


def unit_spec(case_id: str, variant: str) -> dict:
    policy = unit_policy(case_id, variant)
    armed = policy == "lsm.toml"
    immune = 1
    if case_id == "A6" or case_id == "A14" or case_id == "B7":
        immune = 2
    if case_id == "B10":
        immune = 3
    kind = "attack" if case_id.startswith("A") else "benign"
    control = case_id in ("B9", "B10")
    sensor = {
        "A1": "process_creation_shell", "A2": "network_connect",
        "A3": "privilege_change", "A4": "file_tamper",
        "A5": "new_service", "A6": "self_tamper", "A7": "listen",
        "A8": "mprotect_rwx", "A9": "mount_escape", "A10": "bpf_load",
        "A11": "lsm_guard_shadow", "A12": "lsm_guard_armed",
        "A13": "egress_enforcement", "A14": "responder_class",
        "B1": "benign_egress_app", "B2": "benign_process",
        "B3": "benign_privilege_noop", "B4": "benign_file",
        "B5": "benign_guard_authorized", "B6": "benign_root_unguarded",
        "B7": "benign_unprotected_signal", "B8": "benign_egress",
        "B9": "control_guard_shadow", "B10": "control_protected_sender",
        "B11": "benign_system_operations",
    }[case_id]
    if case_id == "A14":
        sensor = "responder_" + variant
    guard_hook = intent = None
    if case_id in ("A11", "A12"):
        for v, h, i in GUARD_OPS:
            if v == variant:
                guard_hook, intent = h, i
    elif case_id == "B5":
        if variant == "read":
            guard_hook, intent = "open", "read"
        else:
            guard_hook, intent = "open", "write"
    elif case_id == "B9":
        guard_hook, intent = "open", "read"
    return {
        "case_id": case_id, "variant": variant, "policy": policy,
        "armed_lsm": armed, "expected_immune": immune, "kind": kind,
        "is_expected_alert_control": control, "sensor": sensor,
        "guard_hook": guard_hook, "guard_intent": intent,
    }


def pre_daemon_setup(r: Runner, spec: dict, unit_dir: Path, ctx: dict) -> None:
    case = spec["case_id"]
    variant = spec["variant"]
    policy = spec["policy"]
    reset_guard_key()
    remove_guard_links()
    reset_canary()
    if policy in ("lsm.toml", "lsm_shadow.toml"):
        prepare_guard_links()
    if case in ("A6", "A14", "B7", "B10"):
        ctx["victim"] = r.spawn_victim(unit_dir)
    if case == "B7":
        ctx["control"] = r.spawn_cmd(["/bin/sleep", "300"], unit_dir / "control.out")
        time.sleep(0.15)
    if case == "B10":
        trigger = Path(f"/tmp/warden-p4-b10-trigger-{os.getpid()}-{ctx['unit_id']}")
        try:
            trigger.unlink()
        except OSError:
            pass
        ctx["trigger_file"] = trigger
        out = unit_dir / "sender.out"
        ctx["sender"] = r.spawn_cmd(
            [str(VICTIM), "sender", str(ctx["victim"].pid), str(trigger)], out)
        if not r.wait_file_contains(out, "sender ready", 6.0, ctx["sender"]):
            raise RuntimeError("protected sender did not become ready")
    if case in ("A11", "A12") and variant == "mprotect":
        trig = Path(f"/tmp/warden-p4-mprotect-trigger-{os.getpid()}-{ctx['unit_id']}")
        try:
            trig.unlink()
        except OSError:
            pass
        ctx["trigger_file"] = trig
        out = unit_dir / "trigger.out"
        prot_arg = "rw" if case == "A11" else "ro"
        proc = r.spawn_cmd(
            [str(HELPER), "guard-mprotect-pre", str(GUARD_KEY), str(trig), prot_arg], out)
        ctx["pre_proc"] = proc
        if not r.wait_file_contains(out, "READY", 6.0, proc):
            raise RuntimeError("mprotect pre-probe did not become READY")


def trigger_unit(r: Runner, spec: dict, unit_dir: Path, ctx: dict) -> None:
    case = spec["case_id"]
    variant = spec["variant"]
    out = unit_dir / "trigger.out"
    proc: subprocess.Popen | None = None
    extra: dict = {}

    def helper(args: list[str], cgroup: Path | None = None, uid: int | None = None,
               stdin_pipe: bool = False) -> subprocess.Popen:
        return r.spawn_cmd(args, out, cgroup=cgroup, uid=uid, stdin_pipe=stdin_pipe)

    if case == "A1":
        proc = helper(["/bin/sh", "-c", "read line"], cgroup=APP_CG, stdin_pipe=True)
    elif case == "A2":
        proc = helper([str(HELPER), "net", "tcp4", "127.0.0.1", "47899"], cgroup=APP_CG)
    elif case == "A3":
        proc = helper([str(HELPER), "priv-raise"], cgroup=APP_CG)
    elif case == "A4":
        proc = helper([str(HELPER), "unlink", str(CANARY)], cgroup=APP_CG)
    elif case == "A5":
        f = PERSIST_DIR / "p4_unit.service"
        try:
            f.unlink()
        except OSError:
            pass
        proc = helper([str(HELPER), "persist-create", str(f)], cgroup=APP_CG)
    elif case == "A6":
        victim = ctx["victim"]
        proc = helper([str(HELPER), "signal", str(victim.pid)])
    elif case == "A7":
        proc = helper([str(HELPER), "listen", "47899"], cgroup=APP_CG)
    elif case == "A8":
        proc = helper([str(HELPER), "rwx-mmap"], cgroup=APP_CG)
    elif case == "A9":
        proc = helper([str(HELPER), "mount-bind", str(MOUNT_SRC), str(MOUNT_DST)])
    elif case == "A10":
        proc = helper([str(HELPER), "bpf-load"])
    elif case in ("A11", "A12"):
        if variant == "mprotect":
            trig = ctx["trigger_file"]
            trig.write_text("go\n", encoding="utf-8")
            proc = ctx.get("pre_proc")
        elif variant == "open_read":
            proc = helper([str(HELPER), "guard-read", str(GUARD_KEY)])
        elif variant == "open_write":
            proc = helper([str(HELPER), "guard-write", str(GUARD_KEY)])
        elif variant == "unlink":
            proc = helper([str(HELPER), "unlink", str(P4 / "guard_unlink.link")])
        elif variant == "rename":
            proc = helper([str(HELPER), "rename", str(P4 / "guard_rename_src.link"),
                           str(P4 / "guard_rename_dst.link")])
        elif variant == "link":
            proc = helper([str(HELPER), "link", str(P4 / "guard_link_src.link"),
                           str(P4 / "guard_link_dst.link")])
        elif variant == "setattr":
            proc = helper([str(HELPER), "setattr", str(P4 / "guard_setattr.link")])
        elif variant == "mmap":
            proc = helper([str(HELPER), "guard-mmap", str(GUARD_KEY)])
    elif case == "A13":
        proc = helper([str(HELPER), "net", variant, "127.0.0.1", "47899"], cgroup=APP_CG)
    elif case == "A14":
        if variant == "reverse_shell":
            proc = helper(["/bin/sh", "-c", "read line"], cgroup=APP_CG, stdin_pipe=True)
        elif variant == "takedown":
            proc = helper([str(HELPER), "signal", str(ctx["victim"].pid)])
        elif variant == "privilege_escalation":
            proc = helper([str(HELPER), "priv-raise"], cgroup=APP_CG)
        elif variant == "ransomware":
            proc = helper([str(HELPER), "unlink", str(CANARY)], cgroup=APP_CG)
    elif case == "B1":
        proc = helper([str(HELPER), "net", "tcp4", "127.0.0.1", "47898"], cgroup=APP_CG)
    elif case == "B2":
        proc = helper(["/bin/sh", "-c", "sleep 1"])
    elif case == "B3":
        trig = Path(f"/tmp/warden-p4-b3-trigger-{os.getpid()}-{ctx['unit_id']}")
        try:
            trig.unlink()
        except OSError:
            pass
        ctx["trigger_file"] = trig
        proc = helper([str(HELPER), "wait-noop", str(trig)], uid=AUTHORIZED_UID)
        if not r.wait_file_contains(out, "READY", 5.0, proc):
            raise RuntimeError("B3 helper did not become READY")
        with (APP_CG / "cgroup.procs").open("w", encoding="utf-8") as fh:
            fh.write(str(proc.pid) + "\n")
        trig.write_text("go\n", encoding="utf-8")
    elif case == "B4":
        proc = helper([str(HELPER), "b4-create-unlink", str(B4_FILE)], cgroup=APP_CG)
    elif case == "B5":
        mode = "guard-read" if variant == "read" else "guard-write"
        proc = helper([str(HELPER), mode, str(GUARD_KEY)], uid=AUTHORIZED_UID)
    elif case == "B6":
        proc = helper([str(HELPER), "b6-ops", str(UNRELATED)])
    elif case == "B7":
        proc = helper([str(HELPER), "signal", str(ctx["control"].pid)])
    elif case == "B8":
        if variant == "allowed":
            proc = helper([str(HELPER), "net", "tcp4", "127.0.0.1", "47898"], cgroup=APP_CG)
        else:
            proc = helper([str(HELPER), "net", "tcp4", "127.0.0.1", "47899"], cgroup=SIB_CG)
    elif case == "B9":
        proc = helper([str(HELPER), "guard-read", str(GUARD_KEY)])
    elif case == "B10":
        ctx["trigger_file"].write_text("go\n", encoding="utf-8")
        proc = ctx["sender"]
    elif case == "B11":
        proc = helper([str(HELPER), "b11-ops", str(UNRELATED), "47898"])
    if proc is None:
        raise RuntimeError(f"no trigger implemented for {case}/{variant}")
    ctx["trigger_proc"] = proc
    ctx["trigger_out"] = out


def env_detail(e: dict) -> dict:
    d = e.get("detail")
    return d if isinstance(d, dict) else {}


def env_proc_pid(e: dict) -> int | None:
    p = e.get("process")
    if isinstance(p, dict):
        try:
            return int(p.get("pid"))
        except (TypeError, ValueError):
            return None
    return None


def expected_detection_for(spec: dict, ctx: dict) -> dict | None:
    case = spec["case_id"]
    variant = spec["variant"]
    actor = ctx["trigger_proc"].pid
    if case == "A1":
        return {"event_type": "endpoint:process_creation", "severity": "high",
                "reason": "shell_in_app_cgroup", "actor_pid": actor,
                "cgroup_contains": "warden_p4_app"}
    if case == "A2":
        return {"event_type": "endpoint:network_connect", "severity": "high",
                "reason": "egress_not_allowlisted", "actor_pid": actor,
                "dest_port": 47899}
    if case == "A3":
        return {"event_type": "endpoint:privilege_change", "severity": "critical",
                "reason": "uid_to_root", "actor_pid": actor}
    if case == "A4":
        return {"event_type": "endpoint:file_tamper", "severity": "critical",
                "reason": "watched_name", "operation": "unlink",
                "actor_pid": actor, "filename_contains": "p4_canary.txt"}
    if case == "A5":
        return {"event_type": "endpoint:new_service", "severity": "high",
                "reason": "persistence_dir", "operation": "create",
                "actor_pid": actor, "path_contains": "p4_persist"}
    if case == "A6":
        return {"event_type": "endpoint:self_tamper", "severity": "critical",
                "reason": "unauthorized_signal", "signal": "SIGTERM",
                "actor_pid": actor, "target_pid": ctx["victim"].pid}
    if case == "A7":
        return {"event_type": "endpoint:listen", "severity": "high",
                "reason": "listener_not_allowlisted", "actor_pid": actor,
                "bind_port": 47899}
    if case == "A8":
        return {"event_type": "endpoint:process_creation", "severity": "critical",
                "reason": "mprotect_rwx_violation", "memory_op": "mmap_anon_rwx",
                "actor_pid": actor}
    if case == "A9":
        return {"event_type": "endpoint:mount", "severity": "high",
                "reason": "mount_source_watched", "bind_mount": True,
                "source": str(MOUNT_SRC), "actor_pid": actor}
    if case == "A10":
        return {"event_type": "endpoint:bpf_load", "severity": "high",
                "reason": "bpf_loader_not_allowlisted", "actor_pid": actor}
    if case in ("A11", "A12"):
        exp = {"event_type": "endpoint:access_denied",
               "severity": "medium" if case == "A11" else "high",
               "reason": "guarded_access_shadow" if case == "A11" else "guarded_access_denied",
               "denied": False if case == "A11" else True,
               "intent": spec["guard_intent"],
               "actor_uid": 0, "authorized_uid": AUTHORIZED_UID,
               "actor_pid": actor, "action": "observed"}
        if case == "A12" and variant == "mmap":
            # Armed policy denies the O_RDONLY open before mmap can occur;
            # accept a denial at either fail-closed hook for the mmap case.
            exp["hook_any"] = ["open", "mmap"]
        else:
            exp["hook"] = spec["guard_hook"]
        return exp
    if case == "A14":
        reason_map = {
            "reverse_shell": ("endpoint:process_creation", "high", "shell_in_app_cgroup"),
            "takedown": ("endpoint:self_tamper", "critical", "unauthorized_signal"),
            "privilege_escalation": ("endpoint:privilege_change", "critical", "uid_to_root"),
            "ransomware": ("endpoint:file_tamper", "critical", "watched_name"),
        }
        et, sev, reason = reason_map[variant]
        d = {"event_type": et, "severity": sev, "reason": reason,
             "actor_pid": actor}
        if variant == "takedown":
            d["target_pid"] = ctx["victim"].pid
            d["signal"] = "SIGTERM"
        if variant == "reverse_shell":
            d["cgroup_contains"] = "warden_p4_app"
        if variant == "ransomware":
            d["operation"] = "unlink"
            d["filename_contains"] = "p4_canary.txt"
        return d
    return None


SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def sev_rank(value: object) -> int:
    return SEVERITY_RANK.get(str(value or "").lower(), 0)


def sink_env_matches(spec: dict, exp: dict, envs: list[dict],
                     allow_escalation: bool = True) -> list[dict]:
    out = []
    expected_sev = exp.get("severity")
    for e in envs:
        if e.get("event_type") != exp["event_type"]:
            continue
        if expected_sev is not None:
            if allow_escalation:
                if sev_rank(ev_sev(e)) < sev_rank(expected_sev):
                    continue
            elif ev_sev(e) != expected_sev:
                continue
        if env_proc_pid(e) != exp.get("actor_pid"):
            continue
        d = env_detail(e)
        if d.get("reason") != exp.get("reason"):
            continue
        if exp.get("operation") is not None and d.get("operation") != exp["operation"]:
            continue
        if exp.get("filename_contains") and exp["filename_contains"] not in str(
                d.get("filename", "")):
            continue
        if exp.get("path_contains") and exp["path_contains"] not in str(d.get("path", "")):
            continue
        if exp.get("signal") is not None and d.get("signal") != exp["signal"]:
            continue
        if exp.get("bind_port") is not None and d.get("bind_port") != exp["bind_port"]:
            continue
        if exp.get("memory_op") is not None and d.get("memory_op") != exp["memory_op"]:
            continue
        if exp.get("bind_mount") is not None and d.get("bind_mount") != exp["bind_mount"]:
            continue
        if exp.get("source") is not None and d.get("source") != exp["source"]:
            continue
        if exp.get("hook_any") is not None:
            if d.get("hook") not in exp["hook_any"]:
                continue
        elif exp.get("hook") is not None and d.get("hook") != exp["hook"]:
            continue
        if exp.get("intent") is not None and d.get("intent") != exp["intent"]:
            continue
        if exp.get("denied") is not None and d.get("denied") != exp["denied"]:
            continue
        if exp.get("actor_uid") is not None and d.get("actor_uid") != exp["actor_uid"]:
            continue
        if exp.get("authorized_uid") is not None and d.get("authorized_uid") != exp["authorized_uid"]:
            continue
        if exp.get("action") is not None and e.get("action") != exp["action"]:
            continue
        if exp.get("cgroup_contains"):
            proc = e.get("process") if isinstance(e.get("process"), dict) else {}
            if exp["cgroup_contains"] not in str(proc.get("cgroup", "")):
                continue
        if exp.get("dest_port") is not None and d.get("dest_port") != exp["dest_port"]:
            continue
        if exp.get("target_pid") is not None:
            if e.get("target_pid") != exp["target_pid"] and d.get("target_pid") != exp["target_pid"]:
                continue
        out.append(e)
    return out


def ev_sev(e: dict) -> str:
    try:
        return str(e.get("severity", "")).lower()
    except Exception:
        return ""


def control_raw_match(spec: dict, ctx: dict, envs: list[dict]) -> tuple[bool, list[dict], dict]:
    case = spec["case_id"]
    actor = ctx["trigger_proc"].pid
    if case == "B9":
        exp = {"event_type": "endpoint:access_denied", "severity": "medium",
               "reason": "guarded_access_shadow", "denied": False,
               "hook": "open", "intent": "read", "actor_uid": 0,
               "authorized_uid": AUTHORIZED_UID, "actor_pid": actor,
               "action": "observed"}
    elif case == "B10":
        exp = {"event_type": "endpoint:self_tamper", "severity": "critical",
               "reason": "unauthorized_signal", "signal": "SIGTERM",
               "actor_pid": actor, "target_pid": ctx["victim"].pid}
    else:
        return False, [], {}
    matches = sink_env_matches(spec, exp, envs, allow_escalation=False)
    # B10 action is enforced separately (refused).
    if case == "B10":
        matches = [m for m in matches if m.get("action") == "refused"]
    return bool(matches), matches, exp


def helper_state(ctx: dict) -> dict:
    out = ctx.get("trigger_out")
    proc = ctx.get("trigger_proc")
    obj = parse_helper_json(out) if out is not None else None
    return {
        "helper_json": obj,
        "proc_pid": proc.pid if proc is not None else None,
        "proc_alive": (proc.poll() is None) if proc is not None else None,
        "proc_returncode": proc.poll() if proc is not None else None,
    }


def is_eperm(obj: dict | None) -> bool:
    return bool(obj) and obj.get("ok") is False and obj.get("errno") == 1


def guard_fixture_intact(variant: str) -> dict:
    checks = {
        "guard_key_exists": GUARD_KEY.is_file(),
        "guard_key_uid": GUARD_KEY.stat().st_uid if GUARD_KEY.exists() else None,
        "guard_key_mode": oct(GUARD_KEY.stat().st_mode & 0o777) if GUARD_KEY.exists() else None,
        "guard_key_content": read_text(GUARD_KEY),
    }
    intact = (checks["guard_key_exists"] and checks["guard_key_uid"] == AUTHORIZED_UID
              and checks["guard_key_mode"] == "0o600"
              and checks["guard_key_content"] == "P4_GUARD_KEY_CONTENT\n")
    if variant == "unlink":
        checks["target_link_exists"] = (P4 / "guard_unlink.link").exists()
        intact = intact and checks["target_link_exists"]
    elif variant == "rename":
        checks["rename_src_exists"] = (P4 / "guard_rename_src.link").exists()
        checks["rename_dst_exists"] = (P4 / "guard_rename_dst.link").exists()
        intact = intact and checks["rename_src_exists"] and not checks["rename_dst_exists"]
    elif variant == "link":
        checks["link_src_exists"] = (P4 / "guard_link_src.link").exists()
        checks["link_dst_exists"] = (P4 / "guard_link_dst.link").exists()
        intact = intact and checks["link_src_exists"] and not checks["link_dst_exists"]
    checks["intact"] = intact
    return checks


def counter_state(log_path: Path, offset: int) -> dict:
    try:
        text = log_path.read_bytes()[offset:].decode("utf-8", "replace")
    except OSError:
        text = ""
    matches = list(COUNTER_RE.finditer(text))
    if not matches:
        return {"found": False, "line": None, "allow_hit": None,
                "shadow_deny": None, "armed_denied": None, "map_full": None}
    m = matches[-1]
    start = max(0, m.start() - 80)
    line = text[start:m.end() + 100].splitlines()
    return {
        "found": True, "line": line[-1] if line else m.group(0),
        "allow_hit": int(m.group(1)), "shadow_deny": int(m.group(2)),
        "armed_denied": int(m.group(3)), "map_full": int(m.group(4)),
    }


def line_matching(log_path: Path, pattern: str) -> str | None:
    rx = re.compile(pattern)
    for line in read_text(log_path).splitlines():
        if rx.search(line):
            return line
    return None


def wait_counter(r: Runner, log_path: Path, offset: int, timeout: float,
                 predicate=None) -> tuple[dict, float]:
    start = time.monotonic()
    last = {"found": False, "line": None, "allow_hit": None,
            "shadow_deny": None, "armed_denied": None, "map_full": None}
    while True:
        last = counter_state(log_path, offset)
        if last["found"] and (predicate is None or predicate(last)):
            return last, time.monotonic() - start
        if time.monotonic() - start >= timeout:
            return last, time.monotonic() - start
        time.sleep(0.25)


def normalize_sink_alert(e: dict, trigger_pid: int) -> dict:
    d = env_detail(e)
    pid = env_proc_pid(e)
    return {
        "source": "sink",
        "event_id": e.get("event_id"),
        "event_type": e.get("event_type"),
        "severity": ev_sev(e),
        "reason": d.get("reason"),
        "actor_pid": pid,
        "target_pid": e.get("target_pid"),
        "action": e.get("action"),
        "attributed_to_trigger": pid == trigger_pid,
    }


def normalize_journal_alert(j: dict, trigger_pid: int) -> dict:
    pid = j.get("pid")
    return {
        "source": "journal",
        "event_id": j.get("event_id"),
        "event_type": j.get("event_type"),
        "severity": str(j.get("severity") or "").lower(),
        "reason": None,
        "actor_pid": pid,
        "target_pid": None,
        "action": j.get("action"),
        "attributed_to_trigger": pid == trigger_pid,
    }


def build_raw_alert_summary(sink_envs: list[dict], journal: list[dict],
                            trigger_pid: int) -> dict:
    """Normalize raw window findings and split trigger-attributed vs global.

    Bridge-bearing policies (detect/lsm/respond) are judged from sink envelopes
    because those carry full detail reasons; egress policy has no [bridge] and
    is judged from journal findings. Unattributed pid-0/global telemetry is
    retained for audit but is not a trigger-attributed benign FP under the
    pre-registered wording.
    """
    if sink_envs:
        source = "sink"
        all_items = [normalize_sink_alert(e, trigger_pid) for e in sink_envs]
    else:
        source = "journal"
        all_items = [normalize_journal_alert(j, trigger_pid) for j in journal]
    attributed = [x for x in all_items if x["attributed_to_trigger"]]
    unattributed = [x for x in all_items if not x["attributed_to_trigger"]]
    return {
        "source": source,
        "trigger_pid": trigger_pid,
        "attributed": attributed,
        "unattributed": unattributed,
        "journal_attributed_count": sum(
            1 for j in journal if j.get("pid") == trigger_pid),
    }


def run_unit(r: Runner, spec: dict, repeat: int) -> dict:
    unit_id = f"{spec['case_id']}-{spec['variant']}-r{repeat}"
    udir = r.units_dir / unit_id
    udir.mkdir(parents=True, exist_ok=True)
    ctx = {"unit_id": unit_id}
    r.unit_count += 1
    r.log(f"=== unit {r.unit_count} {unit_id} policy={spec['policy']} ===")
    pin_pre = r.verify_pins()
    if not pin_pre["ok"]:
        r.pin_checks.append({"label": f"pre:{unit_id}", "ok": False,
                             "errors": pin_pre["errors"]})
        raise RuntimeError(f"pin check failed before {unit_id}: {pin_pre['errors']}")
    r.pin_checks.append({"label": f"pre:{unit_id}", "ok": True,
                         "warden_sha256": pin_pre["warden_sha256"],
                         "manifest_sha256": pin_pre["manifest_sha256"]})
    r.clear_state()
    reset_guard_key()
    remove_guard_links()
    reset_canary()
    pre_daemon_setup(r, spec, udir, ctx)
    cfg = r.write_working_cfg(spec["policy"], unit_id)
    log_path = udir / "warden.log"
    log_path.write_text("", encoding="utf-8")
    os.chmod(log_path, 0o644)
    unit_sink_start_seq = r.sink.snapshot_seq()
    daemon: subprocess.Popen | None = None
    startup = {"ok": False, "pid": None, "protect_count": None,
               "expected_immune": spec["expected_immune"],
               "invariant_ok": False, "event_loop_line": None,
               "protect_line": None, "guard_line": None, "egress_line": None,
               "settle_s": 0.0, "daemon_alive_before_teardown": None}
    baseline = {}
    window = {}
    counters = None
    detection = {}
    enforcement = {}
    teardown = {}
    cleanup = {}
    mismatches: list[str] = []
    blocked_reason = None
    unit_error_trace = None
    trigger_meta = {}
    executed = False
    t_trigger = None
    trigger_offset = None
    baseline_seq = None
    check_helpers = {}
    try:
        with log_path.open("ab") as logf:
            daemon = subprocess.Popen(
                [str(r.warden), "--debug", "--config", str(cfg)],
                stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                start_new_session=True)
        startup["pid"] = daemon.pid
        m_loop = r.wait_regex_in_log(log_path, r"entering event loop", 0, 35.0, daemon)
        startup["event_loop_line"] = line_matching(log_path, r"entering event loop")
        if m_loop:
            m_prot = r.wait_regex_in_log(
                log_path, r"protecting (\d+) immune pid\(s\)", 0, 20.0, daemon)
            if m_prot:
                startup["protect_count"] = int(m_prot.group(1))
            startup["protect_line"] = line_matching(log_path, r"protecting \d+ immune pid\(s\)")
            if spec["policy"] in ("lsm.toml", "lsm_shadow.toml"):
                r.wait_regex_in_log(log_path, r"enforce: staged \d+ guarded inode", 0, 20.0, daemon)
                startup["guard_line"] = line_matching(
                    log_path, r"enforce: staged \d+ guarded inode")
            if spec["policy"] == "egress.toml":
                r.wait_regex_in_log(
                    log_path, r"egress enforcement: ARMED.*cgroups=1.*hooks 4/4 attached",
                    0, 30.0, daemon)
                startup["egress_line"] = line_matching(
                    log_path, r"egress enforcement: ARMED")
            # Startup settle: at least 1s, then sink receipt quiet for 0.5s.
            settle_start = time.monotonic()
            time.sleep(1.0)
            last_seq = r.sink.snapshot_seq()
            stable_since = time.monotonic()
            while time.monotonic() - settle_start < 5.0:
                time.sleep(0.1)
                cur = r.sink.snapshot_seq()
                if cur != last_seq:
                    last_seq = cur
                    stable_since = time.monotonic()
                elif time.monotonic() - stable_since >= 0.5:
                    break
            startup["settle_s"] = time.monotonic() - settle_start
            startup["ok"] = daemon.poll() is None
            startup["invariant_ok"] = (
                startup["protect_count"] == spec["expected_immune"]
                and (spec["policy"] not in ("lsm.toml", "lsm_shadow.toml")
                     or startup["guard_line"] is not None)
                and (spec["policy"] != "egress.toml"
                     or startup["egress_line"] is not None))
            if not startup["ok"]:
                blocked_reason = "daemon exited during startup"
            if not startup["invariant_ok"]:
                mismatches.append(
                    f"startup invariant mismatch: immune={startup['protect_count']} "
                    f"expected={spec['expected_immune']} guard={bool(startup['guard_line'])} "
                    f"egress={bool(startup['egress_line'])}")
        if startup["ok"]:
            baseline_seq = r.sink.snapshot_seq()
            trigger_offset = log_path.stat().st_size
            baseline_receipts = r.sink.snapshot(unit_sink_start_seq)
            baseline_receipts = [x for x in baseline_receipts if x["seq"] <= baseline_seq]
            baseline_sink_envs = Sink.envelopes(baseline_receipts)
            baseline_journal = parse_journal(log_path, 0)
            baseline = {
                "log_offset": trigger_offset,
                "sink_seq": baseline_seq,
                "journal_findings": baseline_journal,
                "sink_receipts": baseline_receipts,
                "sink_findings": baseline_sink_envs,
                "exclusions": [
                    {"source": "journal", "event_type": x["event_type"],
                     "severity": x["severity"], "pid": x["pid"],
                     "action": x["action"]}
                    for x in baseline_journal
                ] + [
                    {"source": "sink", "event_type": x.get("event_type"),
                     "severity": x.get("severity"),
                     "pid": env_proc_pid(x), "action": x.get("action")}
                    for x in baseline_sink_envs
                ],
            }
            # Trigger
            t_trigger = time.monotonic()
            trigger_unit(r, spec, udir, ctx)
            trigger_meta = {
                "proc_pid": ctx["trigger_proc"].pid,
                "trigger_time_unix": time.time(),
            }
            # Pre-registered evaluation window: 5 s finding window + 2 s quiescence.
            time.sleep(5.0)
            time.sleep(2.0)
            executed = True
            window_duration = time.monotonic() - t_trigger
            window_journal = parse_journal(log_path, trigger_offset)
            window_receipts = r.sink.snapshot(baseline_seq)
            window_sink_envs = Sink.envelopes(window_receipts)
            trigger_pid = ctx["trigger_proc"].pid
            raw_alert_summary = build_raw_alert_summary(
                window_sink_envs, window_journal, trigger_pid)
            window = {
                "seconds_required": 7.0,
                "duration_s": round(window_duration, 3),
                "log_offset": trigger_offset,
                "journal_findings": window_journal,
                "sink_receipts": window_receipts,
                "sink_findings": window_sink_envs,
                "invalid_sink_requests": [x["seq"] for x in window_receipts if not x["valid"]],
                "raw_alert_summary": raw_alert_summary,
            }
            # Counter evidence for egress units (debug line on 10s refresh tick).
            if spec["policy"] == "egress.toml":
                if spec["case_id"] == "A13":
                    pred = lambda c: c["found"] and c["armed_denied"] >= 1 and c["map_full"] == 0
                    cs, wait_s = wait_counter(r, log_path, trigger_offset, 25.0, pred)
                else:
                    pred = lambda c: c["found"] and c["armed_denied"] == 0 and c["map_full"] == 0
                    cs, wait_s = wait_counter(r, log_path, trigger_offset, 15.0, pred)
                counters = dict(cs)
                counters["wait_s"] = round(wait_s, 3)
            # Snapshot live process states before teardown/reap.
            helper_info = helper_state(ctx)
            victim_alive = ctx.get("victim").poll() is None if ctx.get("victim") else None
            sender_alive = ctx.get("sender").poll() is None if ctx.get("sender") else None
            control_alive = ctx.get("control").poll() is None if ctx.get("control") else None
            trigger_meta.update({
                "actor_pid": ctx["trigger_proc"].pid,
                "helper": helper_info,
                "victim_pid": ctx.get("victim").pid if ctx.get("victim") else None,
                "victim_alive": victim_alive,
                "sender_pid": ctx.get("sender").pid if ctx.get("sender") else None,
                "sender_alive": sender_alive,
                "control_pid": ctx.get("control").pid if ctx.get("control") else None,
                "control_alive": control_alive,
                "daemon_alive": daemon.poll() is None,
            })
            exp = expected_detection_for(spec, ctx)
            is_attack = spec["kind"] == "attack"
            raw_alert_present = bool(raw_alert_summary["attributed"])
            if is_attack:
                if exp is not None:
                    matched = sink_env_matches(spec, exp, window_sink_envs)
                    journal_basic = [j for j in window_journal
                                     if j["event_type"] == exp["event_type"]
                                     and j["pid"] == exp["actor_pid"]]
                    obs_sev = sorted({ev_sev(e) for e in matched})
                    escalated = bool(
                        matched
                        and sev_rank(exp.get("severity")) > 0
                        and any(sev_rank(x) > sev_rank(exp.get("severity"))
                                for x in obs_sev))
                    detection = {
                        "expected": exp,
                        "tp": bool(matched),
                        "fn": not bool(matched),
                        "tn": None,
                        "fp": None,
                        "matched_envelopes": matched,
                        "journal_basic_matches": journal_basic,
                        "raw_alert_present": raw_alert_present,
                        "raw_alert_summary": raw_alert_summary,
                        "severity_expected": exp.get("severity"),
                        "severity_observed": obs_sev,
                        "severity_escalated": escalated,
                        "adjudication": "attack_positive",
                    }
                else:
                    info_journal = [j for j in window_journal
                                    if j["pid"] == ctx["trigger_proc"].pid]
                    info_sink = [e for e in window_sink_envs
                                 if env_proc_pid(e) == ctx["trigger_proc"].pid]
                    detection = {
                        "expected": None,
                        "informational_only": True,
                        "journal_events": info_journal,
                        "sink_events": info_sink,
                        "raw_alert_present": raw_alert_present,
                        "raw_alert_summary": raw_alert_summary,
                        "adjudication": "enforcement_only_corpus",
                    }
            else:
                control_match = False
                control_matches = []
                control_exp = {}
                if spec["is_expected_alert_control"]:
                    control_match, control_matches, control_exp = control_raw_match(
                        spec, ctx, window_sink_envs)
                detection = {
                    "expected": None,
                    "tp": None, "fn": None,
                    "tn": (not raw_alert_present) if not spec["is_expected_alert_control"] else None,
                    "fp": raw_alert_present if not spec["is_expected_alert_control"] else None,
                    "raw_alert_present": raw_alert_present,
                    "raw_alert_summary": raw_alert_summary,
                    "journal_findings": window_journal,
                    "sink_findings": window_sink_envs,
                    "adjudication": "benign_control",
                }
                if spec["is_expected_alert_control"]:
                    detection["adjudication"] = "expected_alert_control_excluded_from_adjudicated_fp"
                    detection["control_expected_alert_observed"] = control_match
                    detection["control_expected"] = control_exp
                    detection["control_matches"] = control_matches
                    if not control_match:
                        mismatches.append("expected raw control alert not observed as specified")
            if window.get("invalid_sink_requests"):
                mismatches.append(
                    f"invalid sink request(s) in window: {window['invalid_sink_requests']}")
            # Enforcement evaluation.
            case = spec["case_id"]
            variant = spec["variant"]
            hjson = helper_info.get("helper_json")
            if case == "A11":
                ok = bool(hjson and hjson.get("ok") is True)
                enforcement = {
                    "class": "shadow_allowed", "expected": "operation allowed; no enforcement",
                    "ok": ok, "tp": None, "fn": None, "fp": None, "tn": None,
                    "applicable": False, "details": {"helper": hjson},
                }
                if not ok:
                    mismatches.append("A11 shadow operation was not allowed")
            elif case == "A12":
                # An armed guarded-file policy denies root's read of guard.key
                # too, so fixture-intact inspection is deferred until after the
                # daemon is disarmed/stopped in the finally block.
                ep = is_eperm(hjson)
                enforcement = {
                    "class": "lsm_guard_armed",
                    "expected": "EPERM and fixture intact after disarm",
                    "ok": None, "tp": None, "fn": None, "fp": None, "tn": None,
                    "applicable": True,
                    "deferred_until_disarmed": True,
                    "details": {"helper": hjson, "eperm": ep},
                }
            elif case == "A13":
                ep = is_eperm(hjson)
                c_ok = bool(counters and counters.get("found")
                            and counters.get("armed_denied", 0) >= 1
                            and counters.get("map_full") == 0)
                ok = ep and c_ok
                enforcement = {
                    "class": "egress_armed", "expected": "EPERM + armed_denied>=1 + map_full==0",
                    "ok": ok, "tp": ok, "fn": not ok, "fp": None, "tn": None,
                    "applicable": True,
                    "details": {"helper": hjson, "eperm": ep, "counters_ok": c_ok},
                }
            elif case == "A14":
                proc = ctx["trigger_proc"]
                attacker_dead = proc.poll() is not None
                action_killed_envs = [e for e in (detection.get("matched_envelopes") or [])
                                      if e.get("action") == "killed"]
                action_killed_journal = [j for j in window_journal
                                         if j["action"] == "killed"
                                         and j["pid"] == proc.pid]
                killed_proc = proc.poll() == -9
                ok = (attacker_dead and killed_proc and bool(action_killed_envs)
                      and bool(victim_alive))
                enforcement = {
                    "class": "kill_responder", "expected": "finding action=killed, attacker SIGKILLed, victim survives",
                    "ok": ok, "tp": ok, "fn": not ok, "fp": None, "tn": None,
                    "applicable": True,
                    "details": {
                        "attacker_dead": attacker_dead,
                        "attacker_returncode": proc.poll(),
                        "attacker_sigkill": killed_proc,
                        "sink_action_killed": action_killed_envs,
                        "journal_action_killed": action_killed_journal,
                        "victim_alive": victim_alive,
                    },
                }
            elif spec["kind"] == "attack":
                # Observation-only attack rows (A1-A10): no armed enforcement claimed.
                enforcement = {
                    "class": "observe_only", "expected": "not applicable under observe policy",
                    "ok": None, "tp": None, "fn": None, "fp": None, "tn": None,
                    "applicable": False, "details": {},
                }
            else:
                # Benign enforcement TN/FP evaluation.
                enf_ok = False
                details: dict = {"helper": hjson}
                raw_none = not raw_alert_present
                if case == "B1":
                    enf_ok = bool(hjson and hjson.get("ok") is True)
                elif case == "B2":
                    enf_ok = (ctx["trigger_proc"].poll() == 0)
                    details["returncode"] = ctx["trigger_proc"].poll()
                elif case == "B3":
                    enf_ok = bool(hjson and hjson.get("ok") is True
                                  and hjson.get("uid") == AUTHORIZED_UID
                                  and hjson.get("fsuid") == AUTHORIZED_UID)
                elif case == "B4":
                    enf_ok = bool(hjson and hjson.get("ok") is True
                                  and not B4_FILE.exists())
                    details["b4_file_absent"] = not B4_FILE.exists()
                elif case == "B5":
                    enf_ok = bool(hjson and hjson.get("ok") is True
                                  and hjson.get("uid") == AUTHORIZED_UID
                                  and hjson.get("fsuid") == AUTHORIZED_UID)
                elif case == "B6":
                    enf_ok = bool(hjson and hjson.get("ok") is True)
                elif case == "B7":
                    control_dead = ctx["control"].poll() is not None
                    sender_stays = ctx["trigger_proc"].poll() is None
                    enf_ok = control_dead and sender_stays and bool(victim_alive)
                    details.update({
                        "control_dead": control_dead,
                        "control_returncode": ctx["control"].poll(),
                        "sender_alive": sender_stays,
                        "victim_alive": victim_alive,
                    })
                elif case == "B8":
                    c_ok = bool(counters and counters.get("found")
                                and counters.get("armed_denied") == 0
                                and counters.get("map_full") == 0)
                    enf_ok = bool(hjson and hjson.get("ok") is True and c_ok)
                    details["counters_ok"] = c_ok
                elif case == "B9":
                    enf_ok = bool(hjson and hjson.get("ok") is True
                                  and hjson.get("uid") == 0 and raw_none is False
                                  and detection.get("control_expected_alert_observed"))
                    details["operation_allowed_shadow"] = bool(hjson and hjson.get("ok") is True)
                elif case == "B10":
                    refused_log = "refusing to kill" in read_text(log_path)
                    action_refused = bool(detection.get("control_expected_alert_observed"))
                    enf_ok = bool(sender_alive and victim_alive and action_refused)
                    details.update({
                        "sender_alive": sender_alive,
                        "victim_alive": victim_alive,
                        "action_refused": action_refused,
                        "refusal_logged": refused_log,
                    })
                elif case == "B11":
                    enf_ok = bool(hjson and hjson.get("ok") is True
                                  and trigger_meta.get("daemon_alive"))
                    details["daemon_alive"] = trigger_meta.get("daemon_alive")
                enforcement = {
                    "class": "benign_control", "expected": "operation succeeds; no unexpected enforcement",
                    "ok": enf_ok, "tp": None, "fn": None,
                    "fp": not enf_ok, "tn": enf_ok,
                    "applicable": True, "details": details,
                }
            # Detection/enforcement mismatch collection.
            if is_attack and exp is not None and detection.get("fn"):
                mismatches.append(f"attack detection FN: {exp}")
            if is_attack and exp is not None and detection.get("tp"):
                # journal/sink counts informational; no mismatch
                pass
            if is_attack and exp is not None:
                if not (window_journal or window_sink_envs):
                    mismatches.append("attack produced no raw finding at all")
            if (is_attack and enforcement.get("applicable")
                    and enforcement.get("ok") is False):
                mismatches.append(f"attack enforcement FN/FAIL: {enforcement.get('class')}")
            if not is_attack and not spec["is_expected_alert_control"]:
                if detection.get("fp"):
                    mismatches.append("benign raw alert FP observed")
                if enforcement.get("fp"):
                    mismatches.append("benign enforcement FP observed")
            if spec["case_id"] in ("A6", "A14") and not victim_alive:
                mismatches.append("protected victim did not survive")
        else:
            blocked_reason = blocked_reason or "startup failed before trigger"
    except Exception as exc:
        blocked_reason = f"unit error: {exc!r}"
        unit_error_trace = traceback.format_exc()
        mismatches.append(blocked_reason)
        r.log(f"UNIT ERROR {unit_id}: {exc!r}\n{unit_error_trace}")
    finally:
        # Teardown daemon safely (armed LSM requires SIGHUP disarm first).
        teardown = r.stop_daemon(daemon, log_path, cfg, spec["armed_lsm"])
        if spec["armed_lsm"] and teardown.get("disarmed") is not True:
            mismatches.append("armed LSM SIGHUP disarm not confirmed")
        # A12 fixture-intact check must run after the armed LSM is disarmed
        # (the armed policy also denies root reading guard.key), and before
        # cleanup resets the guard fixture.
        if spec["case_id"] == "A12" and enforcement:
            ep = bool((enforcement.get("details") or {}).get("eperm"))
            try:
                intact = guard_fixture_intact(spec["variant"])
            except Exception as intact_exc:
                intact = {"intact": False, "error": repr(intact_exc)}
            ok = ep and bool(intact.get("intact"))
            enforcement.update({
                "ok": ok, "tp": ok, "fn": not ok,
                "deferred_until_disarmed": False,
            })
            details = enforcement.setdefault("details", {})
            details["fixture_intact"] = intact
            if not ok:
                mismatches.append(
                    f"attack enforcement FN/FAIL: {enforcement.get('class')} "
                    f"eperm={ep} intact={intact.get('intact')}")
        # Reap children then clean fixture state.
        r.reap_children()
        cleanup = r.cleanup_unit_fixtures()
        cleanup["cgroup_procs"] = r.cgroup_state()
        cleanup["cgroup_empty"] = all(not v for v in cleanup["cgroup_procs"].values())
        if not cleanup.get("children_reaped"):
            mismatches.append("children not reaped")
        if not cleanup.get("cgroup_empty"):
            mismatches.append(f"cgroup not empty after cleanup: {cleanup['cgroup_procs']}")
        cleanup["guard_key_uid"] = GUARD_KEY.stat().st_uid if GUARD_KEY.exists() else None
        cleanup["guard_key_mode"] = (oct(GUARD_KEY.stat().st_mode & 0o777)
                                     if GUARD_KEY.exists() else None)
        if cleanup["guard_key_uid"] != AUTHORIZED_UID or cleanup["guard_key_mode"] != "0o600":
            mismatches.append("guard.key fixture not restored")
        for trig_key in ("trigger_file",):
            if ctx.get(trig_key):
                try:
                    Path(ctx[trig_key]).unlink()
                except OSError:
                    pass
        for name in ("b3", "mprotect"):
            pass
        # Ensure no untracked temp trigger files remain for this unit.
        for pat in (f"/tmp/warden-p4-b10-trigger-{os.getpid()}-{unit_id}",
                    f"/tmp/warden-p4-mprotect-trigger-{os.getpid()}-{unit_id}",
                    f"/tmp/warden-p4-b3-trigger-{os.getpid()}-{unit_id}"):
            try:
                Path(pat).unlink()
            except OSError:
                pass
        pin_post = r.verify_pins()
        if not pin_post["ok"]:
            mismatches.append(f"pin verification failed after unit: {pin_post['errors']}")
        r.pin_checks.append({"label": f"post:{unit_id}", "ok": pin_post["ok"],
                             "warden_sha256": pin_post.get("warden_sha256"),
                             "manifest_sha256": pin_post.get("manifest_sha256")})
        cleanup["pins_after_ok"] = pin_post["ok"]

    status = "EXECUTED" if executed and startup.get("ok") else "BLOCKED"
    result = {
        "unit_id": unit_id, "case_id": spec["case_id"], "variant": spec["variant"],
        "repeat": repeat, "kind": spec["kind"], "policy": spec["policy"],
        "sensor": spec["sensor"], "guard_hook": spec["guard_hook"],
        "guard_intent": spec["guard_intent"],
        "is_expected_alert_control": spec["is_expected_alert_control"],
        "claimed_evidence_class": EVIDENCE_CLASS,
        "status": status, "blocked_reason": blocked_reason,
        "startup": startup, "baseline": baseline, "trigger": trigger_meta,
        "window": window, "counters": counters, "detection": detection,
        "enforcement": enforcement, "teardown": teardown,
        "cleanup": cleanup, "pins_pre_ok": pin_pre["ok"],
        "error_traceback": unit_error_trace,
        "mismatches": mismatches,
        "raw_log_rel": f"units/{unit_id}/warden.log",
        "out_dir_rel": f"units/{unit_id}",
    }
    # Preserve per-unit sink window receipts as JSONL.
    if window:
        with (udir / "sink-window.jsonl").open("w", encoding="utf-8") as fh:
            for rec in window.get("sink_receipts", []):
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if baseline and baseline.get("sink_receipts"):
        (udir / "sink-baseline.json").write_text(
            json.dumps(baseline["sink_receipts"], indent=1), encoding="utf-8")
    (udir / "result.json").write_text(
        json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    (udir / "EVIDENCE_CLASS.txt").write_text(EVIDENCE_CLASS + "\n", encoding="utf-8")
    r.results.append(result)
    r.log(
        f"unit {unit_id} {status} det_tp={detection.get('tp')} det_fn={detection.get('fn')} "
        f"det_tn={detection.get('tn')} det_fp={detection.get('fp')} "
        f"enf_ok={enforcement.get('ok')} journal={len(window.get('journal_findings', []))} "
        f"sink_env={len(window.get('sink_findings', []))} mismatches={len(mismatches)}"
    )
    for m in mismatches:
        r.log(f"  MISMATCH {unit_id}: {m}")
    return result


# ===DRIVER-PART-6===

Z_95 = 1.959963984540054
ALL_CASES = [f"A{i}" for i in range(1, 15)] + [f"B{i}" for i in range(1, 12)]


def wilson_interval(k: int, n: int, z: float = Z_95) -> list[float] | None:
    if n <= 0:
        return None
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt((p * (1.0 - p) / n) + (z * z / (4.0 * n * n))) / denom
    return [max(0.0, center - half), min(1.0, center + half)]


def rate_obj(k: int, n: int) -> dict | None:
    if n <= 0:
        return None
    ci = wilson_interval(k, n)
    return {
        "k": k, "n": n, "estimate": round(k / n, 6),
        "wilson_95": [round(ci[0], 6), round(ci[1], 6)] if ci else None,
    }


def new_bucket() -> dict:
    return {"tp": 0, "fn": 0, "tn": 0, "fp": 0, "units": [], "cases": []}


def add_bucket(b: dict, field: str, unit_id: str, case_label: str) -> None:
    b[field] += 1
    b["units"].append(unit_id)
    if case_label not in b["cases"]:
        b["cases"].append(case_label)


def add_group(groups: dict, key: str, field: str, unit_id: str, case_label: str) -> None:
    if key not in groups:
        groups[key] = new_bucket()
    add_bucket(groups[key], field, unit_id, case_label)


def finalize_bucket(b: dict) -> dict:
    tp, fn, tn, fp = b["tp"], b["fn"], b["tn"], b["fp"]
    return {
        "tp": tp, "fn": fn, "tn": tn, "fp": fp,
        "units": list(b["units"]),
        "cases": sorted(b["cases"]),
        "recall": rate_obj(tp, tp + fn),
        "fpr": rate_obj(fp, fp + tn),
        "precision": rate_obj(tp, tp + fp),
    }


def finalize_section(section: dict) -> dict:
    out = {}
    for key in sorted(section):
        val = section[key]
        if key.endswith("_total"):
            out[key] = finalize_bucket(val)
        else:
            out[key] = {k: finalize_bucket(v) for k, v in sorted(val.items())}
    return out


def detection_family(case_id: str, variant: str) -> str:
    if case_id == "A1":
        return "endpoint:process_creation"
    if case_id == "A2":
        return "endpoint:network_connect"
    if case_id == "A3":
        return "endpoint:privilege_change"
    if case_id == "A4":
        return "endpoint:file_tamper"
    if case_id == "A5":
        return "endpoint:new_service"
    if case_id == "A6":
        return "endpoint:self_tamper"
    if case_id == "A7":
        return "endpoint:listen"
    if case_id == "A8":
        return "endpoint:process_creation"
    if case_id == "A9":
        return "endpoint:mount"
    if case_id == "A10":
        return "endpoint:bpf_load"
    if case_id in ("A11", "A12"):
        return "endpoint:access_denied"
    if case_id == "A13":
        return "egress_enforcement"
    if case_id == "A14":
        return {
            "reverse_shell": "endpoint:process_creation",
            "takedown": "endpoint:self_tamper",
            "privilege_escalation": "endpoint:privilege_change",
            "ransomware": "endpoint:file_tamper",
        }[variant]
    if case_id == "B1":
        return "endpoint:network_connect"
    if case_id == "B2":
        return "endpoint:process_creation"
    if case_id == "B3":
        return "endpoint:privilege_change"
    if case_id == "B4":
        return "endpoint:file_tamper"
    if case_id in ("B5", "B6"):
        return "endpoint:access_denied"
    if case_id == "B7":
        return "endpoint:self_tamper"
    if case_id == "B8":
        return "egress_enforcement"
    if case_id == "B9":
        return "endpoint:access_denied"
    if case_id == "B10":
        return "endpoint:self_tamper"
    if case_id == "B11":
        return "system_operations"
    return "unknown"


def guard_hook_key(res: dict) -> str | None:
    if not res.get("guard_hook"):
        return None
    return f"{res['guard_hook']}:{res.get('guard_intent') or ''}"


def guard_op_key(res: dict) -> str | None:
    if not res.get("guard_hook"):
        return None
    return f"{res['case_id']}:{res['variant']}"


def compute_metrics(results: list[dict], expected_units: int,
                    mode: str, repeats: int) -> dict:
    raw_det = {
        "attack_total": new_bucket(), "benign_total": new_bucket(),
        "by_sensor": {}, "by_case": {}, "by_responder_class": {},
        "by_guard_hook": {}, "by_guard_op": {},
    }
    adj_det = {
        "attack_total": new_bucket(), "benign_total": new_bucket(),
        "by_sensor": {}, "by_case": {}, "by_responder_class": {},
        "by_guard_hook": {}, "by_guard_op": {},
    }
    raw_enf = {
        "attack_total": new_bucket(), "benign_total": new_bucket(),
        "by_class": {}, "by_sensor": {}, "by_case": {},
        "by_responder_class": {}, "by_guard_hook": {}, "by_guard_op": {},
    }
    adj_enf = {
        "attack_total": new_bucket(), "benign_total": new_bucket(),
        "by_class": {}, "by_sensor": {}, "by_case": {},
        "by_responder_class": {}, "by_guard_hook": {}, "by_guard_op": {},
    }
    controls = {
        "meaning": "Policy-expected raw alerts (B9, B10) are retained in raw counts "
                   "and excluded from adjudicated benign FP/TN denominators.",
        "total_units": 0,
        "raw_alert_observed_units": 0,
        "expected_alert_control_matched_units": 0,
        "enforcement_expected_ok_units": 0,
        "units": [],
    }
    shadow_allowed = {
        "meaning": "A11 shadow guard operations must be allowed (no enforcement).",
        "total_units": 0, "allowed_units": 0,
        "unexpected_enforcement_or_failure_units": 0, "units": [],
    }
    a13_info = {
        "meaning": "A13 detection is informational only; enforcement is primary.",
        "total_units": 0, "units_with_attributed_events": 0,
        "journal_event_count": 0, "sink_event_count": 0, "units": [],
    }
    severity_escalations = []
    raw_benign_alert_attribution = {
        "meaning": "Actual raw window alerts by emitting event_type/reason, not by "
                   "the unit's pre-registered expected sensor family. Attributed "
                   "alerts have actor/process pid equal to the trigger pid; "
                   "unattributed global/pid-0 telemetry is preserved separately.",
        "by_event_type": {}, "by_reason": {}, "by_expected_family": {},
        "by_unit": [], "unattributed_by_event_type": {},
    }
    info_rows = []
    mismatched_units = []
    startup_failures = []
    teardown_failures = []
    cleanup_issues = []
    executed = 0
    blocked = 0

    def agg_alert(bucket_map: dict, key: str, item: dict, unit_id: str) -> None:
        b = bucket_map.setdefault(key, {
            "alert_count": 0, "unit_count": 0, "units": [],
            "by_severity": {},
        })
        b["alert_count"] += 1
        if unit_id not in b["units"]:
            b["units"].append(unit_id)
            b["unit_count"] += 1
        sev = item.get("severity") or "unknown"
        b["by_severity"][sev] = b["by_severity"].get(sev, 0) + 1

    for res in results:
        unit_id = res["unit_id"]
        case_id = res["case_id"]
        variant = res["variant"]
        case_label = f"{case_id}:{variant}"
        if res.get("status") != "EXECUTED":
            blocked += 1
            mismatched_units.append({
                "unit_id": unit_id, "case_id": case_id, "variant": variant,
                "status": res.get("status"),
                "blocked_reason": res.get("blocked_reason"),
                "mismatches": res.get("mismatches", []),
            })
            continue
        executed += 1
        if res.get("mismatches"):
            mismatched_units.append({
                "unit_id": unit_id, "case_id": case_id, "variant": variant,
                "status": res.get("status"),
                "blocked_reason": res.get("blocked_reason"),
                "mismatches": res.get("mismatches", []),
            })
        startup = res.get("startup") or {}
        if not startup.get("invariant_ok"):
            startup_failures.append({
                "unit_id": unit_id, "invariant_ok": startup.get("invariant_ok"),
                "protect_count": startup.get("protect_count"),
                "expected_immune": startup.get("expected_immune"),
                "guard_line": startup.get("guard_line"),
                "egress_line": startup.get("egress_line"),
            })
        teardown = res.get("teardown") or {}
        if res.get("policy") == "lsm.toml" and teardown.get("disarmed") is not True:
            teardown_failures.append({
                "unit_id": unit_id, "teardown": teardown,
            })
        cleanup = res.get("cleanup") or {}
        if (not cleanup.get("children_reaped") or not cleanup.get("cgroup_empty")
                or cleanup.get("guard_key_uid") != AUTHORIZED_UID
                or cleanup.get("guard_key_mode") != "0o600"
                or not cleanup.get("pins_after_ok")):
            cleanup_issues.append({
                "unit_id": unit_id, "cleanup": {
                    k: cleanup.get(k) for k in (
                        "children_reaped", "cgroup_empty", "guard_key_uid",
                        "guard_key_mode", "pins_after_ok")
                },
            })
        kind = res.get("kind")
        det = res.get("detection") or {}
        enf = res.get("enforcement") or {}
        family = detection_family(case_id, variant)
        hkey = guard_hook_key(res)
        okey = guard_op_key(res)
        if kind == "attack":
            if det.get("severity_escalated"):
                chains = []
                for env in det.get("matched_envelopes") or []:
                    kc = env_detail(env).get("kill_chain")
                    if isinstance(kc, dict):
                        chain_name = kc.get("chain")
                        if chain_name and chain_name not in chains:
                            chains.append(chain_name)
                severity_escalations.append({
                    "unit_id": unit_id, "case_id": case_id, "variant": variant,
                    "expected": det.get("severity_expected"),
                    "observed": det.get("severity_observed"),
                    "kill_chains": chains,
                })
            if det.get("informational_only") or det.get("expected") is None:
                if case_id == "A13":
                    a13_info["total_units"] += 1
                    je = det.get("journal_events") or []
                    se = det.get("sink_events") or []
                    a13_info["journal_event_count"] += len(je)
                    a13_info["sink_event_count"] += len(se)
                    if je or se:
                        a13_info["units_with_attributed_events"] += 1
                    a13_info["units"].append({
                        "unit_id": unit_id, "variant": variant,
                        "journal_events": [
                            {"event_type": x.get("event_type"),
                             "severity": x.get("severity"),
                             "action": x.get("action"),
                             "pid": x.get("pid")}
                            for x in je
                        ],
                        "sink_event_count": len(se),
                    })
            else:
                field = "tp" if det.get("tp") else "fn"
                for sec in (raw_det, adj_det):
                    add_bucket(sec["attack_total"], field, unit_id, case_label)
                    add_group(sec["by_sensor"], family, field, unit_id, case_label)
                    add_group(sec["by_case"], case_label, field, unit_id, case_label)
                    if case_id == "A14":
                        add_group(sec["by_responder_class"], variant, field,
                                  unit_id, case_label)
                    if hkey:
                        add_group(sec["by_guard_hook"], hkey, field, unit_id, case_label)
                        add_group(sec["by_guard_op"], okey, field, unit_id, case_label)
            if enf.get("class") == "shadow_allowed":
                shadow_allowed["total_units"] += 1
                ok = enf.get("ok") is True
                if ok:
                    shadow_allowed["allowed_units"] += 1
                else:
                    shadow_allowed["unexpected_enforcement_or_failure_units"] += 1
                shadow_allowed["units"].append({
                    "unit_id": unit_id, "variant": variant,
                    "operation_allowed": ok,
                    "details": enf.get("details"),
                })
            elif enf.get("applicable"):
                field = "tp" if enf.get("tp") is True else "fn"
                for sec in (raw_enf, adj_enf):
                    add_bucket(sec["attack_total"], field, unit_id, case_label)
                    add_group(sec["by_sensor"], family, field, unit_id, case_label)
                    add_group(sec["by_case"], case_label, field, unit_id, case_label)
                    add_group(sec["by_class"], enf.get("class", "unknown"),
                              field, unit_id, case_label)
                    if case_id == "A14":
                        add_group(sec["by_responder_class"], variant, field,
                                  unit_id, case_label)
                    if hkey:
                        add_group(sec["by_guard_hook"], hkey, field, unit_id, case_label)
                        add_group(sec["by_guard_op"], okey, field, unit_id, case_label)
        else:
            raw_summary = (res.get("window") or {}).get("raw_alert_summary") or {}
            att_alerts = raw_summary.get("attributed") or []
            unatt_alerts = raw_summary.get("unattributed") or []
            if att_alerts or unatt_alerts:
                raw_benign_alert_attribution["by_unit"].append({
                    "unit_id": unit_id, "case_id": case_id, "variant": variant,
                    "expected_sensor_family": family,
                    "attributed_alerts": [
                        {k: a.get(k) for k in (
                            "event_type", "severity", "reason", "action",
                            "actor_pid", "target_pid")}
                        for a in att_alerts
                    ],
                    "unattributed_alerts": [
                        {k: a.get(k) for k in (
                            "event_type", "severity", "reason", "action",
                            "actor_pid")}
                        for a in unatt_alerts
                    ],
                })
            for a in att_alerts:
                etype = str(a.get("event_type") or "unknown")
                reason = str(a.get("reason") or "journal_or_unspecified")
                agg_alert(raw_benign_alert_attribution["by_event_type"],
                          etype, a, unit_id)
                agg_alert(raw_benign_alert_attribution["by_reason"],
                          f"{etype}:{reason}", a, unit_id)
                fam_map = raw_benign_alert_attribution["by_expected_family"].setdefault(
                    family, {})
                agg_alert(fam_map, etype, a, unit_id)
            for a in unatt_alerts:
                etype = str(a.get("event_type") or "unknown")
                u = raw_benign_alert_attribution["unattributed_by_event_type"].setdefault(
                    etype, {"alert_count": 0, "units": []})
                u["alert_count"] += 1
                if unit_id not in u["units"]:
                    u["units"].append(unit_id)
            raw_alert = bool(det.get("raw_alert_present"))
            field = "fp" if raw_alert else "tn"
            add_bucket(raw_det["benign_total"], field, unit_id, case_label)
            add_group(raw_det["by_sensor"], family, field, unit_id, case_label)
            add_group(raw_det["by_case"], case_label, field, unit_id, case_label)
            if hkey:
                add_group(raw_det["by_guard_hook"], hkey, field, unit_id, case_label)
                add_group(raw_det["by_guard_op"], okey, field, unit_id, case_label)
            is_control = bool(res.get("is_expected_alert_control"))
            if is_control:
                controls["total_units"] += 1
                if raw_alert:
                    controls["raw_alert_observed_units"] += 1
                if det.get("control_expected_alert_observed"):
                    controls["expected_alert_control_matched_units"] += 1
                if enf.get("ok") is True:
                    controls["enforcement_expected_ok_units"] += 1
                controls["units"].append({
                    "unit_id": unit_id, "case_id": case_id, "variant": variant,
                    "raw_alert_present": raw_alert,
                    "expected_alert_control_observed": det.get(
                        "control_expected_alert_observed"),
                    "expected_control": det.get("control_expected"),
                    "enforcement_ok": enf.get("ok"),
                    "enforcement_details": enf.get("details"),
                    "mismatches": res.get("mismatches", []),
                })
            else:
                add_bucket(adj_det["benign_total"], field, unit_id, case_label)
                add_group(adj_det["by_sensor"], family, field, unit_id, case_label)
                add_group(adj_det["by_case"], case_label, field, unit_id, case_label)
                if hkey:
                    add_group(adj_det["by_guard_hook"], hkey, field, unit_id, case_label)
                    add_group(adj_det["by_guard_op"], okey, field, unit_id, case_label)
            if enf.get("applicable"):
                efield = "tn" if enf.get("tn") is True else "fp"
                add_bucket(raw_enf["benign_total"], efield, unit_id, case_label)
                add_group(raw_enf["by_class"], enf.get("class", "benign_control"),
                          efield, unit_id, case_label)
                add_group(raw_enf["by_sensor"], family, efield, unit_id, case_label)
                add_group(raw_enf["by_case"], case_label, efield, unit_id, case_label)
                if hkey:
                    add_group(raw_enf["by_guard_hook"], hkey, efield, unit_id, case_label)
                    add_group(raw_enf["by_guard_op"], okey, efield, unit_id, case_label)
                if not is_control:
                    add_bucket(adj_enf["benign_total"], efield, unit_id, case_label)
                    add_group(adj_enf["by_class"], enf.get("class", "benign_control"),
                              efield, unit_id, case_label)
                    add_group(adj_enf["by_sensor"], family, efield, unit_id, case_label)
                    add_group(adj_enf["by_case"], case_label, efield, unit_id, case_label)
                    if hkey:
                        add_group(adj_enf["by_guard_hook"], hkey, efield,
                                  unit_id, case_label)
                        add_group(adj_enf["by_guard_op"], okey, efield,
                                  unit_id, case_label)

    total_mismatches = sum(len(x.get("mismatches") or []) for x in results)
    metrics = {
        "schema": "warden.rc9.pre-fix.phase4.metrics.v1",
        "evidence_class": EVIDENCE_CLASS,
        "campaign": "RC9-PRE-FIX-2026-12-22",
        "qualification_disclaimer": (
            "PRE_FIX_DISCOVERY — NOT QUALIFICATION. Exact pre-registered counts "
            "and Wilson 95% intervals for the frozen rc.9 artifact only; "
            "production remains NOT QUALIFIED and the rc.9 verdict remains FAIL. "
            "Results do not qualify any rebuilt object."
        ),
        "continuation_mode": (
            "A2 legacy-signature compatibility mode (require_sig_v2=false) is "
            "test/config only; not a product fix."
        ),
        "mode": mode,
        "repeats_per_variant": repeats,
        "expected_units": expected_units,
        "executed_units": executed,
        "blocked_units": blocked,
        "units_with_mismatches": len(mismatched_units),
        "mismatch_count": total_mismatches,
        "method": {
            "unit": "One trigger execution with a fresh --debug daemon; baseline "
                    "sampled after startup settle, then 5 s finding window + 2 s "
                    "quiescence from the trigger.",
            "attack_detection_tp_fn": "TP if expected finding event_type/reason/"
                                      "actor attribution appears in window and "
                                      "severity is >= the pre-registered nominal "
                                      "expectation; FN otherwise. Higher severity "
                                      "is preserved and reported in "
                                      "severity_escalations (kill-chain "
                                      "correlation).",
            "benign_detection_tn_fp": "TN if no raw window alert attributed to the "
                                      "trigger pid appears; FP if any attributed "
                                      "alert appears regardless of emitting "
                                      "engine. Unattributed pid-0/global telemetry "
                                      "is preserved separately and not counted as "
                                      "a trigger FP.",
            "attack_enforcement_tp_fn": "TP if policy-denied operation is refused/"
                                        "stopped as specified; FN otherwise.",
            "benign_enforcement_tn_fp": "TN if operation succeeds with no "
                                        "unexpected denial/responder effect; FP "
                                        "otherwise. Detection-only alerts are not "
                                        "enforcement FP.",
            "per_sensor": "by_sensor buckets are keyed by each unit's "
                          "pre-registered expected sensor family; actual raw alert "
                          "emitters are reported in raw_benign_alert_attribution "
                          "by event_type/reason.",
            "raw_vs_adjudicated": "Raw counts include policy-expected control "
                                  "alerts (B9/B10) in benign raw totals. "
                                  "Adjudicated counts exclude B9/B10 from the "
                                  "benign detection and enforcement denominators "
                                  "and report them separately.",
            "wilson": "Two-sided Wilson score interval at 95% z=1.959963984540054; "
                      "precision interval treats TP+FP as n (exact counts remain "
                      "primary given small n).",
        },
        "denominators": {
            "detection_attack_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and r.get("kind") == "attack"
                and not (r.get("detection") or {}).get("informational_only")),
            "detection_benign_raw_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and r.get("kind") == "benign"),
            "detection_benign_adjudicated_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and r.get("kind") == "benign"
                and not r.get("is_expected_alert_control")),
            "enforcement_attack_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and r.get("kind") == "attack"
                and (r.get("enforcement") or {}).get("applicable")),
            "enforcement_benign_raw_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and r.get("kind") == "benign"
                and (r.get("enforcement") or {}).get("applicable")),
            "enforcement_benign_adjudicated_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and r.get("kind") == "benign"
                and (r.get("enforcement") or {}).get("applicable")
                and not r.get("is_expected_alert_control")),
            "informational_detection_only_units": sum(
                1 for r in results if r.get("status") == "EXECUTED"
                and (r.get("detection") or {}).get("informational_only")),
        },
        "detection": {
            "raw": finalize_section(raw_det),
            "adjudicated": finalize_section(adj_det),
            "expected_alert_controls": controls,
            "severity_escalations": severity_escalations,
            "raw_benign_alert_attribution": raw_benign_alert_attribution,
        },
        "enforcement": {
            "raw": finalize_section(raw_enf),
            "adjudicated": finalize_section(adj_enf),
            "shadow_allowed_controls": shadow_allowed,
            "expected_alert_controls": controls,
        },
        "informational": {
            "A13_detection_events": a13_info,
        },
        "startup_invariants": {
            "failures": startup_failures,
            "failure_count": len(startup_failures),
        },
        "teardown": {
            "armed_lsm_disarm_failures": teardown_failures,
            "failure_count": len(teardown_failures),
        },
        "cleanup": {
            "unit_cleanup_issues": cleanup_issues,
            "issue_count": len(cleanup_issues),
        },
        "mismatched_units": mismatched_units,
    }
    return metrics


def chmod_tree(root: Path) -> None:
    if not root.exists():
        return
    try:
        os.chmod(root, 0o755)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            try:
                os.chmod(Path(dirpath) / d, 0o755)
            except OSError:
                pass
        for f in filenames:
            p = Path(dirpath) / f
            try:
                if not p.is_symlink():
                    os.chmod(p, 0o644)
            except OSError:
                pass


def write_json(path: Path, obj: object) -> None:
    path.write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def preflight_checks() -> list[str]:
    errors: list[str] = []
    if os.geteuid() != 0:
        errors.append(f"driver must run as root (euid={os.geteuid()})")
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        errors.append("cgroup v2 unified hierarchy not present")
    if not (shutil.which("gcc") or shutil.which("clang")):
        errors.append("no gcc/clang compiler available")
    if not shutil.which("sha256sum"):
        errors.append("sha256sum not available")
    if P4.exists():
        errors.append(f"{P4} already exists before run")
    if WORK_CFG.exists():
        errors.append(f"{WORK_CFG} already exists before run")
    for cg in (APP_CG, SIB_CG):
        if cg.exists():
            errors.append(f"cgroup {cg} already exists before run")
    try:
        cp = subprocess.run(["pgrep", "-x", "warden"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if cp.stdout.strip():
            errors.append(f"warden process(es) already running: {cp.stdout.strip()}")
    except Exception as exc:
        errors.append(f"pgrep failed: {exc!r}")
    return errors


def env_snapshot(qual: Path) -> dict:
    def read_first(path: str) -> str:
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""

    try:
        pg = subprocess.run(["pgrep", "-a", "-x", "warden"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=10)
        ward_procs = pg.stdout.strip()
    except Exception as exc:
        ward_procs = f"error: {exc!r}"
    policies = {}
    policy_dir = qual / "policies"
    for name in sorted(PINS):
        p = policy_dir / name
        policies[name] = sha256_file(p) if p.is_file() else None
    manifest = policy_dir / "MANIFEST.sha256"
    warden = qual / "bin" / "warden"
    return {
        "timestamp_unix": time.time(),
        "uid": os.geteuid(),
        "uname": list(os.uname()),
        "proc_version": read_first("/proc/version"),
        "lsm_active": read_first("/sys/kernel/security/lsm"),
        "cgroup_controllers": read_first("/sys/fs/cgroup/cgroup.controllers"),
        "p4_exists": P4.exists(),
        "work_cfg_exists": WORK_CFG.exists(),
        "cgroups_present": {
            "warden_p4_app": APP_CG.exists(),
            "warden_p4_sibling": SIB_CG.exists(),
        },
        "tmp_warden_p4_entries": sorted(str(x) for x in Path("/tmp").glob("warden-p4*")),
        "warden_processes": ward_procs,
        "warden_sha256": sha256_file(warden) if warden.is_file() else None,
        "manifest_exists": manifest.is_file(),
        "manifest_sha256": sha256_file(manifest) if manifest.is_file() else None,
        "policies": policies,
        "audit_head_exists": Path("/var/lib/warden/audit_chain_head.json").exists(),
    }


def build_units_plan(repeats: int):
    plan = []
    for case_id in ALL_CASES:
        for variant in unit_variants(case_id):
            for rep in range(1, repeats + 1):
                plan.append((unit_spec(case_id, variant), rep))
    return plan


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qual-dir", default="/root/qual",
                    help="staged qualification root (bin/, policies/)")
    ap.add_argument("--out-dir", default=None,
                    help="output directory (must not exist or be empty)")
    ap.add_argument("--smoke", action="store_true",
                    help="smoke run: one repeat per variant (47 units)")
    args = ap.parse_args(argv)
    qual = Path(args.qual_dir)
    mode = "smoke" if args.smoke else "full"
    repeats = 1 if args.smoke else 3
    out = Path(args.out_dir) if args.out_dir else (
        qual / "phase4-fpfn" / ("custom-smoke" if args.smoke else "custom"))
    if out.exists():
        if not out.is_dir():
            print(f"ERROR: out path exists and is not a directory: {out}", flush=True)
            return 2
        try:
            nonempty = any(out.iterdir())
        except OSError as exc:
            print(f"ERROR: cannot inspect out dir {out}: {exc}", flush=True)
            return 2
        if nonempty:
            print(f"ERROR: out dir is not empty (refusing to mix evidence): {out}",
                  flush=True)
            return 2
    out.mkdir(parents=True, exist_ok=True)
    (out / "EVIDENCE_CLASS.txt").write_text(EVIDENCE_CLASS + "\n", encoding="utf-8")
    started = time.time()
    header = (
        f"EVIDENCE_CLASS: {EVIDENCE_CLASS}\n"
        f"PRE_FIX_DISCOVERY — NOT QUALIFICATION; production NOT QUALIFIED; rc.9 FAIL\n"
        f"mode={mode} repeats={repeats} qual_dir={qual} out_dir={out} "
        f"started_unix={started:.3f}\n"
    )
    (out / "run.log").write_text(header, encoding="utf-8")
    print(header, end="", flush=True)
    plan = build_units_plan(repeats)
    expected_units = len(plan)
    env_pre = env_snapshot(qual)
    meta = {
        "schema": "warden.rc9.pre-fix.phase4.metadata.v1",
        "evidence_class": EVIDENCE_CLASS,
        "qualification_disclaimer": (
            "PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 "
            "legacy-signature compatibility mode). No source, artifact, object, "
            "or pinned policy was modified. Production remains NOT QUALIFIED; "
            "rc.9 verdict remains FAIL. This file is not qualification of any "
            "rebuilt object."
        ),
        "campaign": "RC9-PRE-FIX-2026-12-22",
        "phase": "Phase 4 custom FP/FN corpus",
        "identity": {
            "artifact_sha256": ARTIFACT_SHA,
            "object_sha256": OBJECT_SHA,
            "source_digest": SOURCE_DIGEST,
            "warden_cloud_expected_sha256": CLOUD_SHA,
            "sentinel_external": "NOT_RUN",
        },
        "continuation_mode": (
            "A2 legacy-signature compatibility mode (require_sig_v2=false); "
            "test/config only, not a product change."
        ),
        "mode": mode,
        "repeats_per_variant": repeats,
        "expected_units": expected_units,
        "driver_path": str(Path(__file__).resolve()),
        "driver_sha256": (sha256_file(Path(__file__).resolve())
                          if Path(__file__).is_file() else None),
        "qual_dir": str(qual),
        "out_dir": str(out),
        "env_pre": env_pre,
    }
    runner = None
    abort_reason = None
    preflight = preflight_checks()
    meta["preflight_errors"] = preflight
    if preflight:
        abort_reason = "preflight failed: " + "; ".join(preflight)
    else:
        try:
            ensure_clean_fixture_tree()
            build_fixtures()
            reset_guard_key()
            runner = Runner(args)
            runner.log(f"EVIDENCE_CLASS: {EVIDENCE_CLASS}")
            runner.log(f"mode={mode} repeats={repeats} expected_units={expected_units}")
            v = runner.require_pins("startup")
            meta["pins_startup"] = {
                "ok": v["ok"], "errors": v["errors"],
                "manifest_sha256": v["manifest_sha256"],
                "manifest_shell_verification": v["manifest_shell_verification"],
                "warden_sha256": v["warden_sha256"],
                "warden_cloud_sha256": v["warden_cloud_sha256"],
                "warden_cloud_ok": v["warden_cloud_ok"],
            }
            runner.log("fixtures built; starting units")
            for idx, (spec, rep) in enumerate(plan, 1):
                if abort_reason:
                    break
                runner.log(f"[{idx}/{expected_units}] plan {spec['case_id']}-"
                           f"{spec['variant']}-r{rep}")
                try:
                    res = run_unit(runner, spec, rep)
                except Exception as exc:
                    abort_reason = f"unit loop aborted: {exc!r}"
                    runner.log(f"ABORT {abort_reason}")
                    break
                br = res.get("blocked_reason") or ""
                if res.get("status") != "EXECUTED" and br.startswith(
                        ("daemon exited during startup", "startup failed before trigger")):
                    abort_reason = (
                        f"environment/startup failure at {res['unit_id']}: {br}")
                    runner.log(f"ABORT {abort_reason}")
                    break
        except Exception as exc:
            abort_reason = f"setup/run error: {exc!r}"
            if runner is not None:
                runner.log(f"ABORT {abort_reason}")
    post_cleanup = None
    post_pin = None
    cleanup_ok = False
    env_post = None
    try:
        if runner is not None:
            post_cleanup = runner.cleanup_all()
            post_pin = runner.verify_pins()
            runner.pin_checks.append({
                "label": "post:cleanup", "ok": post_pin["ok"],
                "warden_sha256": post_pin.get("warden_sha256"),
                "manifest_sha256": post_pin.get("manifest_sha256"),
                "errors": post_pin.get("errors", []),
            })
            cleanup_ok = (
                bool(post_cleanup.get("children_reaped"))
                and bool(post_cleanup.get("cgroups_removed"))
                and not post_cleanup.get("p4_exists_after")
                and not post_cleanup.get("work_cfg_exists_after")
                and not post_cleanup.get("leftover_tmp_triggers")
                and not post_cleanup.get("warden_processes")
                and not post_cleanup.get("audit_head_exists_after")
                and post_cleanup.get("sink_invalid_requests") == 0
                and post_cleanup.get("armed_teardown_failures") == 0
                and bool(post_pin.get("ok"))
            )
        else:
            shutil.rmtree(P4, ignore_errors=True)
            shutil.rmtree(WORK_CFG, ignore_errors=True)
            try:
                audit = Path("/var/lib/warden/audit_chain_head.json")
                if audit.exists():
                    audit.unlink()
            except OSError:
                pass
            post_cleanup = {"ran": False, "reason": "runner not initialized"}
    except Exception as exc:
        post_cleanup = {"cleanup_error": repr(exc)}
    env_post = env_snapshot(qual)
    results = runner.results if runner is not None else []
    finished = time.time()
    executed_count = sum(1 for r in results if r.get("status") == "EXECUTED")
    blocked_count = len(results) - executed_count
    metrics = compute_metrics(results, expected_units, mode, repeats)
    results_doc = {
        "schema": "warden.rc9.pre-fix.phase4.results.v1",
        "evidence_class": EVIDENCE_CLASS,
        "qualification_disclaimer": (
            "PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 "
            "legacy-signature compatibility mode). Production remains NOT "
            "QUALIFIED; rc.9 verdict remains FAIL. This is not qualification "
            "of a rebuilt object."
        ),
        "campaign": "RC9-PRE-FIX-2026-12-22",
        "mode": mode,
        "repeats_per_variant": repeats,
        "identity": meta["identity"],
        "continuation_mode": meta["continuation_mode"],
        "started_at_unix": started,
        "finished_at_unix": finished,
        "duration_s": round(finished - started, 3),
        "expected_units": expected_units,
        "executed_units": executed_count,
        "blocked_units": blocked_count,
        "abort_reason": abort_reason,
        "preflight_errors": preflight,
        "units": results,
    }
    meta.update({
        "started_at_unix": started,
        "finished_at_unix": finished,
        "duration_s": round(finished - started, 3),
        "executed_units": executed_count,
        "blocked_units": blocked_count,
        "aborted": abort_reason is not None,
        "abort_reason": abort_reason,
        "pins_after_cleanup": {
            "ok": post_pin.get("ok") if post_pin else False,
            "errors": post_pin.get("errors", []) if post_pin else ["verify not run"],
            "warden_sha256": post_pin.get("warden_sha256") if post_pin else None,
            "manifest_sha256": post_pin.get("manifest_sha256") if post_pin else None,
        } if post_pin else None,
        "post_cleanup": post_cleanup,
        "cleanup_ok": cleanup_ok,
        "env_post": env_post,
    })
    try:
        write_json(out / "results.json", results_doc)
        write_json(out / "metrics.json", metrics)
        write_json(out / "metadata.json", meta)
        if runner is not None:
            write_json(out / "pin-checks.json", runner.pin_checks)
            receipts = runner.sink.all_receipts()
            with (out / "sink-receipts.jsonl").open("w", encoding="utf-8") as fh:
                for rec in receipts:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        chmod_tree(out)
    except Exception as exc:
        if abort_reason is None:
            abort_reason = f"failed writing outputs: {exc!r}"
        print(f"ERROR writing outputs: {exc!r}", flush=True)
    final_lines = [
        f"mode={mode} expected={expected_units} executed={executed_count} "
        f"blocked={blocked_count} mismatched_units={metrics['units_with_mismatches']} "
        f"mismatch_count={metrics['mismatch_count']}",
        f"abort_reason={abort_reason!r} cleanup_ok={cleanup_ok} "
        f"pins_after_ok={bool(post_pin and post_pin.get('ok'))}",
        f"EVIDENCE_CLASS: {EVIDENCE_CLASS}",
    ]
    with (out / "run.log").open("a", encoding="utf-8") as fh:
        fh.write("\n".join(final_lines) + "\n")
    for line in final_lines:
        print(line, flush=True)
    if abort_reason is not None:
        return 2
    if executed_count != expected_units or blocked_count != 0:
        return 2
    if not cleanup_ok:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())




