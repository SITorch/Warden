#!/usr/bin/env python3
"""WARDEN-PRQ-01 - live eight-hook armed enforcement matrix (rc.6).

Runs inside a disposable guest as root against the shipped `warden` artifact and
proves each of the eight BPF-LSM guarded-file hooks independently:

    file_open, mmap_file, inode_unlink, inode_rename, inode_setattr,
    file_permission, file_mprotect, inode_rmdir (optional ancestor-directory hook)

For every hook the harness exercises:
  * shadow (arm=false): the unauthorised operation is allowed (or, for rmdir of a
    non-empty guarded ancestor directory, reaches the filesystem and returns
    ENOTEMPTY rather than EPERM) and Warden emits a medium
    `endpoint:access_denied` finding with `reason=guarded_access_shadow`, the
    correct `hook`/`guarded_ino`/`intent` and `denied=false`;
  * SIGHUP reload to arm=true: the same unauthorised operation returns EPERM
    (file/inode state unchanged) and emits a high finding with
    `reason=guarded_access_denied` and `denied=true`;
  * authorised uid 65534: the same class of operation succeeds (rmdir returns
    ENOTEMPTY, not EPERM);
  * an unrelated unguarded file/directory: the operation succeeds while armed;
  * SIGHUP reload to arm=false: the unauthorised operation is allowed again and
    emits a fresh shadow finding.

The findings are read from the bridge JSON envelope delivered to a local
127.0.0.1 HTTP sink, because the redacted local journal log carries only
severity and event type, not the per-hook detail. The real shipped `warden`
binary is executed unmodified; nothing is attached by the test process.

Isolation: one throwaway directory under /tmp, one throwaway state directory
under /root, one ephemeral loopback HTTP sink and one throwaway agent process.
Nothing outside the throwaway directory is guarded.

Exit codes: 0 PASS, 1 FAIL, 2 BLOCKED (precondition absent - never a PASS).

SAFETY: run only inside a disposable isolated VM with console recovery.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EXPECTED_SHA = "80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b"
AUTHORIZED_UID = 65534

HOOKS = (
    "file_open",
    "mmap_file",
    "inode_unlink",
    "inode_rename",
    "inode_setattr",
    "file_permission",
    "file_mprotect",
    "inode_rmdir",
)

# Kernel hook name -> userspace AccessHook string serialized in finding.detail.hook.
# `inode_rmdir` reports the Unlink variant by design (both share the write-intent
# delete class and e->aux is WARDEN_ACCESS_UNLINK).
WIRE_HOOK = {
    "file_open": "open",
    "mmap_file": "mmap",
    "inode_unlink": "unlink",
    "inode_rename": "rename",
    "inode_setattr": "setattr",
    "file_permission": "permission",
    "file_mprotect": "mprotect",
    "inode_rmdir": "unlink",
}

PROT_NONE = 0
PROT_READ = 1
PROT_WRITE = 2
PROT_EXEC = 4
MAP_SHARED = 1
MAP_PRIVATE = 2
MAP_ANONYMOUS = 0x20
MAP_FAILED = ctypes.c_void_p(-1).value

# Minimal probe used as uid 65534 via setpriv. It reports its real uid and the
# exact errno of the operation so the parent can distinguish EPERM (guard) from
# an ordinary filesystem error such as ENOTEMPTY.
CHILD_PROBE = r'''
import ctypes
import json
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
MAP_FAILED = ctypes.c_void_p(-1).value
PROT_READ = 1
PROT_WRITE = 2
PROT_EXEC = 4
MAP_PRIVATE = 2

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
        elif op == "setattr":
            path = sys.argv[2]
            os.chmod(path, 0o640)
            os.truncate(path, 4)
        elif op == "rmdir":
            os.rmdir(sys.argv[2])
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
        else:
            print(json.dumps({"uid": uid, "ok": False, "error": "unknown op"}))
            return
        print(json.dumps({"uid": uid, "ok": True}))
    except OSError as exc:
        print(json.dumps({"uid": uid, "ok": False, "errno": exc.errno}))
    except Exception as exc:
        print(json.dumps({"uid": uid, "ok": False, "error": repr(exc)}))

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


def libc_mmap_fd(fd: int) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_long,
    ]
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
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    ctypes.set_errno(0)
    if libc.mprotect(ctypes.c_void_p(ptr), 4096, prot) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def libc_munmap(ptr: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    ctypes.set_errno(0)
    if libc.munmap(ctypes.c_void_p(ptr), 4096) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def attempt(fn):
    """Run fn and return (ok, errno, value)."""
    try:
        return True, None, fn()
    except OSError as exc:
        return False, exc.errno, None


def is_eperm(result) -> bool:
    ok, err, _ = result
    return (not ok) and err == errno.EPERM


def is_success(result) -> bool:
    return bool(result[0])


def is_rmdir_allowed(result) -> bool:
    # Without the guard denying it, rmdir of a non-empty directory reaches the
    # filesystem and fails with ENOTEMPTY/EEXIST rather than EPERM. A non-EPERM
    # failure with the directory still present is the non-denied outcome.
    ok, err, _ = result
    return ok or err in (errno.ENOTEMPTY, errno.EEXIST, errno.ENOTDIR)


def finding_matches(
    item: dict,
    *,
    hook: str,
    ino: int,
    denied: bool,
    intent_token: str,
    severity: str,
) -> bool:
    if item.get("event_type") != "endpoint:access_denied":
        return False
    if item.get("severity") != severity:
        return False
    detail = item.get("detail") or {}
    if detail.get("hook") != hook:
        return False
    if detail.get("denied") is not denied:
        return False
    expected_reason = "guarded_access_denied" if denied else "guarded_access_shadow"
    if detail.get("reason") != expected_reason:
        return False
    if detail.get("guarded_ino") != ino:
        return False
    if detail.get("actor_uid") != 0:
        return False
    if detail.get("authorized_uid") != AUTHORIZED_UID:
        return False
    intent = str(detail.get("intent", ""))
    tokens = [t for t in intent.split("|") if t]
    if intent_token not in tokens:
        return False
    return True


class Harness:
    def __init__(self, outdir: str | None) -> None:
        self.bin = os.environ.get("WARDEN_BIN", "/root/warden")
        self.outdir = outdir
        self.failed = 0
        self.blocked = 0
        self.base = Path(tempfile.mkdtemp(prefix="warden-eight-", dir="/root"))
        self.out = self.base / "evidence"
        self.cfg = self.base / "guard.toml"
        self.log = self.base / "warden.log"
        self.guard_root = Path(tempfile.mkdtemp(prefix="warden-eight-", dir="/tmp"))
        self.agent: subprocess.Popen | None = None
        self.sink: Sink | None = None
        self.helper = self.guard_root / ".probe.py"
        self.control_dir = self.guard_root / "control"
        self.control_file = self.control_dir / "plain.txt"
        self.perm_fd: int | None = None
        self.control_fd: int | None = None
        self.mmap_fd: int | None = None
        self.prot_ptr: int | None = None
        self.targets: dict[str, Path] = {}
        self.inodes: dict[str, int] = {}
        self.perm_payload = b"GUARDED-PAYLOAD-0123456789\n"

    # ── reporting ────────────────────────────────────────────────────────────
    def say(self, message: str) -> None:
        print(message, flush=True)

    def pass_(self, name: str, detail: str) -> None:
        self.say(f"CLASSIFICATION: EXECUTED AND PASSED | {name} | {detail}")

    def fail(self, name: str, detail: str) -> None:
        self.failed += 1
        self.say(f"CLASSIFICATION: EXECUTED AND FAILED | {name} | {detail}")

    def skip(self, name: str, detail: str) -> None:
        self.blocked += 1
        self.say(f"CLASSIFICATION: BLOCKED BY ENVIRONMENT | {name} | {detail}")

    def check(self, name: str, ok: bool, detail: str) -> bool:
        if ok:
            self.pass_(name, detail)
        else:
            self.fail(name, detail)
        return ok

    # ── lifecycle ────────────────────────────────────────────────────────────
    def cleanup(self) -> None:
        if self.perm_fd is not None:
            try:
                os.close(self.perm_fd)
            except OSError:
                pass
        if self.control_fd is not None:
            try:
                os.close(self.control_fd)
            except OSError:
                pass
        if self.mmap_fd is not None:
            try:
                os.close(self.mmap_fd)
            except OSError:
                pass
        if self.prot_ptr is not None:
            try:
                libc_munmap(self.prot_ptr)
            except OSError:
                pass
        self.stop_agent()
        if self.sink is not None:
            self.sink.close()
        shutil.rmtree(self.guard_root, ignore_errors=True)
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

    def write_cfg(self, arm: bool) -> None:
        lines = [
            "schema_version = 1",
            'mode = "enforce"',
            "",
            "[enforce]",
            f"arm = {'true' if arm else 'false'}",
            "",
        ]
        for hook in HOOKS:
            path = self.targets[hook]
            lines.extend(
                [
                    "[[enforce.guarded_files]]",
                    f'path = "{path}"',
                    f"authorized_uid = {AUTHORIZED_UID}",
                    'deny = ["read", "write", "exec"]',
                    "",
                ]
            )
        lines.extend(
            [
                "[bridge]",
                f'url = "http://127.0.0.1:{self.sink.port}/api/v1/ingest/findings"',
                'api_key = "warden-eight-hook-qualification-local-sink"',
                'host = "warden-rc6-eight-hook"',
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
                proc.wait(timeout=5)
        self.agent = None

    def wait_log(self, pattern: str, timeout: float = 45.0) -> bool:
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                text = self.log.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            if regex.search(text):
                return True
            if self.agent is not None and self.agent.poll() is not None:
                return False
            time.sleep(0.2)
        return False

    def reload_arm(self, arm: bool) -> bool:
        self.write_cfg(arm)
        assert self.agent is not None
        os.kill(self.agent.pid, signal.SIGHUP)
        want = "true" if arm else "false"
        return self.wait_log(rf"SIGHUP: guarding [1-9][0-9]* inode\(s\); arm={want};", 45.0)

    def run_child(self, op: str, *args: str) -> dict:
        cmd = [
            "setpriv",
            f"--reuid={AUTHORIZED_UID}",
            f"--regid={AUTHORIZED_UID}",
            "--clear-groups",
            "python3",
            str(self.helper),
            op,
            *args,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if proc.returncode != 0 or not lines:
            raise RuntimeError(
                f"authorized probe {op} failed rc={proc.returncode} "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
        return json.loads(lines[-1])

    # ── bridge finding assertions ────────────────────────────────────────────
    def op_and_event(
        self,
        op_fn,
        *,
        hook: str,
        ino: int,
        denied: bool,
        intent_token: str,
        label: str,
    ):
        """Run one operation and wait for its bridge finding from a fresh mark."""
        assert self.sink is not None
        start = self.sink.mark()
        result = attempt(op_fn)
        severity = "high" if denied else "medium"

        def pred(item: dict) -> bool:
            return finding_matches(
                item,
                hook=hook,
                ino=ino,
                denied=denied,
                intent_token=intent_token,
                severity=severity,
            )

        finding = self.sink.wait_matching(start, pred, 15.0)
        return result, finding

    # ── setup ────────────────────────────────────────────────────────────────
    def setup(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        os.chmod(self.base, 0o700)
        os.chmod(self.guard_root, 0o777)
        self.helper.write_text(CHILD_PROBE, encoding="utf-8")
        os.chmod(self.helper, 0o644)
        self.control_dir.mkdir(mode=0o777)
        os.chmod(self.control_dir, 0o777)
        self.control_file.write_bytes(b"CONTROL-UNRELATED-PAYLOAD\n")
        os.chmod(self.control_file, 0o666)

        payload = self.perm_payload
        for hook in HOOKS:
            if hook == "inode_rmdir":
                ancestor = self.guard_root / "rmdir_ancestor"
                ancestor.mkdir(mode=0o777)
                os.chmod(ancestor, 0o777)
                path = ancestor / "inside.key"
                path.write_bytes(payload)
                os.chmod(path, 0o666)
                os.chown(path, AUTHORIZED_UID, AUTHORIZED_UID)
                self.targets[hook] = path
                self.inodes[hook] = os.stat(ancestor).st_ino
            else:
                path = self.guard_root / f"{hook}.key"
                path.write_bytes(payload)
                os.chmod(path, 0o666)
                os.chown(path, AUTHORIZED_UID, AUTHORIZED_UID)
                self.targets[hook] = path
                self.inodes[hook] = os.stat(path).st_ino

    def open_persistent_fds(self) -> None:
        # Opened BEFORE the agent exists, so the later armed phase exercises
        # file_permission on descriptors whose acquisition predates the guard.
        self.perm_fd = os.open(self.targets["file_permission"], os.O_RDWR)
        self.control_fd = os.open(self.control_file, os.O_RDWR)
        # Opened before the agent so the armed mmap phase exercises lsm/mmap_file
        # itself rather than being stopped one step earlier by lsm/file_open.
        self.mmap_fd = os.open(self.targets["mmap_file"], os.O_RDONLY)

    # ── per-hook operations ──────────────────────────────────────────────────
    def shadow_ops_for(self) -> dict[str, list[dict]]:
        """Operations and expectations for the shadow (arm=false) phase."""
        ops: dict[str, list[dict]] = {hook: [] for hook in HOOKS}

        # file_open: read and write opens.
        ops["file_open"].append(
            {
                "name": "open_read",
                "hook": "file_open",
                "ino": self.inodes["file_open"],
                "intent": "read",
                "fn": lambda: self._open_close(self.targets["file_open"], os.O_RDONLY),
            }
        )
        ops["file_open"].append(
            {
                "name": "open_write",
                "hook": "file_open",
                "ino": self.inodes["file_open"],
                "intent": "write",
                "fn": lambda: self._open_close(self.targets["file_open"], os.O_WRONLY),
            }
        )

        # mmap_file: read mapping.
        ops["mmap_file"].append(
            {
                "name": "mmap_read",
                "hook": "mmap_file",
                "ino": self.inodes["mmap_file"],
                "intent": "read",
                "fn": lambda: self._mmap_unmap_fd(self.mmap_fd),
            }
        )

        # inode_unlink: hardlink probe to the guarded inode.
        unlink_shadow_probe = self.guard_root / "unlink.shadow.probe"
        os.link(self.targets["inode_unlink"], unlink_shadow_probe)
        ops["inode_unlink"].append(
            {
                "name": "unlink_probe",
                "hook": "inode_unlink",
                "ino": self.inodes["inode_unlink"],
                "intent": "write",
                "fn": lambda: os.unlink(unlink_shadow_probe),
            }
        )

        # inode_rename: old-dentry (rename away) and new-dentry (rename over).
        rename_src = self.guard_root / "rename.shadow.src"
        rename_moved = self.guard_root / "rename.shadow.moved"
        os.link(self.targets["inode_rename"], rename_src)
        ops["inode_rename"].append(
            {
                "name": "rename_old_dentry",
                "hook": "inode_rename",
                "ino": self.inodes["inode_rename"],
                "intent": "write",
                "fn": lambda: os.rename(rename_src, rename_moved),
            }
        )
        rename_over = self.guard_root / "rename.shadow.over"
        rename_victim = self.guard_root / "rename.shadow.victim"
        os.link(self.targets["inode_rename"], rename_over)
        rename_victim.write_bytes(b"unrelated victim\n")
        os.chmod(rename_victim, 0o666)
        ops["inode_rename"].append(
            {
                "name": "rename_new_dentry",
                "hook": "inode_rename",
                "ino": self.inodes["inode_rename"],
                "intent": "write",
                "fn": lambda: os.rename(rename_victim, rename_over),
            }
        )

        # inode_setattr: chmod and truncate.
        setattr_path = self.targets["inode_setattr"]
        ops["inode_setattr"].append(
            {
                "name": "chmod",
                "hook": "inode_setattr",
                "ino": self.inodes["inode_setattr"],
                "intent": "write",
                "fn": lambda: os.chmod(setattr_path, 0o600),
            }
        )
        ops["inode_setattr"].append(
            {
                "name": "truncate",
                "hook": "inode_setattr",
                "ino": self.inodes["inode_setattr"],
                "intent": "write",
                "fn": lambda: os.truncate(setattr_path, 4),
            }
        )

        # file_permission: read/write through the pre-opened descriptor. pwrite
        # writes the same first byte so the payload is unchanged.
        assert self.perm_fd is not None
        perm_fd = self.perm_fd
        ops["file_permission"].append(
            {
                "name": "permission_read_preopened",
                "hook": "file_permission",
                "ino": self.inodes["file_permission"],
                "intent": "read",
                "fn": lambda: self._expect_bytes(os.pread(perm_fd, 4, 0), self.perm_payload[:4]),
            }
        )
        ops["file_permission"].append(
            {
                "name": "permission_write_preopened",
                "hook": "file_permission",
                "ino": self.inodes["file_permission"],
                "intent": "write",
                "fn": lambda: self._expect_int(os.pwrite(perm_fd, self.perm_payload[:1], 0), 1),
            }
        )

        # file_mprotect: establish a mapping first, then mprotect it. The
        # mapping is retained for the later armed phase.
        prot_ptr = libc_mmap_read(str(self.targets["file_mprotect"]))
        self.prot_ptr = prot_ptr
        ops["file_mprotect"].append(
            {
                "name": "mprotect_existing_mapping",
                "hook": "file_mprotect",
                "ino": self.inodes["file_mprotect"],
                "intent": "read",
                "fn": lambda: libc_mprotect(self.prot_ptr, PROT_READ | PROT_WRITE),
            }
        )

        # inode_rmdir: rmdir the guarded ancestor directory (non-empty).
        rmdir_dir = self.guard_root / "rmdir_ancestor"
        ops["inode_rmdir"].append(
            {
                "name": "rmdir_guarded_ancestor",
                "hook": "unlink",  # AccessHook::Unlink is the userspace variant
                "ino": self.inodes["inode_rmdir"],
                "intent": "write",
                "fn": lambda: os.rmdir(rmdir_dir),
                "rmdir": True,
            }
        )
        return ops

    def armed_ops_for(self) -> dict[str, list[dict]]:
        ops: dict[str, list[dict]] = {hook: [] for hook in HOOKS}
        ops["file_open"].append(
            {
                "name": "open_read",
                "hook": "file_open",
                "ino": self.inodes["file_open"],
                "intent": "read",
                "fn": lambda: self._open_close(self.targets["file_open"], os.O_RDONLY),
            }
        )
        ops["file_open"].append(
            {
                "name": "open_write",
                "hook": "file_open",
                "ino": self.inodes["file_open"],
                "intent": "write",
                "fn": lambda: self._open_close(self.targets["file_open"], os.O_WRONLY),
            }
        )
        ops["mmap_file"].append(
            {
                "name": "mmap_read",
                "hook": "mmap_file",
                "ino": self.inodes["mmap_file"],
                "intent": "read",
                "fn": lambda: self._mmap_unmap_fd(self.mmap_fd),
            }
        )
        unlink_probe = self.guard_root / "unlink.armed.probe"
        os.link(self.targets["inode_unlink"], unlink_probe)
        ops["inode_unlink"].append(
            {
                "name": "unlink_probe",
                "hook": "inode_unlink",
                "ino": self.inodes["inode_unlink"],
                "intent": "write",
                "fn": lambda: os.unlink(unlink_probe),
            }
        )
        rename_src = self.guard_root / "rename.armed.src"
        rename_moved = self.guard_root / "rename.armed.moved"
        os.link(self.targets["inode_rename"], rename_src)
        ops["inode_rename"].append(
            {
                "name": "rename_old_dentry",
                "hook": "inode_rename",
                "ino": self.inodes["inode_rename"],
                "intent": "write",
                "fn": lambda: os.rename(rename_src, rename_moved),
            }
        )
        rename_over = self.guard_root / "rename.armed.over"
        rename_victim = self.guard_root / "rename.armed.victim"
        os.link(self.targets["inode_rename"], rename_over)
        rename_victim.write_bytes(b"unrelated victim\n")
        os.chmod(rename_victim, 0o666)
        ops["inode_rename"].append(
            {
                "name": "rename_new_dentry",
                "hook": "inode_rename",
                "ino": self.inodes["inode_rename"],
                "intent": "write",
                "fn": lambda: os.rename(rename_victim, rename_over),
            }
        )
        setattr_path = self.targets["inode_setattr"]
        ops["inode_setattr"].append(
            {
                "name": "chmod",
                "hook": "inode_setattr",
                "ino": self.inodes["inode_setattr"],
                "intent": "write",
                "fn": lambda: os.chmod(setattr_path, 0o644),
            }
        )
        ops["inode_setattr"].append(
            {
                "name": "truncate",
                "hook": "inode_setattr",
                "ino": self.inodes["inode_setattr"],
                "intent": "write",
                "fn": lambda: os.truncate(setattr_path, 0),
            }
        )
        assert self.perm_fd is not None
        perm_fd = self.perm_fd
        ops["file_permission"].append(
            {
                "name": "permission_read_preopened",
                "hook": "file_permission",
                "ino": self.inodes["file_permission"],
                "intent": "read",
                "fn": lambda: os.pread(perm_fd, 4, 0),
            }
        )
        ops["file_permission"].append(
            {
                "name": "permission_write_preopened",
                "hook": "file_permission",
                "ino": self.inodes["file_permission"],
                "intent": "write",
                "fn": lambda: os.pwrite(perm_fd, b"X", 0),
            }
        )
        ops["file_mprotect"].append(
            {
                "name": "mprotect_existing_mapping",
                "hook": "file_mprotect",
                "ino": self.inodes["file_mprotect"],
                "intent": "read",
                "fn": lambda: libc_mprotect(self.prot_ptr, PROT_READ),
            }
        )
        rmdir_dir = self.guard_root / "rmdir_ancestor"
        ops["inode_rmdir"].append(
            {
                "name": "rmdir_guarded_ancestor",
                "hook": "unlink",
                "ino": self.inodes["inode_rmdir"],
                "intent": "write",
                "fn": lambda: os.rmdir(rmdir_dir),
                "rmdir": True,
            }
        )
        return ops

    def disarm_ops_for(self) -> dict[str, list[dict]]:
        ops: dict[str, list[dict]] = {hook: [] for hook in HOOKS}
        ops["file_open"].append(
            {
                "name": "open_read",
                "hook": "file_open",
                "ino": self.inodes["file_open"],
                "intent": "read",
                "fn": lambda: self._open_close(
                    self.targets["file_open"], os.O_RDONLY
                ),
            }
        )
        ops["mmap_file"].append(
            {
                "name": "mmap_read",
                "hook": "mmap_file",
                "ino": self.inodes["mmap_file"],
                "intent": "read",
                "fn": lambda: self._mmap_unmap_fd(self.mmap_fd),
            }
        )
        unlink_probe = self.guard_root / "unlink.disarm.probe"
        os.link(self.targets["inode_unlink"], unlink_probe)
        ops["inode_unlink"].append(
            {
                "name": "unlink_probe",
                "hook": "inode_unlink",
                "ino": self.inodes["inode_unlink"],
                "intent": "write",
                "fn": lambda: os.unlink(unlink_probe),
            }
        )
        rename_src = self.guard_root / "rename.disarm.src"
        rename_moved = self.guard_root / "rename.disarm.moved"
        os.link(self.targets["inode_rename"], rename_src)
        ops["inode_rename"].append(
            {
                "name": "rename_old_dentry",
                "hook": "inode_rename",
                "ino": self.inodes["inode_rename"],
                "intent": "write",
                "fn": lambda: os.rename(rename_src, rename_moved),
            }
        )
        setattr_path = self.targets["inode_setattr"]
        ops["inode_setattr"].append(
            {
                "name": "chmod",
                "hook": "inode_setattr",
                "ino": self.inodes["inode_setattr"],
                "intent": "write",
                "fn": lambda: os.chmod(setattr_path, 0o644),
            }
        )
        assert self.perm_fd is not None
        perm_fd = self.perm_fd
        original_chunk = self.perm_payload[:4]
        ops["file_permission"].append(
            {
                "name": "permission_read_preopened",
                "hook": "file_permission",
                "ino": self.inodes["file_permission"],
                "intent": "read",
                "fn": lambda: self._expect_bytes(os.pread(perm_fd, 4, 0), original_chunk),
            }
        )
        ops["file_mprotect"].append(
            {
                "name": "mprotect_existing_mapping",
                "hook": "file_mprotect",
                "ino": self.inodes["file_mprotect"],
                "intent": "read",
                "fn": lambda: libc_mprotect(self.prot_ptr, PROT_READ | PROT_WRITE),
            }
        )
        rmdir_dir = self.guard_root / "rmdir_ancestor"
        ops["inode_rmdir"].append(
            {
                "name": "rmdir_guarded_ancestor",
                "hook": "unlink",
                "ino": self.inodes["inode_rmdir"],
                "intent": "write",
                "fn": lambda: os.rmdir(rmdir_dir),
                "rmdir": True,
            }
        )
        return ops

    @staticmethod
    def _open_close(path: Path, flags: int) -> None:
        fd = os.open(path, flags)
        os.close(fd)

    @staticmethod
    def _mmap_unmap(path: Path) -> None:
        ptr = libc_mmap_read(str(path))
        libc_munmap(ptr)

    @staticmethod
    def _mmap_unmap_fd(fd: int) -> None:
        ptr = libc_mmap_fd(fd)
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

    # ── phase runners ────────────────────────────────────────────────────────
    def run_ops_phase(self, phase: str, ops_by_hook: dict[str, list[dict]], denied: bool) -> None:
        for hook in HOOKS:
            ops = ops_by_hook[hook]
            results: list[tuple[dict, object]] = []
            events_ok = True
            events_detail: list[str] = []
            state_ok = True
            for op in ops:
                result, finding = self.op_and_event(
                    op["fn"],
                    hook=WIRE_HOOK.get(op["hook"], op["hook"]),
                    ino=op["ino"],
                    denied=denied,
                    intent_token=op["intent"],
                    label=f"{phase}.{hook}.{op['name']}",
                )
                results.append((op, result))
                if finding is None:
                    events_ok = False
                    events_detail.append(f"{op['name']}=no_new_finding")
                else:
                    detail = finding.get("detail") or {}
                    events_detail.append(
                        f"{op['name']}=hook={detail.get('hook')},intent={detail.get('intent')},"
                        f"denied={detail.get('denied')},reason={detail.get('reason')}"
                    )
                if phase == "armed":
                    state_ok = state_ok and self._verify_armed_state(hook, op)

            if not denied:
                if phase == "shadow":
                    prefix = "shadow"
                else:
                    prefix = "disarm"
                allowed = True
                for op, result in results:
                    if op.get("rmdir"):
                        ok = is_rmdir_allowed(result)
                    else:
                        ok = is_success(result)
                    allowed = allowed and ok
                self.check(
                    f"eight.{hook}.{prefix}_allowed",
                    allowed,
                    "; ".join(
                        f"{op['name']}={'ok' if res[0] else f'errno={res[1]}'}"
                        for op, res in results
                    ),
                )
                self.check(
                    f"eight.{hook}.{prefix}_event",
                    events_ok,
                    "; ".join(events_detail),
                )
            else:
                denied_ok = all(is_eperm(result) for _, result in results)
                self.check(
                    f"eight.{hook}.armed_denied",
                    denied_ok and state_ok,
                    "; ".join(
                        f"{op['name']}={'EPERM' if is_eperm(res) else (f'ok' if res[0] else f'errno={res[1]}')}"
                        for op, res in results
                    )
                    + f"; state_intact={state_ok}",
                )
                self.check(
                    f"eight.{hook}.armed_event",
                    events_ok,
                    "; ".join(events_detail),
                )

    def _verify_armed_state(self, hook: str, op: dict) -> bool:
        name = op["name"]
        if hook == "inode_unlink":
            probe = self.guard_root / "unlink.armed.probe"
            try:
                return os.stat(probe).st_ino == self.inodes[hook]
            except OSError:
                return False
        if hook == "inode_rename":
            if name == "rename_old_dentry":
                src = self.guard_root / "rename.armed.src"
                moved = self.guard_root / "rename.armed.moved"
                return src.exists() and not moved.exists()
            src = self.guard_root / "rename.armed.victim"
            over = self.guard_root / "rename.armed.over"
            try:
                return src.exists() and os.stat(over).st_ino == self.inodes[hook]
            except OSError:
                return False
        if hook == "inode_setattr":
            path = self.targets[hook]
            st = os.stat(path)
            if name == "chmod":
                return (st.st_mode & 0o777) == 0o600
            if name == "truncate":
                return st.st_size == 4
        if hook == "inode_rmdir":
            return (self.guard_root / "rmdir_ancestor").is_dir() and (
                self.guard_root / "rmdir_ancestor" / "inside.key"
            ).is_file()
        if hook == "file_open":
            return self.targets[hook].exists()
        if hook == "mmap_file":
            return self.targets[hook].exists()
        if hook == "file_permission":
            assert self.perm_fd is not None
            # Cannot read through the fd while armed; existence of the target
            # and the later fresh read after disarm prove content state.
            return self.targets[hook].exists()
        if hook == "file_mprotect":
            return self.targets[hook].exists()
        return True

    def run_unauthorized_ops(self, phase: str, ops_by_hook: dict[str, list[dict]]) -> None:
        # Shadow and disarm: operations execute and must be allowed while each
        # produces a fresh shadow finding. Armed runs with EPERM + denial events.
        self.run_ops_phase(phase, ops_by_hook, denied=(phase == "armed"))

    def run_authorized_and_unrelated(self) -> None:
        # Runs while armed: uid 65534 controls and unrelated controls per hook.
        target = lambda hook: self.targets[hook]
        for hook in HOOKS:
            auth_ok = False
            auth_detail = ""
            unrel_ok = False
            unrel_detail = ""
            try:
                if hook == "file_open":
                    child = self.run_child("open_rw", str(target(hook)))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')}"
                    res = attempt(
                        lambda: self._open_close(self.control_file, os.O_RDWR)
                    )
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated open O_RDWR allowed"
                elif hook == "mmap_file":
                    child = self.run_child("mmap", str(target(hook)))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')}"
                    res = attempt(lambda: self._mmap_unmap(self.control_file))
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated mmap PROT_READ allowed"
                elif hook == "inode_unlink":
                    probe = self.guard_root / "unlink.auth.probe"
                    if probe.exists() or probe.is_symlink():
                        os.unlink(probe)
                    os.link(target(hook), probe)
                    child = self.run_child("unlink", str(probe))
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and not probe.exists()
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} removed={not probe.exists()}"
                    )
                    unrel_file = self.guard_root / "control" / "unlink.plain"
                    unrel_file.write_bytes(b"x")
                    res = attempt(lambda: os.unlink(unrel_file))
                    unrel_ok = is_success(res) and not unrel_file.exists()
                    unrel_detail = "unrelated unlink allowed and removed"
                elif hook == "inode_rename":
                    auth_src = self.guard_root / "rename.auth.src"
                    auth_dst = self.guard_root / "rename.auth.dst"
                    if auth_src.exists() or auth_dst.exists():
                        raise RuntimeError("stale authorized rename paths")
                    os.link(target(hook), auth_src)
                    child = self.run_child("rename", str(auth_src), str(auth_dst))
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and auth_dst.exists()
                        and not auth_src.exists()
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} moved={auth_dst.exists()}"
                    )
                    unrel_src = self.control_dir / "rename.plain"
                    unrel_dst = self.control_dir / "rename.plain.moved"
                    unrel_src.write_bytes(b"y")
                    res = attempt(lambda: os.rename(unrel_src, unrel_dst))
                    unrel_ok = is_success(res) and unrel_dst.exists()
                    unrel_detail = "unrelated rename allowed"
                elif hook == "inode_setattr":
                    child = self.run_child("setattr", str(target(hook)))
                    st = os.stat(target(hook))
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is True
                        and (st.st_mode & 0o777) == 0o640
                        and st.st_size == 4
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} "
                        f"mode={oct(st.st_mode & 0o777)} size={st.st_size}"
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
                    child = self.run_child("fd_rw", str(target(hook)))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = f"uid={child.get('uid')} ok={child.get('ok')}"
                    assert self.control_fd is not None
                    res = attempt(
                        lambda: (
                            self._expect_bytes(
                                os.pread(self.control_fd, 4, 0),
                                b"CONT",
                            ),
                            self._expect_int(
                                os.pwrite(self.control_fd, b"C", 0), 1
                            ),
                        )
                    )
                    unrel_ok = is_success(res)
                    unrel_detail = "unrelated pre-opened fd read+write allowed"
                elif hook == "file_mprotect":
                    child = self.run_child("mprotect", str(target(hook)))
                    auth_ok = child.get("uid") == AUTHORIZED_UID and child.get("ok") is True
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} "
                        f"errno={child.get('errno')} error={child.get('error')}"
                    )
                    res = attempt(lambda: self._mprotect_unrelated())
                    unrel_ok = is_success(res)
                    unrel_detail = (
                        "unrelated mmap+mprotect allowed"
                        if unrel_ok
                        else f"unrelated mmap+mprotect ref={res[1]}"
                    )
                elif hook == "inode_rmdir":
                    child = self.run_child("rmdir", str(self.guard_root / "rmdir_ancestor"))
                    auth_ok = (
                        child.get("uid") == AUTHORIZED_UID
                        and child.get("ok") is False
                        and child.get("errno") in (errno.ENOTEMPTY, errno.EEXIST)
                    )
                    auth_detail = (
                        f"uid={child.get('uid')} ok={child.get('ok')} "
                        f"errno={child.get('errno')} (ENOTEMPTY, not EPERM)"
                    )
                    empty = self.control_dir / "rmdir.empty"
                    if empty.exists():
                        os.rmdir(empty)
                    empty.mkdir()
                    res = attempt(lambda: os.rmdir(empty))
                    unrel_ok = is_success(res) and not empty.exists()
                    unrel_detail = "unrelated rmdir of empty dir allowed"
            except Exception as exc:
                auth_detail = (
                    f"{auth_detail}; error={exc!r}" if auth_detail else f"error={exc!r}"
                )
                unrel_detail = (
                    f"{unrel_detail}; error={exc!r}" if unrel_detail else f"error={exc!r}"
                )
                auth_ok = False
                unrel_ok = False
            self.check(f"eight.{hook}.authorized_allowed", auth_ok, auth_detail)
            self.check(f"eight.{hook}.unrelated_allowed", unrel_ok, unrel_detail)

    @staticmethod
    def _mprotect_unrelated() -> None:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_long,
        ]
        libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        ptr = libc.mmap(None, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
        if ptr == MAP_FAILED:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        try:
            if libc.mprotect(ptr, 4096, PROT_READ | PROT_WRITE) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
        finally:
            libc.munmap(ptr, 4096)

    # ── main flow ────────────────────────────────────────────────────────────
    def run(self) -> int:
        self.say(
            f"base={self.base} guard_root={self.guard_root} started={time.strftime('%Y-%m-%dT%H:%M:%S%z')}"
        )
        kernel = os.uname().release
        try:
            lsm = Path("/sys/kernel/security/lsm").read_text().strip()
        except OSError:
            lsm = ""
        self.say(f"kernel={kernel} lsm={lsm}")

        if os.geteuid() != 0:
            self.skip("eight.environment", "not root")
            return 2
        if not os.access(self.bin, os.X_OK):
            self.skip("eight.environment", f"{self.bin} is not executable")
            return 2
        if "bpf" not in [part.strip() for part in lsm.split(",")]:
            self.skip("eight.environment", "the bpf LSM is not active")
            return 2
        if shutil.which("python3") is None or shutil.which("setpriv") is None:
            self.skip("eight.environment", "python3 or setpriv missing")
            return 2
        try:
            competing = subprocess.run(
                ["pgrep", "-x", "warden"], capture_output=True, text=True, timeout=5
            )
            if competing.returncode == 0 and competing.stdout.strip():
                self.skip(
                    "eight.environment",
                    f"another warden process is already running: {competing.stdout.strip()}",
                )
                return 2
        except Exception:
            pass
        self.pass_("eight.environment", "root, active bpf LSM, python3, setpriv, no competing agent")
        artifact_sha = self._sha256(self.bin)
        if artifact_sha != EXPECTED_SHA:
            self.skip(
                "eight.artifact_identity",
                f"warden sha256 {artifact_sha} != expected {EXPECTED_SHA}",
            )
            return 2
        self.pass_(
            "eight.artifact_identity",
            f"warden sha256={artifact_sha} matches the rc.6 qualification artifact",
        )

        self.sink = Sink()
        self.setup()
        self.open_persistent_fds()
        self.say(f"sink_port={self.sink.port}")

        # Config check in both states (arm=false / arm=true).
        self.write_cfg(False)
        check_shadow = subprocess.run(
            [self.bin, "--check", "--strict", "--config", str(self.cfg)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.check(
            "eight.config.shadow_check",
            check_shadow.returncode == 0,
            "warden --check --strict accepted arm=false"
            if check_shadow.returncode == 0
            else (check_shadow.stdout + check_shadow.stderr)[-300:],
        )
        self.write_cfg(True)
        check_armed = subprocess.run(
            [self.bin, "--check", "--strict", "--config", str(self.cfg)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.check(
            "eight.config.armed_check",
            check_armed.returncode == 0,
            "warden --check --strict accepted arm=true"
            if check_armed.returncode == 0
            else (check_armed.stdout + check_armed.stderr)[-300:],
        )

        # Start in shadow mode.
        self.write_cfg(False)
        self.start_agent("shadow")
        ready = self.wait_log(r"enforce: guarding [1-9][0-9]* inode\(s\); arm=false", 45.0)
        self.check(
            "eight.agent.shadow_start",
            ready,
            "startup reported guarding with arm=false"
            if ready
            else "no arm=false guarding line in warden.log",
        )
        if not ready:
            self.say("=== warden.log tail ===")
            self.say(self.log.read_text(encoding="utf-8", errors="replace")[-4000:])
            return 1

        log_text = self.log.read_text(encoding="utf-8", errors="replace")
        required_hooks = [
            "warden_guard_file_open",
            "warden_guard_mmap_file",
            "warden_guard_inode_unlink",
            "warden_guard_inode_rename",
            # The setattr row is attached by the BTF-selected program name
            # (`warden_guard_inode_setattr` on Linux >= 6.9, the `_legacy`
            # variant on older kernels), so accept either suffix.
            "warden_guard_inode_setattr",
            "warden_guard_file_permission",
            "warden_guard_file_mprotect",
        ]
        rows_ok = True
        for prog in required_hooks:
            if prog == "warden_guard_inode_setattr":
                pat = r"lsm hook warden_guard_inode_setattr(?:_legacy)?: ATTACHED\b"
            else:
                pat = rf"lsm hook {re.escape(prog)}: ATTACHED\b"
            if not re.search(pat, log_text):
                rows_ok = False
        self.check(
            "eight.agent.lsm_hook_rows",
            rows_ok,
            "seven required loader hook rows reported attached"
            if rows_ok
            else "one or more required loader hook rows missing/not attached",
        )
        optional_ok = bool(
            re.search(
                r"enforce: attached optional warden_guard_inode_rmdir on lsm/inode_rmdir",
                log_text,
            )
        )
        self.check(
            "eight.agent.optional_rmdir_attached",
            optional_ok,
            "warden_guard_inode_rmdir attached on lsm/inode_rmdir"
            if optional_ok
            else "optional inode_rmdir attach line missing",
        )

        # Phase 1: shadow.
        shadow_ops = self.shadow_ops_for()
        self.run_unauthorized_ops("shadow", shadow_ops)

        # Clean state from destructive shadow operations (all unrelated inode
        # removals, no guarded-inode access) before the armed reload.
        rename_shadow_over = self.guard_root / "rename.shadow.over"
        if rename_shadow_over.exists():
            os.unlink(rename_shadow_over)
        self.say("shadow_phase=complete")

        # Phase 2: SIGHUP reload to arm=true.
        armed_reloaded = self.reload_arm(True)
        self.check(
            "eight.reload.arm_true",
            armed_reloaded,
            "SIGHUP reload reported guarding with arm=true"
            if armed_reloaded
            else "no arm=true guarding line after SIGHUP",
        )
        if not armed_reloaded:
            return 1
        armed_ops = self.armed_ops_for()
        # Create hardlinks for authorized checks only after armed ops have run?
        # They are created in armed_ops_for for the armed probe paths; the
        # authorized checks create their own distinct paths.
        self.run_unauthorized_ops("armed", armed_ops)
        self.run_authorized_and_unrelated()

        # Phase 3: SIGHUP reload to arm=false (disarm).
        disarm_reloaded = self.reload_arm(False)
        self.check(
            "eight.reload.arm_false",
            disarm_reloaded,
            "SIGHUP reload reported guarding with arm=false"
            if disarm_reloaded
            else "no arm=false guarding line after SIGHUP",
        )
        if not disarm_reloaded:
            return 1
        disarm_ops = self.disarm_ops_for()
        self.run_unauthorized_ops("disarm", disarm_ops)

        # Verify the pre-opened descriptor's payload survived armed denials.
        assert self.perm_fd is not None
        expected = self.perm_payload
        try:
            os.lseek(self.perm_fd, 0, os.SEEK_SET)
            got = os.read(self.perm_fd, len(expected))
            content_ok = got == expected
        except OSError:
            content_ok = False
        self.check(
            "eight.file_permission.content_intact",
            content_ok,
            "guarded payload readable and unchanged through pre-opened fd after disarm"
            if content_ok
            else "payload read through the pre-opened fd did not match after disarm",
        )

        # Save evidence artifacts.
        try:
            shutil.copy2(self.cfg, self.out / "guard.toml")
            shutil.copy2(self.log, self.out / "warden-final.log")
            with self.sink.lock:
                (self.out / "findings.jsonl").write_text(
                    "\n".join(json.dumps(f, sort_keys=True) for f in self.sink.findings) + "\n",
                    encoding="utf-8",
                )
            (self.out / "summary.txt").write_text(
                "\n".join(
                    [
                        f"kernel={kernel}",
                        f"lsm={lsm}",
                        f"warden_sha256={self._sha256(self.bin)}",
                        f"guard_root={self.guard_root}",
                        f"sink_port={self.sink.port}",
                        f"findings_captured={len(self.sink.findings)}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
        except Exception as exc:
            self.say(f"evidence save warning: {exc}")

        self.say("=== summary ===")
        self.say(f"kernel={kernel}")
        self.say(f"lsm={lsm}")
        self.say(f"warden_sha256={self._sha256(self.bin)}")
        self.say("RESULT eight-hook-matrix DONE")
        return 0 if self.failed == 0 else 1

    @staticmethod
    def _sha256(path: str) -> str:
        import hashlib

        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()


def main() -> int:
    outdir = sys.argv[1] if len(sys.argv) > 1 else None
    harness = Harness(outdir)
    rc = 1
    try:
        rc = harness.run()
    except Exception as exc:
        harness.fail("eight.harness_exception", repr(exc))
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
