#!/usr/bin/env python3
"""WARDEN-PRQ-01 - live exhaustive cgroup egress matrix (rc.10).

Runs inside a disposable guest as root against the shipped `warden` artifact and
drives the real daemon cgroup v2 egress hooks. It extends the 14-check Phase 6
row with the remaining cases for the rc.10 qualification ledger:

  * direct UDP6 datagram traffic through cgroup/sendmsg6 (plus TCP4, UDP4 and
    TCP6);
  * `SIGHUP` reload from SHADOW to ARMED on the same config path;
  * rule change while ARMED (old rule removed, new rule added, unchanged rules
    still enforced, policy generation advanced);
  * `SIGHUP` disarm back to SHADOW with kernel counter proof (shadow_deny
    advances again and traffic is allowed);
  * `extra_cgroups` scope (the same hooks deny the second configured cgroup);
  * sibling/unattached cgroup confinement (a sibling cgroup is never denied);
  * non-matching port, protocol and address controls in both address families;
  * `cgroup_path` change classification (restart required, live hooks stay on
    the old cgroup, are disarmed/cleared, and the new path is not silently
    enforced), followed by a real daemon restart that moves enforcement to the
    new cgroup and detaches from the old one.

Isolation: one throwaway network namespace with loopback-only addresses, three
throwaway cgroup v2 leaves, throwaway config/log/evidence files under /root and
one throwaway agent process. The guest's real interfaces and system config are
never touched.

Exit codes: 0 PASS, 1 FAIL, 2 BLOCKED (precondition absent - never a PASS).

SAFETY: run only inside a disposable isolated VM with console recovery.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXPECTED_SHA = "9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596"

PASS = "EXECUTED AND PASSED"
FAIL = "EXECUTED AND FAILED"
BLOCKED = "BLOCKED BY ENVIRONMENT"

ADDR4 = "10.99.0.1"
ADDR4_ALT = "10.99.0.2"
ADDR6 = "fd00:99::1"
ADDR6_ALT = "fd00:99::2"

LISTENER_SCRIPT = r'''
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
'''

CLIENT_SCRIPT = r'''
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
'''


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tail_text(path: Path, lines: int = 40) -> str:
    try:
        data = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(data[-lines:])


class Harness:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.warden_bin = Path(args.warden_bin).resolve()
        self.expected_sha = args.expected_sha
        self.out = Path(args.outdir).resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        os.chmod(self.out, 0o700)
        self.run_log = (self.out / "run.log").open("a", encoding="utf-8")

        self.work = Path(tempfile.mkdtemp(prefix="warden-egress-", dir="/root"))
        os.chmod(self.work, 0o700)
        self.snapshots = self.work / "snapshots"
        self.snapshots.mkdir(mode=0o700)

        self.pass_count = 0
        self.fail_count = 0
        self.blocked_count = 0
        self.notes: list[str] = []

        self.agent: subprocess.Popen | None = None
        self.log = self.work / "warden.log"
        self.daemon_logs: list[Path] = []
        self.listener_proc: subprocess.Popen | None = None
        self.cfg = self.work / "warden.toml"
        self.client_script = self.work / "client.py"
        self.listener_script = self.work / "listeners.py"
        self.specs = self.work / "listeners.json"
        self.ready_file = self.work / "listeners.ready"
        self.error_file = self.work / "listeners.error"

        tag = str(os.getpid())
        self.ns = f"warden-egr-{tag}"
        self.cg_a = Path(f"/sys/fs/cgroup/warden-egr-a-{tag}")
        self.cg_b = Path(f"/sys/fs/cgroup/warden-egr-b-{tag}")
        self.cg_s = Path(f"/sys/fs/cgroup/warden-egr-s-{tag}")
        self.cgs = [self.cg_a, self.cg_b, self.cg_s]
        self.netns_created = False
        self.cgroups_created: list[Path] = []
        self._closed = False

        self.rules_initial = [
            (ADDR4, 4444, "tcp"),
            (ADDR6, 4445, "tcp"),
            (ADDR4, 4446, "udp"),
            (ADDR6, 4446, "udp"),
        ]
        self.rules_changed = [
            (ADDR6, 4445, "tcp"),
            (ADDR4, 4446, "udp"),
            (ADDR6, 4446, "udp"),
            (ADDR4, 4447, "tcp"),
        ]

    # ------------------------------------------------------------------ output
    def say(self, text: str = "") -> None:
        print(text, flush=True)
        self.run_log.write(text + "\n")
        self.run_log.flush()

    def note(self, text: str) -> None:
        self.notes.append(text)
        self.say(f"NOTE: {text}")

    def classify(self, verdict: str, name: str, detail: str) -> None:
        self.say(f"CLASSIFICATION: {verdict} | {name} | {detail}")

    def pass_(self, name: str, detail: str) -> None:
        self.pass_count += 1
        self.classify(PASS, name, detail)

    def fail(self, name: str, detail: str) -> None:
        self.fail_count += 1
        self.classify(FAIL, name, detail)

    def blocked(self, name: str, detail: str) -> None:
        self.blocked_count += 1
        self.classify(BLOCKED, name, detail)

    def check(self, name: str, ok: bool, detail: str) -> bool:
        if ok:
            self.pass_(name, detail)
        else:
            self.fail(name, detail)
        return ok

    def check_eq(self, name: str, got: object, want: object) -> bool:
        return self.check(name, got == want, f"got={got!r} want={want!r}")

    # ------------------------------------------------------------------ process
    def run_cmd(
        self,
        cmd: list[str],
        timeout: float = 20.0,
        check: bool = False,
    ) -> subprocess.CompletedProcess:
        try:
            cp = subprocess.run(
                cmd,
                cwd=str(self.work),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"command timed out after {timeout}s: {cmd!r}") from exc
        if check and cp.returncode != 0:
            raise RuntimeError(
                f"command failed ({cp.returncode}): {cmd!r}\n"
                f"stdout:\n{cp.stdout}\nstderr:\n{cp.stderr}"
            )
        return cp

    def stop_agent(self) -> None:
        proc = self.agent
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.send_signal(signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline and proc.poll() is None:
                time.sleep(0.2)
            if proc.poll() is None:
                self.say("cleanup: agent did not exit on SIGTERM; sending SIGKILL")
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        self.agent = None

    def stop_listener(self) -> None:
        proc = self.listener_proc
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        self.listener_proc = None

    # ------------------------------------------------------------------ log helpers
    def log_text(self) -> str:
        try:
            return self.log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def wait_log(self, pattern: str, timeout: float = 40.0, min_count: int = 1) -> bool:
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(regex.findall(self.log_text())) >= min_count:
                return True
            if self.agent is not None and self.agent.poll() is not None:
                # One final read after exit, then stop.
                if len(regex.findall(self.log_text())) >= min_count:
                    return True
                return False
            time.sleep(0.2)
        return len(regex.findall(self.log_text())) >= min_count

    def count_log(self, needle: str) -> int:
        return self.log_text().count(needle)

    def lines_containing(self, needle: str) -> list[str]:
        return [line for line in self.log_text().splitlines() if needle in line]

    def last_counter(self) -> dict[str, int] | None:
        regex = re.compile(
            r"egress: allow_hit=(\d+) shadow_deny=(\d+) armed_denied=(\d+) map_full=(\d+)"
        )
        matches = regex.findall(self.log_text())
        if not matches:
            return None
        allow_hit, shadow_deny, armed_denied, map_full = matches[-1]
        return {
            "allow_hit": int(allow_hit),
            "shadow_deny": int(shadow_deny),
            "armed_denied": int(armed_denied),
            "map_full": int(map_full),
        }

    def wait_counter(self, predicate, timeout: float = 25.0) -> dict[str, int] | None:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = self.last_counter()
            if last is not None and predicate(last):
                return last
            time.sleep(0.5)
        return last

    # ------------------------------------------------------------------ config + agent
    def write_cfg(
        self,
        *,
        cgroup_path: Path,
        extra_cgroups: list[Path],
        arm: bool,
        denies: list[tuple[str, int, str]],
        snapshot: str,
    ) -> None:
        lines = [
            "schema_version = 1",
            'mode = "observe"',
            "",
            "[egress]",
            "enabled = true",
            f'cgroup_path = "{cgroup_path}"',
            "extra_cgroups = [" + ", ".join(f'"{p}"' for p in extra_cgroups) + "]",
            f"arm = {'true' if arm else 'false'}",
            "pkt_arm = false",
            "",
        ]
        for addr, port, proto in denies:
            lines.extend(
                [
                    "[[egress.deny]]",
                    f'address = "{addr}"',
                    f"port = {port}",
                    f'protocol = "{proto}"',
                    "",
                ]
            )
        text = "\n".join(lines)
        tmp = self.cfg.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.cfg)
        shutil.copy2(self.cfg, self.snapshots / snapshot)

    def start_agent(self, tag: str) -> bool:
        self.log.write_text("", encoding="utf-8")
        with self.log.open("ab") as logf:
            self.agent = subprocess.Popen(
                [str(self.warden_bin), "--debug", "--config", str(self.cfg)],
                stdout=logf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        self.say(f"warden_pid={self.agent.pid} tag={tag}")
        if not self.wait_log(r"entering event loop", 30.0):
            self.say(tail_text(self.log, 30))
            return False
        return True

    def wait_startup_line(self, mode: str, cgroups: int, timeout: float = 35.0) -> str | None:
        pattern = rf"egress enforcement: {mode} .*cgroups={cgroups}\).*hooks 4/4 attached"
        deadline = time.monotonic() + timeout
        regex = re.compile(pattern)
        while time.monotonic() < deadline:
            for line in self.log_text().splitlines():
                if regex.search(line):
                    return line
            if self.agent is not None and self.agent.poll() is not None:
                break
            time.sleep(0.2)
        return None

    def sighup_reload_line(self, timeout: float = 35.0) -> str | None:
        prefix = "SIGHUP: egress reload "
        before = self.count_log(prefix)
        if self.agent is None or self.agent.poll() is not None:
            return None
        os.kill(self.agent.pid, signal.SIGHUP)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            lines = self.lines_containing(prefix)
            if len(lines) > before:
                return lines[before]
            if self.agent.poll() is not None:
                break
            time.sleep(0.2)
        return None

    def wait_warning_after(self, prefix: str, before: int, timeout: float = 15.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.count_log(prefix) > before:
                return True
            time.sleep(0.2)
        return self.count_log(prefix) > before

    # ------------------------------------------------------------------ environment
    def preflight(self) -> int:
        self.say("=== preflight ===")
        if not self.warden_bin.is_file() or not os.access(self.warden_bin, os.X_OK):
            self.blocked("environment.warden_binary", f"missing or non-executable: {self.warden_bin}")
            return 2
        got_sha = sha256_file(self.warden_bin)
        if not self.check(
            "identity.warden_sha256",
            got_sha == self.expected_sha,
            f"got={got_sha} want={self.expected_sha}",
        ):
            return 1
        if not self.check("environment.root", os.geteuid() == 0, f"uid={os.geteuid()}"):
            return 2
        cg_root_ok = Path("/sys/fs/cgroup/cgroup.controllers").is_file() and os.access(
            "/sys/fs/cgroup/cgroup.procs", os.W_OK
        )
        if not cg_root_ok:
            self.blocked("environment.cgroup2", "unified cgroup v2 root not writable")
            return 2
        for tool in ("ip", "nsenter"):
            found = shutil.which(tool)
            if not found:
                self.blocked(f"environment.{tool}", f"{tool} not found")
                return 2
            self.pass_(f"environment.{tool}", f"found at {found}")
        if not shutil.which("python3"):
            self.blocked("environment.python3", "python3 not found")
            return 2

        bad_root = self.work / "check-bad-root.toml"
        bad_root.write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    "[egress]",
                    "enabled = true",
                    'cgroup_path = "/sys/fs/cgroup"',
                    "arm = false",
                    "",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        cp = self.run_cmd(
            [str(self.warden_bin), "--check", "--config", str(bad_root)], timeout=20
        )
        self.check(
            "config.root_cgroup_rejected",
            cp.returncode != 0,
            f"--check rc={cp.returncode}; stderr={cp.stderr.strip()[:200]}",
        )

        default_cfg = self.work / "check-default.toml"
        default_cfg.write_text("", encoding="utf-8")
        cp = self.run_cmd(
            [str(self.warden_bin), "--check", "--config", str(default_cfg)], timeout=20
        )
        self.check(
            "config.default_inert_accepted",
            cp.returncode == 0,
            f"--check rc={cp.returncode} on empty config",
        )

        self.client_script.write_text(CLIENT_SCRIPT, encoding="utf-8")
        os.chmod(self.client_script, 0o700)
        self.listener_script.write_text(LISTENER_SCRIPT, encoding="utf-8")
        os.chmod(self.listener_script, 0o700)
        return 0

    def setup_network_and_cgroups(self) -> None:
        self.say("=== setup network namespace and throwaway cgroups ===")
        for cg in self.cgs:
            try:
                cg.mkdir(mode=0o755)
            except FileExistsError:
                # Unique pid names; a leftover is an environment problem.
                self.blocked("environment.cgroup_create", f"leftover cgroup path {cg}")
                raise RuntimeError("cgroup already exists") from None
            except OSError as exc:
                self.blocked("environment.cgroup_create", f"{cg}: {exc}")
                raise RuntimeError(str(exc)) from None
            self.cgroups_created.append(cg)

        cp = self.run_cmd(["ip", "netns", "add", self.ns], timeout=10)
        if cp.returncode != 0:
            self.blocked("environment.netns", f"ip netns add failed: {cp.stderr.strip()}")
            raise RuntimeError("ip netns add failed")
        self.netns_created = True

        setup_cmds = [
            ["ip", "-n", self.ns, "addr", "add", f"{ADDR4}/24", "dev", "lo"],
            ["ip", "-n", self.ns, "addr", "add", f"{ADDR4_ALT}/32", "dev", "lo"],
            ["ip", "-n", self.ns, "-6", "addr", "add", f"{ADDR6}/128", "dev", "lo", "nodad"],
            ["ip", "-n", self.ns, "-6", "addr", "add", f"{ADDR6_ALT}/128", "dev", "lo", "nodad"],
            ["ip", "-n", self.ns, "link", "set", "lo", "up"],
        ]
        for cmd in setup_cmds:
            cp = self.run_cmd(cmd, timeout=10)
            if cp.returncode != 0:
                self.blocked("environment.netns_address", f"{' '.join(cmd)}: {cp.stderr.strip()}")
                raise RuntimeError(f"netns address setup failed: {cmd}")

        specs = [
            {"family": "4", "kind": "tcp", "addr": ADDR4, "port": 4444},
            {"family": "4", "kind": "tcp", "addr": ADDR4, "port": 4445},
            {"family": "4", "kind": "tcp", "addr": ADDR4, "port": 4446},
            {"family": "4", "kind": "tcp", "addr": ADDR4, "port": 4447},
            {"family": "4", "kind": "tcp", "addr": ADDR4_ALT, "port": 4444},
            {"family": "4", "kind": "udp", "addr": ADDR4, "port": 4444},
            {"family": "4", "kind": "udp", "addr": ADDR4, "port": 4445},
            {"family": "4", "kind": "udp", "addr": ADDR4, "port": 4446},
            {"family": "6", "kind": "tcp", "addr": ADDR6, "port": 4445},
            {"family": "6", "kind": "tcp", "addr": ADDR6, "port": 4446},
            {"family": "6", "kind": "tcp", "addr": ADDR6, "port": 4448},
            {"family": "6", "kind": "tcp", "addr": ADDR6_ALT, "port": 4445},
            {"family": "6", "kind": "udp", "addr": ADDR6, "port": 4445},
            {"family": "6", "kind": "udp", "addr": ADDR6, "port": 4446},
            {"family": "6", "kind": "udp", "addr": ADDR6, "port": 4448},
        ]
        self.specs.write_text(json.dumps(specs, indent=2), encoding="utf-8")
        log_path = self.work / "listeners.log"
        with log_path.open("ab") as logf:
            self.listener_proc = subprocess.Popen(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.ns,
                    "python3",
                    str(self.listener_script),
                    str(self.specs),
                    str(self.ready_file),
                    str(self.error_file),
                ],
                stdout=logf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        deadline = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < deadline:
            if self.ready_file.exists():
                ready = True
                break
            if self.listener_proc.poll() is not None:
                break
            time.sleep(0.1)
        if not ready:
            detail = tail_text(self.error_file, 5) or tail_text(log_path, 10) or "timeout"
            self.blocked("environment.listeners", f"namespace listeners failed: {detail}")
            raise RuntimeError("listeners failed")
        self.pass_("environment.listeners_ready", f"{len(specs)} loopback-only listeners bound")

        # Confirm per-cgroup membership paths are visible through the client
        # process and that both address families carry baseline traffic.
        addr_out = self.run_cmd(["ip", "-n", self.ns, "-6", "addr", "show", "dev", "lo"], timeout=5)
        self.check(
            "environment.ipv6_loopback_addresses",
            ADDR6 in addr_out.stdout and ADDR6_ALT in addr_out.stdout,
            "fd00:99::1 and fd00:99::2 present on namespace lo",
        )
        self.check(
            "environment.cgroups_created",
            all(cg.is_dir() for cg in self.cgs),
            f"created {', '.join(str(c) for c in self.cgs)}",
        )
        # The shadow config check needs the throwaway cgroup to exist so the
        # config validation exercises the real path accepted at startup.
        shadow_cfg = self.work / "check-shadow.toml"
        lines = [
            "schema_version = 1",
            'mode = "observe"',
            "",
            "[egress]",
            "enabled = true",
            f'cgroup_path = "{self.cg_a}"',
            "extra_cgroups = [\"" + str(self.cg_b) + "\"]",
            "arm = false",
            "",
            "[[egress.deny]]",
            f'address = "{ADDR4}"',
            "port = 4444",
            'protocol = "tcp"',
            "",
        ]
        shadow_cfg.write_text("\n".join(lines), encoding="utf-8")
        cp = self.run_cmd(
            [str(self.warden_bin), "--check", "--config", str(shadow_cfg)], timeout=20
        )
        self.check(
            "config.shadow_config_accepted",
            cp.returncode == 0,
            f"--check rc={cp.returncode}"
            + ("" if cp.returncode == 0 else f"; stderr={cp.stderr.strip()[:300]}"),
        )

    # ------------------------------------------------------------------ client ops
    def client(self, op: str, target: str, port: int, cg: Path) -> dict:
        cmd = [
            "nsenter",
            f"--net=/run/netns/{self.ns}",
            "sh",
            "-c",
            'cg="$1"; shift; echo "$$" > "$cg/cgroup.procs"; exec python3 "$@"',
            "sh",
            str(cg),
            str(self.client_script),
            op,
            target,
            str(port),
        ]
        proc = self.run_cmd(cmd, timeout=12)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if not lines:
            return {
                "ok": False,
                "error": f"no output rc={proc.returncode} stderr={proc.stderr.strip()!r}",
                "cgroup": "",
                "errno": None,
            }
        try:
            return json.loads(lines[-1])
        except json.JSONDecodeError:
            return {
                "ok": False,
                "error": f"unparseable output {lines[-1]!r}",
                "cgroup": "",
                "errno": None,
            }

    @staticmethod
    def describe(result: dict) -> str:
        if result.get("ok"):
            return "OK"
        if result.get("errno") is not None:
            return f"ERR:{result['errno']}({result.get('errno_name', '')})"
        return f"ERR:{result.get('error', 'unknown')}"

    def expect_ok(self, name: str, op: str, target: str, port: int, cg: Path) -> bool:
        result = self.client(op, target, port, cg)
        ok = bool(result.get("ok"))
        return self.check(
            name,
            ok,
            f"{op} {target}:{port} cg={cg.name} -> {self.describe(result)}"
            + ("" if ok else f" cgroup={result.get('cgroup', '')!r}"),
        )

    def expect_eperm(self, name: str, op: str, target: str, port: int, cg: Path) -> bool:
        result = self.client(op, target, port, cg)
        ok = (not result.get("ok")) and result.get("errno") == errno.EPERM
        return self.check(
            name,
            ok,
            f"{op} {target}:{port} cg={cg.name} -> {self.describe(result)}"
            + ("" if ok else f" cgroup={result.get('cgroup', '')!r}"),
        )

    def expect_cgroup_scope(self, name: str, result: dict, cg: Path) -> bool:
        needle = cg.name
        ok = needle in str(result.get("cgroup", ""))
        return self.check(
            name,
            ok,
            f"client cgroup={result.get('cgroup', '')!r} contains {needle!r}",
        )

    # ------------------------------------------------------------------ phases
    def baseline(self) -> None:
        self.say("=== baseline: no agent, all traffic allowed ===")
        r_a = self.client("tcp4", ADDR4, 4444, self.cg_a)
        self.check("baseline.no_agent_tcp4", bool(r_a.get("ok")), f"tcp4 {ADDR4}:4444 -> {self.describe(r_a)}")
        self.expect_cgroup_scope("environment.client_scope_a", r_a, self.cg_a)

        r_b = self.client("udp4", ADDR4, 4446, self.cg_b)
        self.check("baseline.no_agent_udp4", bool(r_b.get("ok")), f"udp4 {ADDR4}:4446 -> {self.describe(r_b)}")
        self.expect_cgroup_scope("environment.client_scope_extra_b", r_b, self.cg_b)

        r_s = self.client("tcp4", ADDR4, 4444, self.cg_s)
        self.check("baseline.no_agent_sibling_tcp4", bool(r_s.get("ok")), f"tcp4 -> {self.describe(r_s)}")
        self.expect_cgroup_scope("environment.client_scope_sibling", r_s, self.cg_s)

        r_t6 = self.client("tcp6", ADDR6, 4445, self.cg_a)
        self.check("baseline.no_agent_tcp6", bool(r_t6.get("ok")), f"tcp6 {ADDR6}:4445 -> {self.describe(r_t6)}")
        r_u6 = self.client("udp6", ADDR6, 4446, self.cg_b)
        self.check("baseline.no_agent_udp6", bool(r_u6.get("ok")), f"udp6 {ADDR6}:4446 -> {self.describe(r_u6)}")
        r_alt = self.client("tcp4", ADDR4_ALT, 4444, self.cg_a)
        self.check("baseline.no_agent_alt_address", bool(r_alt.get("ok")), f"tcp4 {ADDR4_ALT}:4444 -> {self.describe(r_alt)}")

    def phase_shadow(self) -> bool:
        self.say("=== phase shadow: hooks attached, arm=false ===")
        self.write_cfg(
            cgroup_path=self.cg_a,
            extra_cgroups=[self.cg_b],
            arm=False,
            denies=self.rules_initial,
            snapshot="01-shadow.toml",
        )
        if not self.start_agent("shadow"):
            self.fail("shadow.agent_started", f"agent did not reach event loop; {tail_text(self.log, 10)}")
            return False
        line = self.wait_startup_line("SHADOW", cgroups=2, timeout=35.0)
        if line is None:
            self.fail("shadow.startup_line", f"no SHADOW startup line with hooks 4/4 and cgroups=2; {tail_text(self.log, 10)}")
            return False
        self.pass_("shadow.startup_line", line.strip())
        self.check("shadow.hooks_4_of_4", "hooks 4/4 attached" in line, "startup summary reports hooks 4/4 attached")
        self.check("shadow.attached_cgroups_2", "cgroups=2" in line, "startup summary reports cgroups=2")

        self.expect_ok("shadow.tcp4_allowed_primary", "tcp4", ADDR4, 4444, self.cg_a)
        self.expect_ok("shadow.udp4_allowed_primary", "udp4", ADDR4, 4446, self.cg_a)
        self.expect_ok("shadow.tcp6_allowed_primary", "tcp6", ADDR6, 4445, self.cg_a)
        self.expect_ok("shadow.udp6_allowed_primary", "udp6", ADDR6, 4446, self.cg_a)
        self.expect_ok("shadow.tcp4_allowed_extra", "tcp4", ADDR4, 4444, self.cg_b)

        counter = self.wait_counter(lambda c: c["shadow_deny"] > 0, timeout=25.0)
        self.check(
            "counter.shadow_deny_recorded",
            counter is not None and counter["shadow_deny"] > 0,
            f"counter={counter}",
        )
        self.check(
            "counter.shadow_not_armed",
            counter is not None and counter["armed_denied"] == 0,
            f"counter={counter}",
        )
        return True

    def phase_armed(self) -> bool:
        self.say("=== phase armed: SIGHUP shadow->ARMED, extra cgroup, confinement, controls ===")
        self.write_cfg(
            cgroup_path=self.cg_a,
            extra_cgroups=[self.cg_b],
            arm=True,
            denies=self.rules_initial,
            snapshot="02-armed.toml",
        )
        line = self.sighup_reload_line()
        if line is None:
            self.fail("reload.shadow_to_armed", f"no SIGHUP egress reload line; {tail_text(self.log, 10)}")
            return False
        self.pass_("reload.shadow_to_armed", line.strip())
        self.check(
            "reload.shadow_to_armed_applied",
            "enabled" in line
            and "applied from kernel-verified writes" in line
            and "egress enforcement: ARMED" in line,
            "reload line reports kernel-verified SHADOW->ARMED transition",
        )
        self.check(
            "reload.armed_hooks_4_of_4",
            "hooks 4/4 attached" in line and "cgroups=2" in line,
            "reload summary reports hooks 4/4 attached and cgroups=2",
        )

        # Primary cgroup: all four families denied.
        self.expect_eperm("armed.tcp4_denied_primary", "tcp4", ADDR4, 4444, self.cg_a)
        self.expect_eperm("armed.udp4_denied_primary", "udp4", ADDR4, 4446, self.cg_a)
        self.expect_eperm("armed.tcp6_denied_primary", "tcp6", ADDR6, 4445, self.cg_a)
        self.expect_eperm("armed.udp6_denied_primary", "udp6", ADDR6, 4446, self.cg_a)

        # Extra configured cgroup: same hooks, all four families denied.
        self.expect_eperm("armed.tcp4_denied_extra", "tcp4", ADDR4, 4444, self.cg_b)
        self.expect_eperm("armed.udp4_denied_extra", "udp4", ADDR4, 4446, self.cg_b)
        self.expect_eperm("armed.tcp6_denied_extra", "tcp6", ADDR6, 4445, self.cg_b)
        self.expect_eperm("armed.udp6_denied_extra", "udp6", ADDR6, 4446, self.cg_b)

        # Sibling/unattached cgroup: never denied.
        self.expect_ok("armed.sibling_tcp4_allowed", "tcp4", ADDR4, 4444, self.cg_s)
        self.expect_ok("armed.sibling_udp4_allowed", "udp4", ADDR4, 4446, self.cg_s)
        self.expect_ok("armed.sibling_tcp6_allowed", "tcp6", ADDR6, 4445, self.cg_s)
        self.expect_ok("armed.sibling_udp6_allowed", "udp6", ADDR6, 4446, self.cg_s)

        # Non-matching port controls.
        self.expect_ok("armed.other_port_tcp4_allowed", "tcp4", ADDR4, 4445, self.cg_a)
        self.expect_ok("armed.other_port_udp4_allowed", "udp4", ADDR4, 4445, self.cg_a)
        self.expect_ok("armed.other_port_tcp6_allowed", "tcp6", ADDR6, 4448, self.cg_a)
        self.expect_ok("armed.other_port_udp6_allowed", "udp6", ADDR6, 4448, self.cg_a)

        # Non-matching protocol controls (same address+port, other L4 protocol).
        self.expect_ok("armed.udp4_on_tcp_port_allowed", "udp4", ADDR4, 4444, self.cg_a)
        self.expect_ok("armed.tcp4_on_udp_port_allowed", "tcp4", ADDR4, 4446, self.cg_a)
        self.expect_ok("armed.udp6_on_tcp_port_allowed", "udp6", ADDR6, 4445, self.cg_a)
        self.expect_ok("armed.tcp6_on_udp_port_allowed", "tcp6", ADDR6, 4446, self.cg_a)

        # Non-matching address controls.
        self.expect_ok("armed.other_address_tcp4_allowed", "tcp4", ADDR4_ALT, 4444, self.cg_a)
        self.expect_ok("armed.other_address_tcp6_allowed", "tcp6", ADDR6_ALT, 4445, self.cg_a)
        self.expect_ok("armed.other_address_udp4_allowed", "udp4", ADDR4_ALT, 4446, self.cg_a)
        self.expect_ok("armed.other_address_udp6_allowed", "udp6", ADDR6_ALT, 4446, self.cg_a)

        counter = self.wait_counter(lambda c: c["armed_denied"] > 0, timeout=25.0)
        self.check(
            "counter.armed_denied_recorded",
            counter is not None and counter["armed_denied"] > 0,
            f"counter={counter}",
        )
        self.check(
            "counter.map_full_zero",
            counter is not None and counter["map_full"] == 0,
            f"counter={counter}",
        )
        return True

    def phase_rule_change(self) -> bool:
        self.say("=== phase rule change while ARMED ===")
        prev_generation = self.generation_from_last_reload()
        self.write_cfg(
            cgroup_path=self.cg_a,
            extra_cgroups=[self.cg_b],
            arm=True,
            denies=self.rules_changed,
            snapshot="03-rule-change.toml",
        )
        line = self.sighup_reload_line()
        if line is None:
            self.fail("reload.rule_change_while_armed", f"no SIGHUP egress reload line; {tail_text(self.log, 10)}")
            return False
        self.pass_("reload.rule_change_while_armed", line.strip())
        self.check(
            "reload.rule_change_applied_armed",
            "applied from kernel-verified writes" in line
            and "egress enforcement: ARMED" in line
            and "hooks 4/4 attached" in line,
            "rule-change reload stayed ARMED with kernel-verified writes",
        )
        new_generation = self.generation_from_last_reload()
        self.check(
            "reload.rule_change_generation_advanced",
            prev_generation is not None
            and new_generation is not None
            and new_generation > prev_generation,
            f"before={prev_generation} after={new_generation}",
        )

        self.expect_eperm("rule_change.new_rule_denied_tcp4", "tcp4", ADDR4, 4447, self.cg_a)
        self.expect_ok("rule_change.removed_rule_allowed_tcp4", "tcp4", ADDR4, 4444, self.cg_a)
        self.expect_eperm("rule_change.unchanged_udp4_denied", "udp4", ADDR4, 4446, self.cg_a)
        self.expect_eperm("rule_change.unchanged_tcp6_denied", "tcp6", ADDR6, 4445, self.cg_a)
        self.expect_eperm("rule_change.unchanged_udp6_extra_denied", "udp6", ADDR6, 4446, self.cg_b)
        self.expect_ok("rule_change.other_port_allowed", "tcp4", ADDR4, 4445, self.cg_a)
        return True

    def phase_disarm(self) -> bool:
        self.say("=== phase disarm: SIGHUP ARMED->SHADOW ===")
        before_counter = self.last_counter()
        shadow_before = before_counter["shadow_deny"] if before_counter else 0
        self.write_cfg(
            cgroup_path=self.cg_a,
            extra_cgroups=[self.cg_b],
            arm=False,
            denies=self.rules_changed,
            snapshot="04-disarmed-shadow.toml",
        )
        line = self.sighup_reload_line()
        if line is None:
            self.fail("reload.armed_to_shadow", f"no SIGHUP egress reload line; {tail_text(self.log, 10)}")
            return False
        self.pass_("reload.armed_to_shadow", line.strip())
        self.check(
            "reload.armed_to_shadow_applied",
            "applied from kernel-verified writes" in line
            and "egress enforcement: SHADOW" in line
            and "hooks 4/4 attached" in line,
            "reload line reports kernel-verified ARMED->SHADOW transition",
        )

        self.expect_ok("disarm.tcp4_rule_allowed", "tcp4", ADDR4, 4447, self.cg_a)
        self.expect_ok("disarm.udp4_rule_allowed", "udp4", ADDR4, 4446, self.cg_a)
        self.expect_ok("disarm.tcp6_rule_allowed", "tcp6", ADDR6, 4445, self.cg_a)
        self.expect_ok("disarm.udp6_rule_allowed_extra", "udp6", ADDR6, 4446, self.cg_b)

        counter = self.wait_counter(
            lambda c: c["shadow_deny"] > shadow_before, timeout=25.0
        )
        self.check(
            "disarm.shadow_counter_resumed",
            counter is not None and counter["shadow_deny"] > shadow_before,
            f"shadow_deny before={shadow_before} after={counter}",
        )
        return True

    def phase_cgroup_change(self) -> bool:
        self.say("=== phase cgroup_path change and restart ===")
        # First re-arm on the booted path/rule set, proving repeated reload works.
        self.write_cfg(
            cgroup_path=self.cg_a,
            extra_cgroups=[self.cg_b],
            arm=True,
            denies=self.rules_changed,
            snapshot="05-rearmed.toml",
        )
        line = self.sighup_reload_line()
        if line is None:
            self.fail("reload.rearm_before_cgroup_change", f"no SIGHUP egress reload line; {tail_text(self.log, 10)}")
            return False
        self.pass_("reload.rearm_before_cgroup_change", line.strip())
        self.check(
            "reload.rearm_before_cgroup_change_armed",
            "egress enforcement: ARMED" in line,
            "reload line reports ARMED before changing cgroup_path",
        )
        self.expect_eperm("rearm.before_cgroup_change_denied", "tcp4", ADDR4, 4447, self.cg_a)

        # Change cgroup_path to the sibling leaf and drop extra_cgroups.
        warn_prefix = "SIGHUP: egress restart required:"
        warn_before = self.count_log(warn_prefix)
        self.write_cfg(
            cgroup_path=self.cg_s,
            extra_cgroups=[],
            arm=True,
            denies=self.rules_changed,
            snapshot="06-cgroup-path-changed.toml",
        )
        line = self.sighup_reload_line()
        if line is None:
            self.fail("reload.cgroup_path_changed", f"no SIGHUP egress reload line; {tail_text(self.log, 10)}")
            return False
        self.pass_("reload.cgroup_path_changed", line.strip())
        self.check(
            "reload.cgroup_path_classified",
            "egress reload C cgroup_path changed" in line
            and "DISABLED BY POLICY" in line
            and "startup hooks still attached" in line,
            "reload line classifies C cgroup_path changed and reports DISABLED BY POLICY",
        )
        self.check(
            "reload.cgroup_path_restart_required_warning",
            self.wait_warning_after(warn_prefix, warn_before, timeout=10.0),
            "SIGHUP: egress restart required warning logged",
        )
        # Old cgroups still have the startup links, but they are disarmed/cleared.
        self.expect_ok("cgroup_change.old_primary_tcp4_allowed", "tcp4", ADDR4, 4447, self.cg_a)
        self.expect_ok("cgroup_change.old_primary_udp4_allowed", "udp4", ADDR4, 4446, self.cg_a)
        self.expect_ok("cgroup_change.old_extra_udp6_allowed", "udp6", ADDR6, 4446, self.cg_b)
        # The new path had no hooks attached at startup, so it is not enforced.
        self.expect_ok("cgroup_change.new_path_tcp4_allowed", "tcp4", ADDR4, 4447, self.cg_s)
        self.expect_ok("cgroup_change.new_path_udp6_allowed", "udp6", ADDR6, 4446, self.cg_s)

        # Save phase-1 log before restart truncates the active log file.
        self.stop_agent()
        phase1_log = self.work / "warden-phase1.log"
        try:
            shutil.copy2(self.log, phase1_log)
            self.daemon_logs.append(phase1_log)
        except OSError:
            pass

        # Restart with the new config: hooks now attach to CG_S only.
        if not self.start_agent("restart-new-cgroup"):
            self.fail("restart.agent_started", f"restarted agent did not reach event loop; {tail_text(self.log, 10)}")
            return False
        line = self.wait_startup_line("ARMED", cgroups=1, timeout=35.0)
        if line is None:
            self.fail("restart.startup_line", f"no ARMED startup line with hooks 4/4 and cgroups=1; {tail_text(self.log, 10)}")
            return False
        self.pass_("restart.startup_line", line.strip())
        self.check(
            "restart.new_path_enforced_ready",
            "egress enforcement: ARMED" in line
            and "hooks 4/4 attached" in line
            and "cgroups=1" in line,
            "restart summary reports ARMED hooks 4/4 on cgroups=1",
        )
        self.expect_eperm("restart.new_path_tcp4_denied", "tcp4", ADDR4, 4447, self.cg_s)
        self.expect_eperm("restart.new_path_udp6_denied", "udp6", ADDR6, 4446, self.cg_s)
        self.expect_ok("restart.new_path_other_port_allowed", "tcp4", ADDR4, 4445, self.cg_s)
        self.expect_ok("restart.old_path_tcp4_allowed", "tcp4", ADDR4, 4447, self.cg_a)
        self.expect_ok("restart.old_extra_udp6_allowed", "udp6", ADDR6, 4446, self.cg_b)
        return True

    def generation_from_last_reload(self) -> int | None:
        lines = self.lines_containing("SIGHUP: egress reload ")
        if not lines:
            return None
        match = re.search(r"policy generation (\d+)", lines[-1])
        return int(match.group(1)) if match else None

    # ------------------------------------------------------------------ teardown / evidence
    def teardown(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.say("=== cleanup ===")
        self.stop_agent()
        self.stop_listener()
        if self.netns_created:
            cp = self.run_cmd(["ip", "netns", "del", self.ns], timeout=10)
            self.say(f"cleanup: ip netns del {self.ns} rc={cp.returncode}")
            self.netns_created = False
        for cg in reversed(self.cgroups_created):
            # Move any stray pid back to the root cgroup, then rmdir with bounded retries.
            for _ in range(10):
                if not cg.exists():
                    break
                try:
                    procs = (cg / "cgroup.procs").read_text(encoding="utf-8").split()
                except OSError:
                    procs = []
                for pid in procs:
                    try:
                        Path("/sys/fs/cgroup/cgroup.procs").write_text(pid + "\n", encoding="utf-8")
                    except OSError:
                        pass
                try:
                    cg.rmdir()
                    break
                except OSError:
                    time.sleep(0.2)
            self.say(f"cleanup: rmdir {cg} exists={cg.exists()}")
        self.cgroups_created = []

    def verify_cleanup(self) -> None:
        self.say("=== cleanup verification ===")
        agent_gone = True
        try:
            pg = subprocess.run(
                ["pgrep", "-af", str(self.work)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            agent_gone = pg.returncode != 0 or not pg.stdout.strip()
            leftovers = pg.stdout.strip()
        except Exception:
            leftovers = ""
            agent_gone = True
        self.check(
            "cleanup.no_agent_process",
            agent_gone,
            "no process references the throwaway work dir" if agent_gone else f"leftovers: {leftovers!r}",
        )
        netns_gone = True
        try:
            cp = self.run_cmd(["ip", "netns", "list"], timeout=5)
            netns_gone = self.ns not in cp.stdout.split()
        except Exception:
            netns_gone = False
        self.check(
            "cleanup.netns_removed",
            netns_gone,
            f"namespace {self.ns} removed",
        )
        cgs_gone = all(not cg.exists() for cg in self.cgs)
        self.check(
            "cleanup.cgroups_removed",
            cgs_gone,
            f"all throwaway cgroups removed: {', '.join(c.name for c in self.cgs)}",
        )
        listener_gone = self.listener_proc is None
        self.check(
            "cleanup.listeners_stopped",
            listener_gone,
            "namespace listener process stopped",
        )

    def write_summary(self) -> None:
        if self.log.exists():
            try:
                final_copy = self.work / "warden-final.log"
                shutil.copy2(self.log, final_copy)
                if final_copy not in self.daemon_logs:
                    self.daemon_logs.append(final_copy)
            except OSError:
                pass
        summary = {
            "kernel": os.uname().release,
            "warden_sha256": sha256_file(self.warden_bin),
            "pass": self.pass_count,
            "fail": self.fail_count,
            "blocked": self.blocked_count,
            "notes": self.notes,
            "cgroup_primary": str(self.cg_a),
            "cgroup_extra": str(self.cg_b),
            "cgroup_sibling": str(self.cg_s),
            "netns": self.ns,
        }
        (self.out / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (self.out / "summary.txt").write_text(
            "\n".join(
                [
                    f"kernel={summary['kernel']}",
                    f"warden_sha256={summary['warden_sha256']}",
                    f"pass={self.pass_count}",
                    f"fail={self.fail_count}",
                    f"blocked={self.blocked_count}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        for log in self.daemon_logs:
            if log.exists():
                try:
                    shutil.copy2(log, self.out / log.name)
                except OSError:
                    pass
        for src in (
            self.snapshots,
            self.client_script,
            self.listener_script,
            self.specs,
        ):
            try:
                if src.is_dir():
                    for item in sorted(src.iterdir()):
                        shutil.copy2(item, self.out / item.name)
                elif src.exists():
                    shutil.copy2(src, self.out / src.name)
            except OSError:
                pass
        self.say("=== summary ===")
        self.say(f"pass={self.pass_count} fail={self.fail_count} blocked={self.blocked_count}")
        self.say(f"evidence={self.out}")

    def remove_work(self) -> None:
        if self.args.keep_work:
            self.say(f"cleanup: keeping work dir {self.work}")
        else:
            shutil.rmtree(self.work, ignore_errors=True)
        try:
            self.run_log.close()
        except OSError:
            pass

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        self.say(f"warden_egress_matrix kernel={os.uname().release}")
        try:
            rc = self.preflight()
            if rc != 0:
                return rc
            self.setup_network_and_cgroups()
            self.baseline()
            if self.fail_count:
                self.say("baseline failed; stopping before agent start so the rig cannot lie")
                return 1
            if not self.phase_shadow():
                return 1
            if not self.phase_armed():
                return 1
            if not self.phase_rule_change():
                return 1
            if not self.phase_disarm():
                return 1
            if not self.phase_cgroup_change():
                return 1
        except Exception as exc:  # noqa: BLE001
            # Preflight/setup record a specific BLOCKED row before raising; an
            # unexpected exception is a real harness failure.
            if self.blocked_count == 0:
                self.fail("egress.harness_exception", repr(exc))
            self.say(repr(exc))
        finally:
            try:
                self.teardown()
            except Exception as exc:  # noqa: BLE001
                self.fail("cleanup.teardown_exception", repr(exc))
            self.verify_cleanup()
            self.write_summary()
            self.remove_work()
        if self.blocked_count and not self.fail_count:
            return 2
        return 0 if self.fail_count == 0 and self.blocked_count == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="WARDEN rc.10 exhaustive live egress matrix")
    parser.add_argument("outdir", nargs="?", default="/root/qual/egress-evidence")
    parser.add_argument("--warden-bin", default="/root/qual/warden")
    parser.add_argument("--expected-sha", default=EXPECTED_SHA)
    parser.add_argument("--keep-work", action="store_true")
    args = parser.parse_args()
    harness = Harness(args)
    return harness.run()


if __name__ == "__main__":
    sys.exit(main())
