#!/usr/bin/env python3
"""WARDEN-PRQ-01 - live kill-responder edge matrix (rc.10).

Runs inside a disposable guest as root against the shipped `warden` artifact and
drives the real detect -> responder -> pidfd_send_signal path. It extends the
9-check Phase 6 kill row with the cases the rc.10 ledger still lists as open:

  * safe defaults: mode=enforce with every `respond.kill_*` false reports the
    same four classes as `action=observed` and kills nobody;
  * repeated outside signals at one anchored victim: the victim survives every
    time and each sender is killed;
  * an unprotected control: its sender is never killed and the control victim
    still dies from the plain signal;
  * a protected sender: the responder refuses to kill a process that is itself
    in the protected set (`action=refused`);
  * `SIGHUP` disarm and re-arm of `kill_takedown_attacker` while the daemon
    keeps running, proven by behaviour, not by a config echo;
  * the remaining live trigger classes: `kill_reverse_shell` through an
    app-context shell exec and through an unsanctioned egress connect,
    `kill_privilege_escalation` through a real euid->0 raise, and
    `kill_ransomware` through a watched-name unlink.

PID-reuse refusal, self/init refusal and the `Unproven`/`Unverifiable` identity
branches are proven by unit tests only; this harness does not claim a live run
for them and records that boundary in its summary.

Isolation: one throwaway cgroup v2 leaf, one throwaway root-owned work
directory, throwaway victim/attacker binaries and one throwaway agent. Network
traffic is loopback only (`127.0.0.1`), with `network_rules.allow_loopback =
false` in the throwaway config so the connect is judged. The guest's primary
interface and system config are never touched.

Exit codes: 0 PASS, 1 FAIL, 2 BLOCKED (precondition absent - never a PASS).

SAFETY: run only inside a disposable isolated VM with console recovery.
"""

from __future__ import annotations

import argparse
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

VICTIM_C = r'''
#define _GNU_SOURCE
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    if (setgroups(0, NULL) != 0) { perror("setgroups"); return 2; }
    if (setgid(65534) != 0) { perror("setgid"); return 2; }
    if (setuid(65534) != 0) { perror("setuid"); return 2; }
    printf("victim ready uid=%d pid=%d\n", (int)getuid(), (int)getpid());
    fflush(stdout);
    for (;;) pause();
}
'''

PSEND_C = r'''
#define _GNU_SOURCE
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int target = atoi(argv[1]);
    if (setgroups(0, NULL) != 0) { perror("setgroups"); return 2; }
    if (setgid(65534) != 0) { perror("setgid"); return 2; }
    if (setuid(65534) != 0) { perror("setuid"); return 2; }
    for (int i = 0; i < 240; i++) {
        if (access(argv[2], F_OK) == 0) break;
        usleep(250000);
    }
    if (kill(target, SIGTERM) != 0) perror("kill");
    printf("sent SIGTERM to %d\n", target); fflush(stdout);
    sleep(300);
    return 0;
}
'''

PRIV_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
int main(void) {
    if (setresuid(0, 65534, 0) != 0) { perror("setresuid-1"); return 2; }
    printf("euid=%d\n", (int)geteuid()); fflush(stdout);
    if (setresuid(65534, 0, 0) != 0) { perror("setresuid-2"); return 2; }
    printf("euid=%d\n", (int)geteuid()); fflush(stdout);
    sleep(300);
    return 0;
}
'''

ATTACK_SCRIPT = r'''
import os, signal, sys, time
time.sleep(0.5)
os.kill(int(sys.argv[1]), signal.SIGTERM)
print("sent SIGTERM", flush=True)
time.sleep(120)
'''

CONNECT_SCRIPT = r'''
import socket, sys, time
port = int(sys.argv[1])
print("cgroup: " + open("/proc/self/cgroup").read().strip(), flush=True)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)
try:
    s.connect(("127.0.0.1", port))
    print("connected", flush=True)
except OSError as exc:
    print("connect-error: " + repr(exc), flush=True)
time.sleep(120)
'''

FILE_SCRIPT = r'''
import os, sys, time
os.unlink(sys.argv[1])
print("unlinked", flush=True)
time.sleep(120)
'''

LISTENER_SCRIPT = r'''
import socket, sys, threading
ready = sys.argv[1]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(16)
port = srv.getsockname()[1]
with open(ready, "w", encoding="utf-8") as fh:
    fh.write(str(port) + "\n")
def serve():
    while True:
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            return
threading.Thread(target=serve, daemon=True).start()
threading.Event().wait(3600)
'''


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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

        self.work = Path(tempfile.mkdtemp(prefix="warden-killmat-", dir="/root"))
        # 0711: the uid-65534 protected sender must be able to stat the trigger
        # file by name; it can neither list the directory nor read the config.
        os.chmod(self.work, 0o711)
        self.snapshots = self.work / "snapshots"
        self.snapshots.mkdir(mode=0o700)

        self.pass_count = 0
        self.fail_count = 0
        self.blocked_count = 0
        self.notes: list[str] = []

        tag = str(os.getpid())
        self.cg = Path(f"/sys/fs/cgroup/warden-killmat-{tag}")
        # `/proc/<pid>/cgroup` reports the mount-relative path, so the needle is
        # the leaf name with a leading slash, not the absolute cgroupfs path.
        self.cg_needle = f"/{self.cg.name}"
        self.cg_created = False

        self.victim = self.work / "victim"
        self.psend = self.work / "psend"
        self.wpriv = self.work / "wpriv"
        self.canary = self.work / "warden-killmat-canary.dat"
        # The protected sender runs as uid 65534 and must stat the trigger file
        # by name. `/root` is 0700, so a path under the work dir is unreachable
        # for it; the trigger lives in /tmp, whose 1777 root is traversable.
        # RASA-030: Create an exclusive randomized directory in /tmp rather than a
        # predictable /tmp/warden-killmat-{tag}.go path.
        self.go_dir = Path(tempfile.mkdtemp(prefix=f"warden-killmat-go-{tag}-", dir="/tmp"))
        os.chmod(self.go_dir, 0o755)
        self.go = self.go_dir / "trigger.go"
        self.listener_ready = self.work / "listener.ready"

        self.cfg = self.work / "warden.toml"
        self.log = self.work / "warden.log"
        self.daemon: subprocess.Popen | None = None
        self.listener: subprocess.Popen | None = None
        self.children: list[subprocess.Popen] = []
        self.phase_logs: list[Path] = []
        self._closed = False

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

    # ------------------------------------------------------------------ process
    def run_cmd(
        self, cmd: list[str], timeout: float = 20.0, check: bool = False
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

    def spawn(
        self,
        cmd: list[str],
        out_path: Path,
        in_cgroup: bool = False,
    ) -> subprocess.Popen:
        if in_cgroup:
            # Join the cgroup first, then exec the target. The exec event (and
            # therefore the process record the judges enrich from) carries the
            # throwaway cgroup; an actor that joins after exec is invisible to
            # `[app].cgroup_contains` attribution.
            argv = [
                "/bin/bash",
                "-c",
                'echo $$ > "$1/cgroup.procs"; shift; exec "$@"',
                "_",
                str(self.cg),
                *cmd,
            ]
        else:
            argv = cmd
        outf = out_path.open("wb")
        proc = subprocess.Popen(
            argv,
            stdout=outf,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        outf.close()
        self.children.append(proc)
        return proc

    @staticmethod
    def alive(proc: subprocess.Popen) -> bool:
        return proc.poll() is None

    def wait_gone(self, proc: subprocess.Popen, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return True
            time.sleep(0.1)
        return proc.poll() is not None

    def reap(self, proc: subprocess.Popen | None) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def kill_children(self) -> None:
        for proc in reversed(self.children):
            self.reap(proc)
        self.children = []

    def stop_daemon(self) -> None:
        proc = self.daemon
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
        self.daemon = None

    def stop_listener(self) -> None:
        proc = self.listener
        if proc is None:
            return
        self.reap(proc)
        self.listener = None

    # ------------------------------------------------------------------ log helpers
    def log_text(self) -> str:
        try:
            return self.log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def count_log(self, needle: str) -> int:
        return self.log_text().count(needle)

    def wait_log(self, pattern: str, timeout: float = 40.0, min_count: int = 1) -> bool:
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(regex.findall(self.log_text())) >= min_count:
                return True
            if self.daemon is not None and self.daemon.poll() is not None:
                return len(regex.findall(self.log_text())) >= min_count
            time.sleep(0.2)
        return len(regex.findall(self.log_text())) >= min_count

    # ------------------------------------------------------------------ config + agent
    def write_cfg(
        self,
        *,
        targets: list[Path],
        toggles: dict[str, bool],
        snapshot: str,
    ) -> None:
        lines = [
            "schema_version = 1",
            'mode = "enforce"',
            "",
            "[enforce]",
            "arm = false",
            "",
            "[app]",
            f'cgroup_contains = ["{self.cg_needle}"]',
            "",
            "[protect]",
            "protect_self = true",
            "",
        ]
        for target in targets:
            lines.extend(
                [
                    "[[protect.targets]]",
                    f'exe = "{target}"',
                    "uid = 65534",
                    "",
                ]
            )
        lines.extend(
            [
                "[respond]",
                f"kill_reverse_shell = {'true' if toggles['reverse_shell'] else 'false'}",
                f"kill_takedown_attacker = {'true' if toggles['takedown'] else 'false'}",
                f"kill_privilege_escalation = {'true' if toggles['privesc'] else 'false'}",
                f"kill_ransomware = {'true' if toggles['ransomware'] else 'false'}",
                "require_anchored_identity = true",
                "",
                "[network_rules]",
                "app_egress_only = true",
                "allow_loopback = false",
                "",
                "[file_rules]",
                f'watch_names = ["{self.canary.name}"]',
                "burst_threshold = 0",
                "",
            ]
        )
        text = "\n".join(lines)
        tmp = self.cfg.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.cfg)
        shutil.copy2(self.cfg, self.snapshots / snapshot)

    def start_daemon(self, tag: str) -> bool:
        self.log.write_text("", encoding="utf-8")
        with self.log.open("ab") as logf:
            self.daemon = subprocess.Popen(
                [str(self.warden_bin), "--debug", "--config", str(self.cfg)],
                stdout=logf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        self.say(f"warden_pid={self.daemon.pid} phase={tag}")
        if not self.wait_log(r"entering event loop", 30.0):
            self.say(tail_text(self.log, 30))
            return False
        return True

    def wait_immune(self, count: int, timeout: float = 35.0) -> bool:
        return self.wait_log(rf"protecting {count} immune pid\(s\)", timeout)

    def reload_and_wait(self, timeout: float = 40.0) -> bool:
        prefix = "SIGHUP: applied mode="
        before = self.count_log(prefix)
        if self.daemon is None or self.daemon.poll() is not None:
            return False
        os.kill(self.daemon.pid, signal.SIGHUP)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.count_log(prefix) > before:
                return True
            if self.daemon.poll() is not None:
                break
            time.sleep(0.2)
        return self.count_log(prefix) > before

    # ------------------------------------------------------------------ fixtures
    def build_fixtures(self) -> bool:
        self.say("=== fixtures ===")
        cc = shutil.which("gcc") or shutil.which("clang")
        if not cc:
            self.blocked("environment.c_compiler", "no gcc/clang for the throwaway binaries")
            return False
        self.pass_("environment.c_compiler", f"found at {cc}")
        sources = {"victim.c": VICTIM_C, "psend.c": PSEND_C, "wpriv.c": PRIV_C}
        for name, body in sources.items():
            (self.work / name).write_text(body, encoding="utf-8")
        builds = [
            (self.victim, self.work / "victim.c"),
            (self.psend, self.work / "psend.c"),
            (self.wpriv, self.work / "wpriv.c"),
        ]
        for binary, source in builds:
            cp = self.run_cmd([cc, "-O2", "-Wall", "-o", str(binary), str(source)])
            if cp.returncode != 0:
                self.fail("fixtures.build", f"{binary.name}: {cp.stderr.strip()[:300]}")
                return False
            os.chmod(binary, 0o755)
        self.pass_("fixtures.build", "victim, protected-sender and privilege-raise binaries built")

        self.canary.write_text("throwaway canary\n", encoding="utf-8")
        (self.work / "attack.py").write_text(ATTACK_SCRIPT, encoding="utf-8")
        (self.work / "connect.py").write_text(CONNECT_SCRIPT, encoding="utf-8")
        (self.work / "fileop.py").write_text(FILE_SCRIPT, encoding="utf-8")
        (self.work / "listener.py").write_text(LISTENER_SCRIPT, encoding="utf-8")
        # Start the loopback listener once; the port is bound to 127.0.0.1 only.
        self.listener = self.spawn(
            [sys.executable, str(self.work / "listener.py"), str(self.listener_ready)],
            self.work / "listener.out",
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not self.listener_ready.exists():
            if self.listener.poll() is not None:
                break
            time.sleep(0.1)
        if not self.listener_ready.exists():
            self.fail("fixtures.listener", "loopback listener did not report a port")
            return False
        self.port = int(self.listener_ready.read_text(encoding="utf-8").strip())
        self.pass_("fixtures.listener", f"loopback listener on 127.0.0.1:{self.port}")
        return True

    def create_cgroup(self) -> bool:
        try:
            self.cg.mkdir()
            self.cg_created = True
        except FileExistsError:
            self.cg_created = True
        except OSError as exc:
            self.blocked("environment.cgroup_leaf", f"cannot create {self.cg}: {exc}")
            return False
        return self.check(
            "setup.cgroup_isolation",
            self.cg.is_dir(),
            f"throwaway leaf {self.cg} (needle {self.cg_needle})",
        )

    # ------------------------------------------------------------------ phases
    def phase_defaults(self) -> bool:
        self.say("=== phase A: safe defaults (all kill_* false) ===")
        victim = self.spawn([str(self.victim)], self.work / "victimA.out")
        time.sleep(0.4)
        self.write_cfg(
            targets=[self.victim],
            toggles={"reverse_shell": False, "takedown": False, "privesc": False, "ransomware": False},
            snapshot="phase-a-defaults.toml",
        )
        if not self.start_daemon("defaults") or not self.wait_immune(2):
            self.fail("defaults.daemon_ready", "agent never reported one immune pid")
            return False
        self.pass_("defaults.daemon_ready", "mode=enforce with every kill toggle false (self + one target = 2 immune pids)")

        checks: list[tuple[str, subprocess.Popen, str]] = []

        attacker = self.spawn(
            [sys.executable, str(self.work / "attack.py"), str(victim.pid)],
            self.work / "defaults-attacker.out",
        )
        time.sleep(3)
        self.check(
            "defaults.takedown_sender_survived",
            self.alive(attacker),
            f"sender pid {attacker.pid} still alive with kill_takedown_attacker=false",
        )
        self.check(
            "defaults.takedown_victim_survived",
            self.alive(victim),
            "anchored victim ignored SIGTERM and is still alive",
        )
        checks.append(("attacker", attacker, ""))

        shell = self.spawn(["/bin/sh", "-c", "sleep 120"], self.work / "defaults-shell.out", in_cgroup=True)
        self.wait_gone(shell, 3.0)
        self.check(
            "defaults.shell_actor_survived",
            self.alive(shell),
            "app-context shell exec not killed with kill_reverse_shell=false",
        )
        checks.append(("shell", shell, ""))

        connect = self.spawn(
            [sys.executable, str(self.work / "connect.py"), str(self.port)],
            self.work / "defaults-connect.out",
            in_cgroup=True,
        )
        self.wait_gone(connect, 3.0)
        self.check(
            "defaults.connect_actor_survived",
            self.alive(connect),
            "unsanctioned loopback connect not killed with kill_reverse_shell=false",
        )
        checks.append(("connect", connect, ""))

        self.canary.write_text("throwaway canary\n", encoding="utf-8")
        fileop = self.spawn(
            [sys.executable, str(self.work / "fileop.py"), str(self.canary)],
            self.work / "defaults-file.out",
            in_cgroup=True,
        )
        self.wait_gone(fileop, 3.0)
        self.check(
            "defaults.file_actor_survived",
            self.alive(fileop),
            "watched-name unlink not killed with kill_ransomware=false",
        )
        checks.append(("file", fileop, ""))

        privesc = self.spawn([str(self.wpriv)], self.work / "defaults-privesc.out", in_cgroup=True)
        self.wait_gone(privesc, 3.0)
        self.check(
            "defaults.privesc_actor_survived",
            self.alive(privesc),
            "euid->0 raise not killed with kill_privilege_escalation=false",
        )
        checks.append(("privesc", privesc, ""))

        text = self.log_text()
        self.check(
            "defaults.no_enforced_line",
            "ENFORCED:" not in text,
            f"ENFORCED count={text.count('ENFORCED:')}",
        )
        self.check(
            "defaults.observed_action",
            "action=observed" in text,
            f"action=observed count={text.count('action=observed')}",
        )

        for label, proc, _ in checks:
            self.reap(proc)
        self.reap(victim)
        self.copy_phase_log("warden-defaults.log")
        self.stop_daemon()
        return True

    def phase_takedown(self) -> bool:
        self.say("=== phase B: takedown, refusal, disarm and re-arm ===")
        victim = self.spawn([str(self.victim)], self.work / "victimB1.out")
        time.sleep(0.4)
        sender = self.spawn(
            [str(self.psend), str(victim.pid), str(self.go)],
            self.work / "psend.out",
        )
        time.sleep(0.4)
        self.stop_daemon()
        self.write_cfg(
            targets=[self.victim, self.psend],
            toggles={"reverse_shell": False, "takedown": True, "privesc": False, "ransomware": False},
            snapshot="phase-b-takedown.toml",
        )
        if not self.start_daemon("takedown") or not self.wait_immune(3):
            self.fail("takedown.daemon_ready", "agent never reported two immune pids")
            return False
        self.pass_("takedown.daemon_ready", "anchored victim + protected sender + self = 3 immune pids, kill_takedown_attacker=true")

        # b1/b2: one outside signal, then a second (repeatability).
        kills_before = self.log_text().count("action=killed")
        attacker1 = self.spawn(
            [sys.executable, str(self.work / "attack.py"), str(victim.pid)],
            self.work / "takedown-attacker1.out",
        )
        attacker1_gone = self.wait_gone(attacker1, 10.0)
        self.check(
            "takedown.sender_killed_first",
            attacker1_gone,
            f"sender pid {attacker1.pid} gone={attacker1_gone}",
        )
        self.check("takedown.victim_alive_first", self.alive(victim), "victim survived the outside SIGTERM")
        self.check(
            "takedown.killed_action_first",
            self.log_text().count("action=killed") > kills_before
            and "endpoint:self_tamper action=killed" in self.log_text(),
            "journal carries endpoint:self_tamper action=killed",
        )

        attacker2 = self.spawn(
            [sys.executable, str(self.work / "attack.py"), str(victim.pid)],
            self.work / "takedown-attacker2.out",
        )
        attacker2_gone = self.wait_gone(attacker2, 10.0)
        self.check("takedown.sender_killed_repeat", attacker2_gone, f"second sender gone={attacker2_gone}")
        self.check("takedown.victim_alive_repeat", self.alive(victim), "victim survived the second outside SIGTERM")

        # b3: unprotected control: sender survives, control dies from the signal.
        control = self.spawn(["/bin/sleep", "300"], self.work / "control-victim.out")
        time.sleep(0.3)
        control_sender = self.spawn(
            [sys.executable, str(self.work / "attack.py"), str(control.pid)],
            self.work / "control-sender.out",
        )
        control_gone = self.wait_gone(control, 8.0)
        time.sleep(1.0)
        self.check("takedown.control_victim_died", control_gone, "unprotected control died from plain SIGTERM")
        self.check("takedown.control_sender_alive", self.alive(control_sender), "no takedown for an unprotected target")
        self.reap(control_sender)

        # b4: a protected process signals another protected process: refuse.
        refusals_before = self.log_text().count("action=refused")
        self.go.write_text("go\n", encoding="utf-8")
        os.chmod(self.go, 0o644)
        time.sleep(3.0)
        self.check("takedown.protected_sender_survived", self.alive(sender), f"protected sender pid {sender.pid} alive")
        self.check("takedown.protected_victim_alive", self.alive(victim), "protected target survived")
        self.check(
            "takedown.refused_action",
            self.log_text().count("action=refused") > refusals_before
            and "refusing to kill" in self.log_text()
            and "protected" in self.log_text(),
            "journal carries action=refused and the protected-target refusal",
        )

        # b5: SIGHUP disarm, prove by behaviour.
        kills_before_disarm = self.log_text().count("action=killed")
        self.write_cfg(
            targets=[self.victim, self.psend],
            toggles={"reverse_shell": False, "takedown": False, "privesc": False, "ransomware": False},
            snapshot="phase-b-disarmed.toml",
        )
        reloaded = self.reload_and_wait()
        self.check("takedown.disarm_reload_applied", reloaded, "SIGHUP applied line observed after disarm edit")
        attacker3 = self.spawn(
            [sys.executable, str(self.work / "attack.py"), str(victim.pid)],
            self.work / "takedown-attacker3.out",
        )
        time.sleep(2.5)
        self.check(
            "takedown.disarmed_sender_survived",
            self.alive(attacker3),
            f"post-disarm sender pid {attacker3.pid} alive",
        )
        self.check(
            "takedown.disarmed_no_new_kill",
            self.log_text().count("action=killed") == kills_before_disarm,
            f"action=killed count unchanged at {kills_before_disarm}",
        )
        self.reap(attacker3)

        # b6: SIGHUP re-arm, prove by behaviour.
        self.write_cfg(
            targets=[self.victim, self.psend],
            toggles={"reverse_shell": False, "takedown": True, "privesc": False, "ransomware": False},
            snapshot="phase-b-rearmed.toml",
        )
        reloaded = self.reload_and_wait()
        self.check("takedown.rearm_reload_applied", reloaded, "SIGHUP applied line observed after re-arm edit")
        attacker4 = self.spawn(
            [sys.executable, str(self.work / "attack.py"), str(victim.pid)],
            self.work / "takedown-attacker4.out",
        )
        attacker4_gone = self.wait_gone(attacker4, 10.0)
        self.check("takedown.rearmed_sender_killed", attacker4_gone, f"post-re-arm sender gone={attacker4_gone}")
        self.check("takedown.rearmed_victim_alive", self.alive(victim), "victim survived the post-re-arm signal")

        self.reap(control)
        self.reap(sender)
        self.reap(victim)
        self.copy_phase_log("warden-takedown.log")
        self.stop_daemon()
        return True

    def phase_classes(self) -> bool:
        self.say("=== phase C: remaining live kill classes ===")
        victim = self.spawn([str(self.victim)], self.work / "victimC.out")
        time.sleep(0.4)
        self.write_cfg(
            targets=[self.victim],
            toggles={"reverse_shell": True, "takedown": False, "privesc": True, "ransomware": True},
            snapshot="phase-c-classes.toml",
        )
        if not self.start_daemon("classes") or not self.wait_immune(2):
            self.fail("classes.daemon_ready", "agent never reported one immune pid")
            return False
        ready_line = (
            "kill_reverse_shell=true, kill_takedown_attacker=false, "
            "kill_privilege_escalation=true, kill_ransomware=true"
        )
        self.check("classes.daemon_ready", ready_line in self.log_text(), "ENFORCE mode line names all three armed classes")

        shell = self.spawn(["/bin/sh", "-c", "sleep 120"], self.work / "classes-shell.out", in_cgroup=True)
        shell_gone = self.wait_gone(shell, 10.0)
        self.check("classes.shell_killed", shell_gone, f"app-context shell gone={shell_gone}")
        self.check(
            "classes.shell_action",
            "endpoint:process_creation action=killed" in self.log_text(),
            "journal carries process_creation action=killed",
        )

        connect = self.spawn(
            [sys.executable, str(self.work / "connect.py"), str(self.port)],
            self.work / "classes-connect.out",
            in_cgroup=True,
        )
        connect_gone = self.wait_gone(connect, 10.0)
        self.check("classes.connect_killed", connect_gone, f"unsanctioned connect actor gone={connect_gone}")
        self.check(
            "classes.connect_action",
            "endpoint:network_connect action=killed" in self.log_text(),
            "journal carries network_connect action=killed",
        )

        privesc = self.spawn([str(self.wpriv)], self.work / "classes-privesc.out", in_cgroup=True)
        privesc_gone = self.wait_gone(privesc, 10.0)
        self.check("classes.privesc_killed", privesc_gone, f"privilege-raise actor gone={privesc_gone}")
        self.check(
            "classes.privesc_action",
            "endpoint:privilege_change action=killed" in self.log_text(),
            "journal carries privilege_change action=killed",
        )

        self.canary.write_text("throwaway canary\n", encoding="utf-8")
        fileop = self.spawn(
            [sys.executable, str(self.work / "fileop.py"), str(self.canary)],
            self.work / "classes-file.out",
            in_cgroup=True,
        )
        fileop_gone = self.wait_gone(fileop, 10.0)
        self.check("classes.file_killed", fileop_gone, f"watched-name actor gone={fileop_gone}")
        self.check(
            "classes.file_action",
            "endpoint:file_tamper action=killed" in self.log_text(),
            "journal carries file_tamper action=killed",
        )

        text = self.log_text()
        withheld = [
            marker
            for marker in ("ENFORCEMENT WITHHELD", "ENFORCEMENT NOT APPLIED", "refusing to kill", "action=refused")
            if marker in text
        ]
        self.check(
            "classes.no_withheld_or_refused",
            not withheld,
            f"unexpected markers: {withheld or 'none'}",
        )

        self.reap(victim)
        self.copy_phase_log("warden-classes.log")
        self.stop_daemon()
        return True

    def copy_phase_log(self, name: str) -> None:
        try:
            dest = self.out / name
            shutil.copy2(self.log, dest)
            if dest not in self.phase_logs:
                self.phase_logs.append(dest)
        except OSError:
            pass

    # ------------------------------------------------------------------ preflight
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
        if not shutil.which("python3"):
            self.blocked("environment.python3", "python3 not found")
            return 2
        self.pass_("environment.python3", "python3 found")
        return 0

    def config_checks(self) -> int:
        default_cfg = self.work / "check-default.toml"
        default_cfg.write_text("", encoding="utf-8")
        cp = self.run_cmd([str(self.warden_bin), "--check", "--config", str(default_cfg)], timeout=20)
        self.check(
            "config.default_inert_accepted",
            cp.returncode == 0,
            f"--check rc={cp.returncode} on empty config",
        )

        bad_cfg = self.work / "check-matrix.toml"
        bad_cfg.write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    'mode = "enforce"',
                    "[enforce]",
                    "arm = false",
                    "[app]",
                    f'cgroup_contains = ["{self.cg_needle}"]',
                    "[protect]",
                    "protect_self = true",
                    "[[protect.targets]]",
                    f'exe = "{self.victim}"',
                    "uid = 65534",
                    "[respond]",
                    "kill_reverse_shell = true",
                    "kill_takedown_attacker = true",
                    "kill_privilege_escalation = true",
                    "kill_ransomware = true",
                    "require_anchored_identity = true",
                    "[network_rules]",
                    "allow_loopback = false",
                    "[file_rules]",
                    f'watch_names = ["{self.canary.name}"]',
                    "burst_threshold = 0",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        cp = self.run_cmd(
            [str(self.warden_bin), "--check", "--strict", "--config", str(bad_cfg)], timeout=20
        )
        self.check(
            "config.matrix_accepted",
            cp.returncode == 0,
            f"--check --strict rc={cp.returncode}; stderr={cp.stderr.strip()[:200]}",
        )
        return 0

    # ------------------------------------------------------------------ teardown
    def teardown(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.say("=== cleanup ===")
        self.stop_daemon()
        self.kill_children()
        self.stop_listener()
        if self.cg_created:
            for _ in range(10):
                if not self.cg.exists():
                    break
                try:
                    procs = (self.cg / "cgroup.procs").read_text(encoding="utf-8").split()
                except OSError:
                    procs = []
                for pid in procs:
                    try:
                        Path("/sys/fs/cgroup/cgroup.procs").write_text(pid + "\n", encoding="utf-8")
                    except OSError:
                        pass
                try:
                    self.cg.rmdir()
                    break
                except OSError:
                    time.sleep(0.2)
            self.say(f"cleanup: rmdir {self.cg} exists={self.cg.exists()}")
            self.cg_created = False

    def verify_cleanup(self) -> None:
        self.say("=== cleanup verification ===")
        leftovers = ""
        try:
            pg = subprocess.run(
                ["pgrep", "-af", str(self.work)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            leftovers = pg.stdout.strip()
        except Exception:
            leftovers = ""
        self.check(
            "cleanup.no_agent_process",
            not leftovers,
            "no process references the throwaway work dir" if not leftovers else f"leftovers: {leftovers!r}",
        )
        self.check("cleanup.cgroup_removed", not self.cg.exists(), f"{self.cg} removed")
        self.check("cleanup.listener_stopped", self.listener is None, "loopback listener stopped")
        self.check("cleanup.no_work_processes", not leftovers, "throwaway victims and senders reaped")

    def write_summary(self) -> None:
        if self.log.exists():
            self.copy_phase_log("warden-final.log")
        summary = {
            "kernel": os.uname().release,
            "warden_sha256": sha256_file(self.warden_bin),
            "pass": self.pass_count,
            "fail": self.fail_count,
            "blocked": self.blocked_count,
            "notes": self.notes,
            "cgroup": str(self.cg),
            "cgroup_needle": self.cg_needle,
            "loopback_port": getattr(self, "port", None),
            "unit_only_boundary": [
                "pid-reuse identity-changed refusal",
                "self and init refusal",
                "unproven and unverifiable identity branches",
            ],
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
        for src in (self.snapshots,):
            try:
                for item in sorted(src.iterdir()):
                    shutil.copy2(item, self.out / item.name)
            except OSError:
                pass
        self.say("=== summary ===")
        self.say(f"pass={self.pass_count} fail={self.fail_count} blocked={self.blocked_count}")
        self.say(f"evidence={self.out}")

    def remove_work(self) -> None:
        try:
            self.go.unlink()
        except OSError:
            pass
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
        self.say(f"warden_kill_matrix kernel={os.uname().release}")
        try:
            rc = self.preflight()
            if rc != 0:
                return rc
            if not self.create_cgroup():
                return 2
            if not self.build_fixtures():
                return 1
            if self.config_checks() != 0:
                return 1
            if not self.phase_defaults():
                return 1
            if not self.phase_takedown():
                return 1
            if not self.phase_classes():
                return 1
        except Exception as exc:  # noqa: BLE001
            if self.blocked_count == 0:
                self.fail("kill.harness_exception", repr(exc))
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
    parser = argparse.ArgumentParser(description="WARDEN rc.10 live kill-responder edge matrix")
    parser.add_argument("outdir", nargs="?", default="/root/qual/kill-evidence")
    parser.add_argument("--warden-bin", default="/root/qual/warden")
    parser.add_argument("--expected-sha", default=EXPECTED_SHA)
    parser.add_argument("--keep-work", action="store_true")
    args = parser.parse_args()
    harness = Harness(args)
    return harness.run()


if __name__ == "__main__":
    sys.exit(main())
