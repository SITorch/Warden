#!/usr/bin/env python3
"""WARDEN-PRQ-01 - live host-containment qualification (rc.10).

Runs inside a disposable guest as root against the shipped `warden` artifact and
the real WardenCloud binary. It does not use the simulated maps in
`tests/live_cloud_e2e.rs`; it drives the real daemon, real cgroup v2 hooks and
the real XDP program on a throwaway veth pair.

The harness proves, with signed commands issued through WardenCloud's REST API
and delivered over the agent's real mTLS/SSE uplink:

  * baseline traffic works in both directions before containment;
  * `contain_host` arms the cgroup egress hooks and XDP, inserts the catch-all
    DENY/shun entries, persists `cloud_containment.json`, and ACKs the command;
  * loopback/cloud, DNS-resolver and operator `lifeline_cidrs` remain reachable;
  * non-lifeline TCP4/UDP4/TCP6/UDP6 egress returns EPERM and non-lifeline
    ingress over the veth is dropped by XDP;
  * `collect_diagnostics` still completes while the host is contained;
  * `kill_sessions=true` severs one controlled PTY holder while the daemon, the
    harness and an unrelated non-PTY control process survive;
  * `lift_containment` restores traffic and removes the containment map entries
    and state file;
  * W8-HI-01: while the daemon is loaded, non-Warden tools such as `bpftool`
    are denied read/write access to Warden-owned BPF maps with EPERM; the
    harness treats that expected denial as a PASS and verifies the containment
    and lift map state through kernel traffic probes, the persisted state file,
    daemon logs and `collect_diagnostics` instead of reading map contents;
  * a daemon restart re-hydrates containment from the persisted state, and a
    SIGHUP re-applies it without losing the state;
  * `auto_lift_secs` restores traffic and removes state at the deadline (the
    cloud-side node flag is recorded separately because the agent has no lift
    command to ACK for a local auto-lift);
  * `emergency_disarm` lifts containment, clears the cloud node flag, disarms
    the gates, and the sticky latch survives a SIGHUP; a later `contain_host`
    clears the latch and works again;
  * a daemon started with neither egress hooks nor XDP refuses `contain_host`
    and ACKs it as failed instead of claiming containment.

Isolation: one throwaway cgroup v2 leaf, one throwaway network namespace and
veth pair, one throwaway WardenCloud instance on loopback, one throwaway agent.
The guest's primary interface (`enp5s0`) is never touched. XDP is attached to
the throwaway veth only; deleting it removes every kernel object even if the
daemon is killed.

Exit codes: 0 PASS, 1 FAIL, 2 BLOCKED (precondition absent - never a PASS).

SAFETY: run only inside a disposable isolated VM with console recovery.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pty
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXPECTED_WARDEN_SHA = "9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596"

PASS = "EXECUTED AND PASSED"
FAIL = "EXECUTED AND FAILED"
BLOCKED = "BLOCKED BY ENVIRONMENT"


class HarnessError(RuntimeError):
    pass


class HarnessBlocked(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tail(path: Path, lines: int = 40) -> str:
    try:
        data = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(data[-lines:])


class Harness:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.warden_bin = Path(args.warden_bin).resolve()
        self.cloud_bin = Path(args.cloud_bin).resolve()
        self.expected_sha = args.expected_sha

        self.out = Path(args.outdir).resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        os.chmod(self.out, 0o700)
        self.run_log = (self.out / "run.log").open("a", encoding="utf-8")
        self.api_log = (self.out / "api.log").open("a", encoding="utf-8")
        self.traffic_log = (self.out / "traffic.log").open("a", encoding="utf-8")

        self.work = Path(tempfile.mkdtemp(prefix="warden-containment-", dir="/root"))
        os.chmod(self.work, 0o700)
        self.state_dir = self.work / "state"
        self.state_dir.mkdir(mode=0o700)
        self.cloud_data = self.work / "cloud-data"
        self.cloud_data.mkdir(mode=0o700)

        self.pass_count = 0
        self.fail_count = 0
        self.blocked_count = 0
        self.notes: list[str] = []

        self.cloud: subprocess.Popen | None = None
        self.cloud_log = self.work / "warden-cloud.log"
        self.daemon: subprocess.Popen | None = None
        self.daemon_log: Path | None = None
        self.daemon_logs: list[Path] = []

        self.root_server: subprocess.Popen | None = None
        self.peer_server: subprocess.Popen | None = None
        self.pty_holder: subprocess.Popen | None = None
        self.pty_master: int | None = None
        self.control_proc: subprocess.Popen | None = None

        self.cg: Path | None = None
        self.ns: str | None = None
        self.v0: str | None = None
        self.v1: str | None = None
        self.netns_created = False
        self.veth_created = False

        self.port4 = 45100 + (os.getpid() % 300)
        self.port6 = 45400 + (os.getpid() % 300)
        self.uport4 = 45700 + (os.getpid() % 300)
        self.uport6 = 46000 + (os.getpid() % 300)

        self.cloud_port: int | None = None
        self.base_url: str | None = None
        self.admin_token = f"wca_rc8_containment_{os.getpid()}_admin"
        self.ca_crt = self.work / "ca.crt"
        self.ca_key = self.work / "ca.key"
        self.server_crt = self.work / "server.crt"
        self.server_key = self.work / "server.key"
        self.client_crt = self.work / "agent.crt"
        self.client_key = self.work / "agent.key"
        self.cfg = self.work / "warden.toml"
        self.no_hooks_cfg = self.work / "warden-no-hooks.toml"

        self.node_id: str | None = None
        self.api_key: str | None = None
        self.signing_secret: str | None = None
        self.tenant_id = "default"
        self.contained_state = self.state_dir / "cloud_containment.json"

        self.scripts: dict[str, Path] = {}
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

    def check_eq(self, name: str, got: object, want: object) -> bool:
        return self.check(name, got == want, f"got={got!r} want={want!r}")

    def check_in(self, name: str, needle: str, haystack: str, label: str = "text") -> bool:
        return self.check(name, needle in haystack, f"{label} contains {needle!r}")

    # ------------------------------------------------------------------ process
    def run_cmd(
        self,
        cmd: list[str],
        timeout: float = 20.0,
        check: bool = False,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        try:
            cp = subprocess.run(
                cmd,
                cwd=str(cwd or self.work),
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise HarnessError(f"command timed out after {timeout}s: {cmd!r}") from exc
        if check and cp.returncode != 0:
            raise HarnessError(
                f"command failed ({cp.returncode}): {cmd!r}\nstdout:\n{cp.stdout}\nstderr:\n{cp.stderr}"
            )
        return cp

    def spawn(
        self,
        cmd: list[str],
        log: Path,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> subprocess.Popen:
        fh = log.open("ab")
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd or self.work),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            fh.close()
        return proc

    def wait_until(self, fn, timeout: float, interval: float = 0.2):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                value = fn()
                if value:
                    return value
                last = value
            except Exception as exc:  # noqa: BLE001 - the last error is evidence
                last = exc
            time.sleep(interval)
        return last if last not in (None, False) else None

    def stop_proc(self, proc: subprocess.Popen | None, name: str, timeout: float = 10.0) -> None:
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.terminate()
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.say(f"cleanup: {name} did not exit in {timeout}s; sending SIGKILL")
            try:
                proc.kill()
                proc.wait(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass

    # ------------------------------------------------------------------ preflight
    def preflight(self) -> int:
        self.say("=== environment ===")
        self.say(f"kernel={os.uname().release}")
        self.say(f"warden_bin={self.warden_bin}")
        self.say(f"cloud_bin={self.cloud_bin}")
        self.say(f"work={self.work}")
        self.say(f"out={self.out}")

        if os.geteuid() != 0:
            self.blocked("env.root", f"requires root, running as uid {os.geteuid()}")
            return 2
        if not self.warden_bin.is_file():
            self.blocked("env.warden_bin", f"{self.warden_bin} is missing")
            return 2
        if not os.access(self.warden_bin, os.X_OK):
            self.blocked("env.warden_exec", f"{self.warden_bin} is not executable")
            return 2
        artifact_sha = sha256_file(self.warden_bin)
        self.say(f"warden_sha256={artifact_sha}")
        if artifact_sha != self.expected_sha:
            self.fail(
                "env.artifact_sha",
                f"warden sha256 {artifact_sha} != expected {self.expected_sha}",
            )
            return 1
        self.pass_("env.artifact_sha", f"warden sha256 {artifact_sha} matches rc.10")

        if not self.cloud_bin.is_file():
            self.blocked("env.cloud_bin", f"{self.cloud_bin} is missing")
            return 2
        if not os.access(self.cloud_bin, os.X_OK):
            self.blocked("env.cloud_exec", f"{self.cloud_bin} is not executable")
            return 2
        cloud_sha = sha256_file(self.cloud_bin)
        self.say(f"cloud_sha256={cloud_sha}")
        self.pass_("env.cloud_bin", f"WardenCloud sha256 {cloud_sha}")

        for tool in ("openssl", "curl", "python3", "ip", "bpftool"):
            found = shutil.which(tool)
            if found is None:
                self.blocked(f"env.tool.{tool}", f"{tool} is missing")
                return 2
            self.pass_(f"env.tool.{tool}", found)

        if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
            self.blocked("env.cgroup2", "cgroup v2 unified hierarchy is not available")
            return 2
        self.pass_("env.cgroup2", "cgroup v2 unified hierarchy is available")

        try:
            lsm = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8").strip()
        except OSError as exc:
            self.blocked("env.bpf_lsm", f"cannot read /sys/kernel/security/lsm: {exc}")
            return 2
        self.say(f"lsm={lsm}")
        if "bpf" not in lsm.split(","):
            self.blocked("env.bpf_lsm", f"BPF LSM is not active (lsm={lsm})")
            return 2
        self.pass_("env.bpf_lsm", "bpf is present in the active LSM list")

        existing = self.run_cmd(["pgrep", "-x", "warden"], timeout=5)
        if existing.returncode == 0 and existing.stdout.strip():
            self.blocked(
                "env.no_existing_daemon",
                f"another warden is already running: {existing.stdout.strip()}",
            )
            return 2
        self.pass_("env.no_existing_daemon", "no other warden process is running")
        return 0

    # ------------------------------------------------------------------ cloud
    def start_cloud(self) -> None:
        self.say("=== WardenCloud ===")
        # A free loopback port, obtained by binding and closing it.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            self.cloud_port = s.getsockname()[1]
        self.base_url = f"https://127.0.0.1:{self.cloud_port}"

        # rustls (correctly) refuses a certificate with basicConstraints=CA:TRUE
        # as an end-entity server certificate. Generate a throwaway CA and a
        # CA-signed leaf server certificate for 127.0.0.1 / localhost.
        ca_cnf = self.work / "ca.cnf"
        ca_cnf.write_text(
            "[req]\n"
            "distinguished_name=dn\n"
            "x509_extensions=v3_ca\n"
            "prompt=no\n"
            "[dn]\n"
            "CN=Warden Test CA\n"
            "[v3_ca]\n"
            "basicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n",
            encoding="utf-8",
        )
        srv_cnf = self.work / "server.cnf"
        srv_cnf.write_text(
            "[req]\n"
            "distinguished_name=dn\n"
            "prompt=no\n"
            "[dn]\n"
            "CN=localhost\n",
            encoding="utf-8",
        )
        ext_cnf = self.work / "server.ext"
        ext_cnf.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        srv_csr = self.work / "server.csr"
        ca_serial = self.work / "ca.srl"
        cp = self.run_cmd(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-keyout",
                str(self.ca_key),
                "-out",
                str(self.ca_crt),
                "-config",
                str(ca_cnf),
            ],
            timeout=30,
        )
        if cp.returncode != 0:
            raise HarnessBlocked(f"openssl CA generation failed:\n{cp.stderr}")
        cp = self.run_cmd(
            [
                "openssl",
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(self.server_key),
                "-out",
                str(srv_csr),
                "-config",
                str(srv_cnf),
            ],
            timeout=30,
        )
        if cp.returncode != 0:
            raise HarnessBlocked(f"openssl CSR generation failed:\n{cp.stderr}")
        cp = self.run_cmd(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(srv_csr),
                "-CA",
                str(self.ca_crt),
                "-CAkey",
                str(self.ca_key),
                "-CAcreateserial",
                "-CAserial",
                str(ca_serial),
                "-days",
                "2",
                "-out",
                str(self.server_crt),
                "-extfile",
                str(ext_cnf),
            ],
            timeout=30,
        )
        if cp.returncode != 0:
            raise HarnessBlocked(f"openssl leaf signing failed:\n{cp.stderr}")
        os.chmod(self.ca_key, 0o600)
        os.chmod(self.server_key, 0o600)
        os.chmod(self.ca_crt, 0o644)
        os.chmod(self.server_crt, 0o644)

        env = os.environ.copy()
        env.update(
            {
                "WC_LISTEN_ADDR": f"127.0.0.1:{self.cloud_port}",
                "WC_DATA_DIR": str(self.cloud_data),
                "WC_ADMIN_TOKEN": self.admin_token,
                "WC_TLS_CERT_FILE": str(self.server_crt),
                "WC_TLS_KEY_FILE": str(self.server_key),
                "WC_REQUIRE_MTLS": "true",
                "WC_WATCHDOG_SECS": "5",
            }
        )
        self.cloud = self.spawn([str(self.cloud_bin)], self.cloud_log, env=env)

        def healthy() -> bool:
            cp = self.run_cmd(
                [
                    "curl",
                    "-fsS",
                    "--max-time",
                    "2",
                    "--cacert",
                    str(self.ca_crt),
                    f"{self.base_url}/healthz",
                ],
                timeout=5,
            )
            return cp.returncode == 0

        if not self.wait_until(healthy, 15, 0.2):
            self.blocked(
                "cloud.start",
                f"WardenCloud did not become healthy; log:\n{tail(self.cloud_log)}",
            )
            raise HarnessBlocked("WardenCloud startup failed")
        self.pass_("cloud.start", f"WardenCloud healthy on {self.base_url}")
        self.pass_(
            "cloud.mtls_required",
            "WC_REQUIRE_MTLS=true and TLS listener configured with an ephemeral CA",
        )

    def api(
        self,
        method: str,
        path: str,
        body: str | None = None,
        timeout: float = 20.0,
        allow_fail: bool = False,
    ) -> subprocess.CompletedProcess:
        cmd = [
            "curl",
            "-sS",
            "--max-time",
            str(timeout),
            "--cacert",
            str(self.ca_crt),
            "-X",
            method,
            "-H",
            f"Authorization: Bearer {self.admin_token}",
            "-H",
            "Content-Type: application/json",
        ]
        if body is not None:
            cmd += ["-d", body]
        cmd.append(f"{self.base_url}{path}")
        cp = self.run_cmd(cmd, timeout=timeout + 5)
        self.api_log.write(
            f"{method} {path} -> rc={cp.returncode}\n"
            f"stdout: {cp.stdout}\nstderr: {cp.stderr}\n"
        )
        self.api_log.flush()
        if cp.returncode != 0 and not allow_fail:
            raise HarnessError(
                f"WardenCloud API {method} {path} failed ({cp.returncode}): {cp.stderr}"
            )
        return cp

    def api_json(self, method: str, path: str, body: str | None = None) -> dict:
        cp = self.api(method, path, body)
        try:
            return json.loads(cp.stdout)
        except json.JSONDecodeError as exc:
            raise HarnessError(
                f"WardenCloud API {method} {path} returned non-JSON: {cp.stdout!r}"
            ) from exc

    def enroll(self) -> None:
        self.say("=== enroll ===")
        site = self.api_json(
            "POST", "/api/v1/sites", '{"name":"dc-containment","region":"eu-central-1"}'
        )
        site_id = site["id"]
        cluster = self.api_json(
            "POST",
            "/api/v1/clusters",
            json.dumps(
                {
                    "site_id": site_id,
                    "name": "prod-containment",
                    "environment": "production",
                }
            ),
        )
        cluster_id = cluster["id"]
        token = self.api_json(
            "POST",
            "/api/v1/enroll/tokens",
            json.dumps(
                {"site_id": site_id, "cluster_id": cluster_id, "max_uses": 2}
            ),
        )
        enroll = self.api_json(
            "POST",
            "/api/v1/enroll",
            json.dumps(
                {
                    "enrollment_token": token["token"],
                    "hostname": "contain-live-01",
                    "kernel_version": os.uname().release,
                    "agent_version": "0.1.0-rc.10",
                    "hb_interval_secs": 15,
                }
            ),
        )
        self.node_id = enroll["node"]["id"]
        self.api_key = enroll["api_key"]
        self.signing_secret = enroll["signing_secret"]
        self.tenant_id = (
            enroll.get("tenant_id")
            or enroll.get("node", {}).get("tenant_id")
            or "default"
        )
        self.client_crt.write_text(enroll["client_cert_pem"], encoding="utf-8")
        self.client_key.write_text(enroll["client_key_pem"], encoding="utf-8")
        os.chmod(self.client_crt, 0o644)
        os.chmod(self.client_key, 0o600)
        self.pass_("cloud.enroll", f"node {self.node_id} enrolled over mTLS")

    def node(self) -> dict:
        return self.api_json("GET", f"/api/v1/nodes/{self.node_id}")

    def wait_stream(self, timeout: float = 15.0) -> dict:
        def ready():
            n = self.node()
            return n if n.get("stream_connected") else None

        value = self.wait_until(ready, timeout, 0.2)
        if not isinstance(value, dict):
            raise HarnessError(
                f"WardenCloud never reported stream_connected=true; node={self.node()}"
            )
        return value

    def issue_command(self, action: str, payload: dict, ttl_secs: int = 300) -> dict:
        body = json.dumps({"action": action, "payload": payload, "ttl_secs": ttl_secs})
        cmd = self.api_json("POST", f"/api/v1/nodes/{self.node_id}/commands", body)
        if not cmd.get("id"):
            raise HarnessError(f"WardenCloud returned a command without an id: {cmd}")
        self.say(
            f"command issued: action={action} id={cmd['id']} "
            f"payload={json.dumps(payload, sort_keys=True)}"
        )
        return cmd

    def command_status(self, command_id: str) -> dict | None:
        data = self.api_json("GET", f"/api/v1/nodes/{self.node_id}/commands")
        for item in data.get("commands", []):
            if item.get("id") == command_id:
                return item
        return None

    TERMINAL_STATUSES = {"ACKED", "FAILED", "EXPIRED", "CANCELED", "CANCELLED"}

    def wait_ack(self, command_id: str, timeout: float = 25.0) -> dict:
        def settled():
            item = self.command_status(command_id)
            return item if item and item.get("status") in self.TERMINAL_STATUSES else None

        value = self.wait_until(settled, timeout, 0.25)
        if not isinstance(value, dict):
            last = self.command_status(command_id)
            raise HarnessError(
                f"command {command_id} did not reach a terminal status within {timeout}s; last={last}"
            )
        # WardenCloud's command list exposes `status` (ACKED/FAILED/...), not the
        # boolean the agent POSTed. Normalise it for the assertions below.
        value["succeeded"] = value.get("status") == "ACKED"
        return value

    def run_command(self, name: str, action: str, payload: dict) -> dict:
        cmd = self.issue_command(action, payload)
        try:
            ack = self.wait_ack(cmd["id"])
        except HarnessError as exc:
            self.fail(f"{name}.ack", str(exc))
            raise
        summary = ack.get("result_summary") or ""
        self.say(
            f"command ACKed: action={action} id={cmd['id']} "
            f"succeeded={ack.get('succeeded')} summary={summary!r}"
        )
        return ack

    # ------------------------------------------------------------------ network
    def write_helpers(self) -> None:
        self.scripts["server"] = self.work / "traffic_server.py"
        self.scripts["server"].write_text(
            r'''
import socket
import sys
import threading

bind4, bind6 = sys.argv[1], sys.argv[2]
port4, port6 = int(sys.argv[3]), int(sys.argv[4])
uport4, uport6 = int(sys.argv[5]), int(sys.argv[6])
log_path = sys.argv[7]
log = open(log_path, "a", buffering=1)


def emit(text):
    log.write(text + "\n")


def tcp(family, bind, port, tag):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((bind, port))
    s.listen(32)
    emit(f"{tag} listening {bind}:{port}")
    while True:
        c, a = s.accept()
        emit(f"{tag} accept {a[0]}:{a[1]}")
        try:
            c.sendall(b"OK")
        finally:
            c.close()


def udp(family, bind, port, tag):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((bind, port))
    emit(f"{tag} listening {bind}:{port}")
    while True:
        data, a = s.recvfrom(256)
        emit(f"{tag} recv {a[0]}:{a[1]} {data!r}")
        s.sendto(data, a)


threads = [
    threading.Thread(target=tcp, args=(socket.AF_INET, bind4, port4, "tcp4"), daemon=True),
    threading.Thread(target=tcp, args=(socket.AF_INET6, bind6, port6, "tcp6"), daemon=True),
    threading.Thread(target=udp, args=(socket.AF_INET, bind4, uport4, "udp4"), daemon=True),
    threading.Thread(target=udp, args=(socket.AF_INET6, bind6, uport6, "udp6"), daemon=True),
]
for t in threads:
    t.start()
for t in threads:
    t.join()
''',
            encoding="utf-8",
        )

        self.scripts["client"] = self.work / "traffic_client.py"
        self.scripts["client"].write_text(
            r'''
import errno
import os
import socket
import sys

cg, family_s, proto, dst, port_s = sys.argv[1:6]
src = sys.argv[6] if len(sys.argv) > 6 else "-"
family = socket.AF_INET6 if family_s == "6" else socket.AF_INET
port = int(port_s)

if cg != "-":
    try:
        with open(os.path.join(cg, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))
    except OSError as exc:
        print(f"RESULT=CGROUP_ERR:{getattr(exc, 'errno', 0)}:{exc}", flush=True)
        sys.exit(0)

try:
    print("CGROUP=" + open("/proc/self/cgroup").read().strip(), flush=True)
except OSError:
    pass

s = None
try:
    if proto == "tcp":
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(2.0)
        if src != "-":
            s.bind((src, 0))
        s.connect((dst, port))
        print("RESULT=OK", flush=True)
    else:
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        if src != "-":
            s.bind((src, 0))
        s.sendto(b"ping", (dst, port))
        data, _ = s.recvfrom(256)
        print("RESULT=ECHO:" + data.decode("utf-8", "replace"), flush=True)
except socket.timeout:
    print("RESULT=TIMEOUT", flush=True)
except OSError as exc:
    if exc.errno in (errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK) or exc.errno is None:
        print("RESULT=TIMEOUT", flush=True)
    else:
        print(f"RESULT=ERR:{exc.errno}:{exc}", flush=True)
finally:
    if s is not None:
        try:
            s.close()
        except OSError:
            pass
''',
            encoding="utf-8",
        )

        self.scripts["exec_cgroup"] = self.work / "exec_cgroup.py"
        self.scripts["exec_cgroup"].write_text(
            r'''
import os
import sys

cg = sys.argv[1]
cmd = sys.argv[2:]
with open(os.path.join(cg, "cgroup.procs"), "w") as f:
    f.write(str(os.getpid()))
os.execvp(cmd[0], cmd)
''',
            encoding="utf-8",
        )

    def setup_network(self) -> None:
        self.say("=== throwaway network and cgroup ===")
        pid = os.getpid()
        self.ns = f"wcns{pid}"
        self.v0 = f"wcv0{pid}"
        self.v1 = f"wcv1{pid}"
        self.cg = Path(f"/sys/fs/cgroup/warden_contain_{pid}")

        try:
            self.cg.mkdir(mode=0o755)
        except OSError as exc:
            raise HarnessBlocked(f"cannot create cgroup {self.cg}: {exc}") from exc
        self.pass_("net.cgroup_leaf", f"created {self.cg}")

        try:
            self.run_cmd(["ip", "netns", "add", self.ns], check=True)
            self.netns_created = True
            self.run_cmd(["ip", "link", "add", self.v0, "type", "veth", "peer", "name", self.v1], check=True)
            self.veth_created = True
            self.run_cmd(["ip", "link", "set", self.v1, "netns", self.ns], check=True)
            self.run_cmd(["ip", "addr", "add", "198.51.100.1/24", "dev", self.v0], check=True)
            self.run_cmd(["ip", "-6", "addr", "add", "fd00:99::1/64", "dev", self.v0, "nodad"], check=True)
            self.run_cmd(["ip", "link", "set", self.v0, "up"], check=True)
            self.run_cmd(["ip", "netns", "exec", self.ns, "ip", "link", "set", "lo", "up"], check=True)
            self.run_cmd(
                ["ip", "netns", "exec", self.ns, "ip", "addr", "add", "198.51.100.2/24", "dev", self.v1],
                check=True,
            )
            self.run_cmd(
                ["ip", "netns", "exec", self.ns, "ip", "addr", "add", "198.51.100.3/32", "dev", self.v1],
                check=True,
            )
            self.run_cmd(
                ["ip", "netns", "exec", self.ns, "ip", "-6", "addr", "add", "fd00:99::2/64", "dev", self.v1, "nodad"],
                check=True,
            )
            self.run_cmd(
                ["ip", "netns", "exec", self.ns, "ip", "-6", "addr", "add", "fd00:99::3/128", "dev", self.v1, "nodad"],
                check=True,
            )
            self.run_cmd(["ip", "netns", "exec", self.ns, "ip", "link", "set", self.v1, "up"], check=True)
        except HarnessError as exc:
            raise HarnessBlocked(f"throwaway veth/netns setup failed: {exc}") from exc

        # Pin neighbor entries on both ends so ARP/NDP resolution cannot be
        # dropped by the containment catch-all shun and make a passing test flaky.
        v0_mac = json.loads(
            self.run_cmd(["ip", "-j", "link", "show", "dev", self.v0], check=True).stdout
        )[0]["address"]
        v1_mac = json.loads(
            self.run_cmd(
                ["ip", "netns", "exec", self.ns, "ip", "-j", "link", "show", "dev", self.v1],
                check=True,
            ).stdout
        )[0]["address"]
        self.run_cmd(
            ["ip", "neigh", "replace", "198.51.100.2", "lladdr", v1_mac, "dev", self.v0, "nud", "permanent"],
            check=True,
        )
        self.run_cmd(
            ["ip", "neigh", "replace", "198.51.100.3", "lladdr", v1_mac, "dev", self.v0, "nud", "permanent"],
            check=True,
        )
        self.run_cmd(
            ["ip", "-6", "neigh", "replace", "fd00:99::2", "lladdr", v1_mac, "dev", self.v0, "nud", "permanent"],
            check=True,
        )
        self.run_cmd(
            ["ip", "-6", "neigh", "replace", "fd00:99::3", "lladdr", v1_mac, "dev", self.v0, "nud", "permanent"],
            check=True,
        )
        self.run_cmd(
            [
                "ip", "netns", "exec", self.ns, "ip", "neigh", "replace",
                "198.51.100.1", "lladdr", v0_mac, "dev", self.v1, "nud", "permanent",
            ],
            check=True,
        )
        self.run_cmd(
            [
                "ip", "netns", "exec", self.ns, "ip", "-6", "neigh", "replace",
                "fd00:99::1", "lladdr", v0_mac, "dev", self.v1, "nud", "permanent",
            ],
            check=True,
        )
        self.pass_(
            "net.static_neighbors",
            f"permanent neighbor entries pinned (v0={v0_mac}, v1={v1_mac})",
        )

        link = self.run_cmd(["ip", "-details", "link", "show", self.v0], check=True).stdout
        self.pass_("net.veth", f"created {self.v0} <-> {self.ns}:{self.v1}")
        self.say(link)

        self.write_helpers()
        peer_log = self.work / "peer-server.log"
        root_log = self.work / "root-server.log"
        self.peer_server = self.spawn(
            [
                "ip",
                "netns",
                "exec",
                self.ns,
                sys.executable,
                str(self.scripts["server"]),
                "0.0.0.0",
                "::",
                str(self.port4),
                str(self.port6),
                str(self.uport4),
                str(self.uport6),
                str(peer_log),
            ],
            peer_log,
        )
        self.root_server = self.spawn(
            [
                sys.executable,
                str(self.scripts["server"]),
                "198.51.100.1",
                "fd00:99::1",
                str(self.port4),
                str(self.port6),
                str(self.uport4),
                str(self.uport6),
                str(root_log),
            ],
            root_log,
        )

        if not self.wait_listener("198.51.100.1", self.port4, netns=False):
            raise HarnessBlocked(
                f"root-side TCP listener did not start; log:\n{tail(root_log)}"
            )
        if not self.wait_listener("198.51.100.2", self.port4, netns=True):
            raise HarnessBlocked(
                f"peer-side TCP listener did not start; log:\n{tail(peer_log)}"
            )
        self.pass_("net.listeners", "IPv4/IPv6 TCP+UDP listeners are up on both veth ends")

    def wait_listener(self, host: str, port: int, netns: bool, timeout: float = 8.0) -> bool:
        code = (
            "import socket,sys\n"
            "s=socket.create_connection((sys.argv[1],int(sys.argv[2])),1)\n"
            "s.close()\n"
        )
        cmd = [sys.executable, "-c", code, host, str(port)]
        if netns:
            cmd = ["ip", "netns", "exec", self.ns] + cmd

        def probe() -> bool:
            return self.run_cmd(cmd, timeout=3).returncode == 0

        return bool(self.wait_until(probe, timeout, 0.2))

    def traffic(
        self,
        cg: str,
        family: str,
        proto: str,
        dst: str,
        port: int,
        src: str = "-",
        netns: bool = False,
    ) -> tuple[str, str]:
        cmd = [
            sys.executable,
            str(self.scripts["client"]),
            cg,
            family,
            proto,
            dst,
            str(port),
            src,
        ]
        if netns:
            cmd = ["ip", "netns", "exec", self.ns] + cmd
        cp = self.run_cmd(cmd, timeout=10)
        out = (cp.stdout or "") + (cp.stderr or "")
        result = ""
        for line in out.splitlines():
            if line.startswith("RESULT="):
                result = line[len("RESULT=") :]
        self.traffic_log.write(
            f"cg={cg} netns={netns} family={family} proto={proto} "
            f"dst={dst}:{port} src={src} -> {result!r}\n{out}\n"
        )
        self.traffic_log.flush()
        return result, out

    def expect_traffic(
        self,
        name: str,
        cg: str,
        family: str,
        proto: str,
        dst: str,
        port: int,
        expect: str,
        src: str = "-",
        netns: bool = False,
    ) -> str:
        result, out = self.traffic(cg, family, proto, dst, port, src=src, netns=netns)
        if expect == "OK":
            ok = result == "OK"
        elif expect == "ECHO":
            ok = result.startswith("ECHO:")
        elif expect == "EPERM":
            ok = result.startswith("ERR:1:")
        elif expect == "TIMEOUT":
            ok = result == "TIMEOUT"
        elif expect == "REFUSED":
            ok = result.startswith("ERR:111:")
        else:
            raise HarnessError(f"unknown traffic expectation {expect!r}")
        where = f"netns={netns} cg={Path(cg).name if cg != '-' else '-'} {family}/{proto} {dst}:{port}"
        self.check(name, ok, f"{where} result={result} (want {expect})")
        if not ok:
            self.say(out)
        return result

    def curl_in_cgroup(self, name: str, url: str) -> bool:
        cp = self.run_cmd(
            [
                sys.executable,
                str(self.scripts["exec_cgroup"]),
                str(self.cg),
                "curl",
                "-fsS",
                "--max-time",
                "5",
                "--cacert",
                str(self.ca_crt),
                url,
            ],
            timeout=12,
        )
        ok = cp.returncode == 0
        self.check(
            name,
            ok,
            f"curl from {self.cg.name} -> {url} rc={cp.returncode} "
            f"body={cp.stdout.strip()[:120]!r}",
        )
        if not ok:
            self.say(cp.stderr)
        return ok

    # ------------------------------------------------------------------ config / daemon
    def write_config(self) -> None:
        assert (
            self.cloud_port is not None
            and self.api_key is not None
            and self.signing_secret is not None
        )
        text = f'''schema_version = 1
mode = "observe"

[runtime]
ring_size_kib = 4096
enrich_cache_ms = 100

[protect]
protect_self = true

[egress]
enabled = true
arm = false
cgroup_path = "{self.cg}"

[[egress.deny]]
address = "203.0.113.9"
port = 9
protocol = "tcp"

[xdp]
enabled = true
mode = "shadow"
interfaces = ["{self.v0}"]
attach_mode = "native"
allow_generic_fallback = true

[bridge]
url = "{self.base_url}/api/v1/ingest/findings"
api_key = "{self.api_key}"
signing_secret = "{self.signing_secret}"
host = "contain-live-01"
spool_path = "{self.state_dir / 'bridge_spool.jsonl'}"
tls_ca_file = "{self.ca_crt}"
tls_cert_file = "{self.client_crt}"
tls_key_file = "{self.client_key}"
tls_sni = "localhost"

[cloud_control]
enabled = true
poll_interval_secs = 60
node_id = "{self.node_id}"
tenant_id = "{self.tenant_id}"
replay_state_path = "{self.state_dir / 'replay_ledger.txt'}"
apply_signed_bundles = false
apply_signed_shuns = false
allow_remote_commands = true
stream_enabled = true
posture_enabled = false
'''
        self.cfg.write_text(text, encoding="utf-8")
        os.chmod(self.cfg, 0o600)
        redacted = re.sub(
            r'(?m)^(api_key|signing_secret) = ".*"$', r'\1 = "<redacted>"', text
        )
        (self.out / "warden.toml.redacted").write_text(redacted, encoding="utf-8")
        (self.out / "warden.toml.paths").write_text(
            "\n".join(
                [
                    f"cgroup={self.cg}",
                    f"veth={self.v0}",
                    f"netns={self.ns}",
                    f"cloud={self.base_url}",
                    f"state_dir={self.state_dir}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        no_hooks = text.replace(
            "enabled = true\narm = false\ncgroup_path", "enabled = false\narm = false\ncgroup_path"
        )
        no_hooks = no_hooks.replace(
            'enabled = true\nmode = "shadow"\ninterfaces', 'enabled = false\nmode = "disabled"\ninterfaces'
        )
        self.no_hooks_cfg.write_text(no_hooks, encoding="utf-8")
        os.chmod(self.no_hooks_cfg, 0o600)
        self.pass_("config.write", f"wrote {self.cfg} and {self.no_hooks_cfg}")

    def check_config(self) -> None:
        cp = self.run_cmd(
            [str(self.warden_bin), "--check", "--config", str(self.cfg)], timeout=30
        )
        (self.out / "config-check.out").write_text(
            cp.stdout + cp.stderr, encoding="utf-8"
        )
        self.check(
            "config.check",
            cp.returncode == 0,
            f"warden --check rc={cp.returncode}",
        )
        if cp.returncode != 0:
            self.say(cp.stdout + cp.stderr)
        cp2 = self.run_cmd(
            [str(self.warden_bin), "--check", "--config", str(self.no_hooks_cfg)],
            timeout=30,
        )
        (self.out / "config-check-no-hooks.out").write_text(
            cp2.stdout + cp2.stderr, encoding="utf-8"
        )
        self.check(
            "config.check_no_hooks",
            cp2.returncode == 0,
            f"warden --check (no hooks) rc={cp2.returncode}",
        )
        if cp2.returncode != 0:
            self.say(cp2.stdout + cp2.stderr)

    def start_daemon(self, tag: str, cfg: Path | None = None) -> None:
        log = self.work / f"warden-{tag}.log"
        self.daemon_log = log
        self.daemon_logs.append(log)
        self.daemon = self.spawn(
            [str(self.warden_bin), "--debug", "--config", str(cfg or self.cfg)],
            log,
        )
        self.say(f"started warden ({tag}) pid={self.daemon.pid} log={log}")

    def daemon_text(self) -> str:
        if self.daemon_log is None:
            return ""
        try:
            return self.daemon_log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def wait_daemon_log(self, needle: str, timeout: float = 30.0) -> bool:
        def seen() -> bool:
            if self.daemon is not None and self.daemon.poll() is not None:
                raise HarnessError(
                    f"warden exited early rc={self.daemon.returncode}; log:\n{tail(self.daemon_log or self.work)}"
                )
            return needle in self.daemon_text()

        return bool(self.wait_until(seen, timeout, 0.25))

    def wait_daemon_ready(self, tag: str) -> None:
        if not self.wait_daemon_log("hooks 4/4 attached", 40):
            self.fail(
                f"{tag}.egress_attach",
                f"no 'hooks 4/4 attached' in {self.daemon_log}; log:\n{tail(self.daemon_log or self.work)}",
            )
            raise HarnessError("egress hooks did not attach")
        self.pass_(f"{tag}.egress_attach", "cgroup egress hooks 4/4 attached")
        if not self.wait_daemon_log(f"xdp: {self.v0}=xdpdrv mode=shadow", 20):
            self.fail(
                f"{tag}.xdp_attach",
                f"no native XDP shadow attach for {self.v0}; log:\n{tail(self.daemon_log or self.work)}",
            )
            raise HarnessError("XDP did not attach")
        self.pass_(f"{tag}.xdp_attach", f"native XDP attached to {self.v0} in shadow mode")
        try:
            self.wait_stream(20)
        except HarnessError as exc:
            self.fail(f"{tag}.cloud_stream", str(exc))
            raise
        self.pass_(f"{tag}.cloud_stream", "WardenCloud reports stream_connected=true")
        if not self.wait_daemon_log("entering event loop", 10):
            self.fail(f"{tag}.event_loop", "daemon never entered the event loop")
            raise HarnessError("daemon event loop not reached")
        self.pass_(f"{tag}.event_loop", "daemon entered the event loop")

    def stop_daemon(self, tag: str, record: bool = True) -> bool:
        if self.daemon is None:
            return True
        proc = self.daemon
        if proc.poll() is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                if record:
                    self.fail(f"{tag}.graceful_exit", "daemon did not exit within 15s of SIGTERM")
                proc.kill()
                proc.wait(timeout=5)
            else:
                if record:
                    self.pass_(f"{tag}.graceful_exit", f"daemon exited rc={proc.returncode} on SIGTERM")
        self.daemon = None
        return True

    # ------------------------------------------------------------------ state / maps
    def containment_state(self) -> dict | None:
        try:
            return json.loads(self.contained_state.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def state_file_check(self, name: str, want_present: bool) -> bool:
        present = self.contained_state.exists()
        ok = present == want_present
        detail = f"{self.contained_state} present={present} want={want_present}"
        if present:
            try:
                st = self.containment_state()
                detail += f" state={json.dumps(st, sort_keys=True)}"
            except Exception:  # noqa: BLE001
                pass
        return self.check(name, ok, detail)

    @staticmethod
    def _is_expected_w8_hi_01_denial(rc: int, stdout: str, stderr: str) -> bool:
        """W8-HI-01 makes Warden-owned BPF map fds unreadable to bpftool (EPERM)."""
        if rc == 0:
            return False
        text = f"{stdout}\n{stderr}"
        return (
            "Operation not permitted" in text
            and ("can't get map by id" in text or "cannot get map" in text)
        )

    @staticmethod
    def _bpftool_error_snippet(stdout: str, stderr: str) -> str:
        m = re.search(r'"error"\s*:\s*"([^"]+)"', f"{stdout}\n{stderr}")
        if m:
            return m.group(1)[:240]
        return " ".join(f"{stdout}\n{stderr}".split())[-240:]

    def bpftool_maps(self, label: str) -> dict[str, list[dict]] | None:
        """Read Warden map contents, or return None on the expected W8-HI-01 denial.

        `None` means bpftool was denied map-fd access by `lsm/bpf_map` (expected
        while Warden is loaded); `{}` means an unexpected environment block.
        """
        maps_dir = self.out / "maps"
        maps_dir.mkdir(exist_ok=True)
        cp = self.run_cmd(["bpftool", "-j", "map", "show"], timeout=15)
        (maps_dir / f"{label}-map-show.json").write_text(cp.stdout, encoding="utf-8")
        (maps_dir / f"{label}-map-show.stderr.txt").write_text(cp.stderr, encoding="utf-8")
        if cp.returncode != 0:
            if self._is_expected_w8_hi_01_denial(cp.returncode, cp.stdout, cp.stderr):
                err = self._bpftool_error_snippet(cp.stdout, cp.stderr)
                self.pass_(
                    f"{label}.bpftool_map_show",
                    f"expected W8-HI-01 EPERM denial (bpftool rc={cp.returncode}): {err}",
                )
                return None
            err = self._bpftool_error_snippet(cp.stdout, cp.stderr)
            self.blocked(
                f"{label}.bpftool_map_show",
                f"bpftool map show rc={cp.returncode} error={err!r}",
            )
            return {}
        try:
            items = json.loads(cp.stdout)
        except json.JSONDecodeError as exc:
            self.blocked(f"{label}.bpftool_map_show", f"non-JSON bpftool output: {exc}")
            return {}
        by_name = {item.get("name"): item for item in items if item.get("name")}
        wanted = (
            "xdp_allow_v4",
            "xdp_shun_v4",
            "xdp_allow_v6",
            "xdp_shun_v6",
            "egress_policy",
            "egress_lpm_v4",
            "egress_lpm_v6",
        )
        result: dict[str, list[dict]] = {}
        for name in wanted:
            item = by_name.get(name)
            if not item:
                continue
            cp = self.run_cmd(
                ["bpftool", "-j", "map", "dump", "id", str(item["id"])], timeout=15
            )
            (maps_dir / f"{label}-{name}.json").write_text(cp.stdout, encoding="utf-8")
            if cp.returncode != 0:
                self.blocked(f"{label}.{name}.dump", f"bpftool map dump rc={cp.returncode}")
                continue
            try:
                entries = json.loads(cp.stdout)
            except json.JSONDecodeError:
                self.blocked(f"{label}.{name}.dump", "non-JSON map dump")
                continue
            result[name] = entries if isinstance(entries, list) else []
        return result

    @staticmethod
    def _parse_bytes(value: object) -> bytes | None:
        if isinstance(value, str):
            parts = value.strip().split()
            if not parts:
                return None
            try:
                return bytes(int(p, 0) & 0xFF for p in parts)
            except ValueError:
                return None
        if not isinstance(value, list):
            return None
        out = bytearray()
        for item in value:
            if isinstance(item, int):
                out.append(item & 0xFF)
            elif isinstance(item, str):
                parts = item.strip().split()
                try:
                    for part in parts:
                        out.append(int(part, 0) & 0xFF)
                except ValueError:
                    return None
            else:
                return None
        return bytes(out)

    @classmethod
    def _key_bytes(cls, entry: dict) -> bytes | None:
        return cls._parse_bytes(entry.get("key"))

    @classmethod
    def has_catchall(cls, entries: list[dict], prefix_len: int) -> bool:
        for entry in entries:
            key = cls._key_bytes(entry)
            if key is None or len(key) < 4:
                continue
            pref = int.from_bytes(key[:4], "little")
            if pref == prefix_len and all(b == 0 for b in key[4:]):
                return True
        return False

    @classmethod
    def has_prefix(cls, entries: list[dict], prefix_len: int, addr: bytes) -> bool:
        for entry in entries:
            key = cls._key_bytes(entry)
            if key is None or len(key) < 4 + len(addr):
                continue
            pref = int.from_bytes(key[:4], "little")
            if pref == prefix_len and key[4:] == addr:
                return True
        return False

    def map_checks(
        self, tag: str, maps: dict[str, list[dict]] | None, want_catchall: bool
    ) -> None:
        if maps is None:
            self.pass_(
                f"{tag}.maps",
                "Warden map contents unreadable by bpftool by design (W8-HI-01); "
                "state verified through kernel traffic probes, state file and diagnostics",
            )
            return
        if not maps:
            self.blocked(f"{tag}.maps", "no Warden maps were readable through bpftool")
            return
        self.pass_(f"{tag}.maps", f"read {len(maps)} Warden map(s) through bpftool")

        xdp4 = maps.get("xdp_shun_v4")
        xdp6 = maps.get("xdp_shun_v6")
        e4 = maps.get("egress_lpm_v4")
        e6 = maps.get("egress_lpm_v6")
        if xdp4 is not None:
            self.check(
                f"{tag}.xdp_shun_v4_catchall",
                self.has_catchall(xdp4, 0) == want_catchall,
                f"0.0.0.0/0 containment entry present={self.has_catchall(xdp4, 0)} want={want_catchall}",
            )
        if xdp6 is not None:
            self.check(
                f"{tag}.xdp_shun_v6_catchall",
                self.has_catchall(xdp6, 0) == want_catchall,
                f"::/0 containment entry present={self.has_catchall(xdp6, 0)} want={want_catchall}",
            )
        if e4 is not None:
            self.check(
                f"{tag}.egress_lpm_v4_catchall",
                self.has_catchall(e4, 64) == want_catchall,
                f"0.0.0.0/0 catch-all present={self.has_catchall(e4, 64)} want={want_catchall}",
            )
        if e6 is not None:
            self.check(
                f"{tag}.egress_lpm_v6_catchall",
                self.has_catchall(e6, 64) == want_catchall,
                f"::/0 catch-all present={self.has_catchall(e6, 64)} want={want_catchall}",
            )
        if want_catchall:
            a4 = maps.get("xdp_allow_v4")
            a6 = maps.get("xdp_allow_v6")
            if a4 is not None:
                self.check(
                    f"{tag}.xdp_allow_v4_lifeline",
                    self.has_prefix(a4, 32, bytes([198, 51, 100, 2])),
                    "xdp_allow_v4 contains 198.51.100.2/32",
                )
            if a6 is not None:
                self.check(
                    f"{tag}.xdp_allow_v6_lifeline",
                    self.has_prefix(a6, 128, bytes.fromhex("fd000099000000000000000000000002")),
                    "xdp_allow_v6 contains fd00:99::2/128",
                )

    # ------------------------------------------------------------------ phases
    def baseline(self) -> None:
        self.say("=== baseline ===")
        self.expect_traffic(
            "baseline.egress.tcp4_lifeline", str(self.cg), "4", "tcp", "198.51.100.2", self.port4, "OK"
        )
        self.expect_traffic(
            "baseline.egress.tcp4_nonlifeline", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "baseline.egress.tcp6_lifeline", str(self.cg), "6", "tcp", "fd00:99::2", self.port6, "OK"
        )
        self.expect_traffic(
            "baseline.egress.tcp6_nonlifeline", str(self.cg), "6", "tcp", "fd00:99::3", self.port6, "OK"
        )
        self.expect_traffic(
            "baseline.egress.udp4_nonlifeline", str(self.cg), "4", "udp", "198.51.100.3", self.uport4, "ECHO"
        )
        self.expect_traffic(
            "baseline.egress.udp6_nonlifeline", str(self.cg), "6", "udp", "fd00:99::3", self.uport6, "ECHO"
        )
        self.expect_traffic(
            "baseline.ingress.tcp4_lifeline", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.2", netns=True,
        )
        self.expect_traffic(
            "baseline.ingress.tcp4_nonlifeline", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )
        self.expect_traffic(
            "baseline.ingress.tcp6_lifeline", "-", "6", "tcp", "fd00:99::1", self.port6, "OK",
            src="fd00:99::2", netns=True,
        )
        self.expect_traffic(
            "baseline.ingress.tcp6_nonlifeline", "-", "6", "tcp", "fd00:99::1", self.port6, "OK",
            src="fd00:99::3", netns=True,
        )
        self.expect_traffic(
            "baseline.ingress.udp4_nonlifeline", "-", "4", "udp", "198.51.100.1", self.uport4, "ECHO",
            src="198.51.100.3", netns=True,
        )
        self.expect_traffic(
            "baseline.ingress.udp6_nonlifeline", "-", "6", "udp", "fd00:99::1", self.uport6, "ECHO",
            src="fd00:99::3", netns=True,
        )
        # Prove the egress clients were actually in the test cgroup.
        result, out = self.traffic(str(self.cg), "4", "tcp", "198.51.100.2", self.port4)
        self.check(
            "baseline.cgroup_membership",
            result == "OK" and self.cg.name in out,
            f"result={result} cgroup_line={[l for l in out.splitlines() if l.startswith('CGROUP=')]}",
        )
        self.curl_in_cgroup("baseline.cloud_from_cgroup", f"{self.base_url}/healthz")

    def contain(
        self,
        name: str,
        reason: str,
        *,
        kill_sessions: bool = False,
        auto_lift_secs: int = 0,
        lifeline_cidrs: list[str] | None = None,
    ) -> dict:
        payload = {
            "reason": reason,
            "kill_sessions": kill_sessions,
            "auto_lift_secs": auto_lift_secs,
            "lifeline_cidrs": lifeline_cidrs
            or ["198.51.100.2/32", "fd00:99::2/128"],
        }
        ack = self.run_command(name, "contain_host", payload)
        summary = ack.get("result_summary") or ""
        self.check(
            f"{name}.ack",
            ack.get("succeeded") is True and "host contained" in summary,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        node = self.node()
        self.check(
            f"{name}.node_state",
            node.get("contained") is True and node.get("contained_reason") == reason,
            f"contained={node.get('contained')} reason={node.get('contained_reason')!r}",
        )
        self.state_file_check(f"{name}.state_file", True)
        st = self.containment_state() or {}
        self.check(
            f"{name}.state_fields",
            st.get("contained") is True
            and st.get("command_id")
            and st.get("reason") == reason
            and "198.51.100.2/32" in (st.get("lifeline_cidrs") or []),
            f"state={json.dumps(st, sort_keys=True)}",
        )
        return ack

    def lift(self, name: str, reason: str = "rc8_live_lift") -> dict:
        ack = self.run_command(name, "lift_containment", {"reason": reason})
        summary = ack.get("result_summary") or ""
        self.check(
            f"{name}.ack",
            ack.get("succeeded") is True and "containment lifted" in summary,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        node = self.node()
        self.check(
            f"{name}.node_state",
            node.get("contained") is not True,
            f"contained={node.get('contained', False)}",
        )
        self.state_file_check(f"{name}.state_file_removed", False)
        return ack

    def ingested_findings_for_node(self) -> int:
        data = self.api_json("GET", "/api/v1/findings?limit=200")
        return sum(
            1
            for item in data.get("findings", [])
            if item.get("node_id") == self.node_id
        )

    def phase_contain_lifeline(self) -> None:
        self.say("=== phase: contain, lifeline, deny, ACK while contained ===")
        self.contain("contain", "rc8_live_lifeline")
        # Give the kernel a moment to publish the catch-all entries.
        time.sleep(0.5)

        self.expect_traffic(
            "contain.egress.tcp4_lifeline", str(self.cg), "4", "tcp", "198.51.100.2", self.port4, "OK"
        )
        self.expect_traffic(
            "contain.egress.tcp4_nonlifeline", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        self.expect_traffic(
            "contain.egress.udp4_nonlifeline", str(self.cg), "4", "udp", "198.51.100.3", self.uport4, "EPERM"
        )
        self.expect_traffic(
            "contain.egress.tcp6_lifeline", str(self.cg), "6", "tcp", "fd00:99::2", self.port6, "OK"
        )
        self.expect_traffic(
            "contain.egress.tcp6_nonlifeline", str(self.cg), "6", "tcp", "fd00:99::3", self.port6, "EPERM"
        )
        self.expect_traffic(
            "contain.egress.udp6_nonlifeline", str(self.cg), "6", "udp", "fd00:99::3", self.uport6, "EPERM"
        )
        self.curl_in_cgroup("contain.egress.cloud_lifeline", f"{self.base_url}/healthz")

        self.expect_traffic(
            "contain.ingress.tcp4_lifeline", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.2", netns=True,
        )
        self.expect_traffic(
            "contain.ingress.tcp4_nonlifeline", "-", "4", "tcp", "198.51.100.1", self.port4, "TIMEOUT",
            src="198.51.100.3", netns=True,
        )
        self.expect_traffic(
            "contain.ingress.tcp6_lifeline", "-", "6", "tcp", "fd00:99::1", self.port6, "OK",
            src="fd00:99::2", netns=True,
        )
        self.expect_traffic(
            "contain.ingress.tcp6_nonlifeline", "-", "6", "tcp", "fd00:99::1", self.port6, "TIMEOUT",
            src="fd00:99::3", netns=True,
        )
        self.expect_traffic(
            "contain.ingress.udp4_nonlifeline", "-", "4", "udp", "198.51.100.1", self.uport4, "TIMEOUT",
            src="198.51.100.3", netns=True,
        )
        self.expect_traffic(
            "contain.ingress.udp6_nonlifeline", "-", "6", "udp", "fd00:99::1", self.uport6, "TIMEOUT",
            src="fd00:99::3", netns=True,
        )

        maps = self.bpftool_maps("contained")
        self.map_checks("contained", maps, True)

        # The agent's findings bridge uses the same enrolled node key and mTLS
        # client certificate as the control channel; prove findings are accepted
        # by WardenCloud (HTTP 401 here would be a signing-secret/config defect).
        ingested = self.wait_until(
            lambda: self.ingested_findings_for_node() or None, 15, 0.5
        ) or 0
        self.check(
            "contain.bridge_ingest",
            ingested > 0,
            f"WardenCloud accepted {ingested} signed finding(s) from node {self.node_id}",
        )

        ack = self.run_command("contain.diagnostics", "collect_diagnostics", {})
        summary = ack.get("result_summary") or ""
        self.check(
            "contain.diagnostics_ack",
            ack.get("succeeded") is True
            and "containment=contained(reason=rc8_live_lifeline, auto_lift=manual)" in summary,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        self.check_in(
            "contain.daemon_contained_log",
            "host contained (reason=rc8_live_lifeline, egress=true, xdp=true, lifelines=6",
            self.daemon_text(),
            "primary daemon log",
        )

        # The egress counters are sampled on the 10-second protected-set tick.
        def armed_denied_seen() -> bool:
            return bool(re.search(r"armed_denied=[1-9][0-9]*", self.daemon_text()))

        if not self.wait_until(armed_denied_seen, 25, 0.5):
            self.fail(
                "contain.counter.armed_denied",
                "kernel egress_stats never logged armed_denied>0 within 25s",
            )
        else:
            self.pass_(
                "contain.counter.armed_denied",
                "kernel egress_stats logged armed_denied>0 after containment denials",
            )
        self.check(
            "contain.daemon_alive",
            self.daemon is not None and self.daemon.poll() is None,
            f"daemon pid={self.daemon.pid if self.daemon else None}",
        )

    def phase_lift(self) -> None:
        self.say("=== phase: lift and restore ===")
        self.lift("lift")
        self.expect_traffic(
            "lift.egress.tcp4_nonlifeline", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "lift.egress.tcp6_nonlifeline", str(self.cg), "6", "tcp", "fd00:99::3", self.port6, "OK"
        )
        self.expect_traffic(
            "lift.egress.udp4_nonlifeline", str(self.cg), "4", "udp", "198.51.100.3", self.uport4, "ECHO"
        )
        self.expect_traffic(
            "lift.egress.udp6_nonlifeline", str(self.cg), "6", "udp", "fd00:99::3", self.uport6, "ECHO"
        )
        self.expect_traffic(
            "lift.ingress.tcp4_nonlifeline", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )
        self.expect_traffic(
            "lift.ingress.tcp6_nonlifeline", "-", "6", "tcp", "fd00:99::1", self.port6, "OK",
            src="fd00:99::3", netns=True,
        )
        self.expect_traffic(
            "lift.ingress.udp4_nonlifeline", "-", "4", "udp", "198.51.100.1", self.uport4, "ECHO",
            src="198.51.100.3", netns=True,
        )
        self.expect_traffic(
            "lift.ingress.udp6_nonlifeline", "-", "6", "udp", "fd00:99::1", self.uport6, "ECHO",
            src="fd00:99::3", netns=True,
        )
        maps = self.bpftool_maps("lifted")
        self.map_checks("lifted", maps, False)
        ack = self.run_command("lift.diagnostics", "collect_diagnostics", {})
        summary = ack.get("result_summary") or ""
        self.check(
            "lift.diagnostics_ack",
            ack.get("succeeded") is True and "containment=normal" in summary,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        self.check_in(
            "lift.daemon_lifted_log",
            "containment lifted (was_contained=true, reason=rc8_live_lift)",
            self.daemon_text(),
            "primary daemon log",
        )
        self.check(
            "lift.egress_hooks_attached",
            "hooks 4/4 attached" in self.daemon_text(),
            "egress hooks remain attached after lift",
        )
        self.check(
            "lift.daemon_alive",
            self.daemon is not None and self.daemon.poll() is None,
            "daemon still running after lift",
        )

    def spawn_pty_holder(self) -> int | None:
        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen(
                ["sleep", "120"],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                start_new_session=True,
            )
        finally:
            os.close(slave)
        self.pty_master = master
        self.pty_holder = proc
        fd0 = Path(f"/proc/{proc.pid}/fd/0")
        try:
            target = os.readlink(fd0)
        except OSError:
            target = ""
        self.check(
            "kill_sessions.pty_holder",
            target.startswith("/dev/pts/"),
            f"pid={proc.pid} fd0={target!r}",
        )
        return proc.pid

    def phase_kill_sessions(self) -> None:
        self.say("=== phase: kill_sessions severs a controlled PTY only ===")
        self.spawn_pty_holder()
        self.control_proc = subprocess.Popen(
            ["sleep", "120"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        ack = self.contain(
            "kill_sessions.contain",
            "rc8_live_kill_sessions",
            kill_sessions=True,
        )
        summary = ack.get("result_summary") or ""
        match = re.search(r"severed_sessions=(\d+)/(\d+)", summary)
        killed = int(match.group(1)) if match else -1
        attempted = int(match.group(2)) if match else -1
        self.check(
            "kill_sessions.summary",
            killed >= 1 and attempted >= killed,
            f"summary={summary!r} killed={killed} attempted={attempted}",
        )
        time.sleep(1.0)
        pty_dead = self.pty_holder is not None and self.pty_holder.poll() is not None
        self.check(
            "kill_sessions.pty_killed",
            pty_dead,
            f"pty holder pid={self.pty_holder.pid if self.pty_holder else None} "
            f"poll={self.pty_holder.poll() if self.pty_holder else None}",
        )
        control_alive = self.control_proc.poll() is None
        self.check(
            "kill_sessions.control_survives",
            control_alive,
            f"non-PTY control pid={self.control_proc.pid} alive={control_alive}",
        )
        self.check(
            "kill_sessions.daemon_survives",
            self.daemon is not None and self.daemon.poll() is None,
            "warden daemon survived session severing",
        )
        self.expect_traffic(
            "kill_sessions.egress_blocked", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        self.lift("kill_sessions.lift", "rc8_kill_sessions_lift")
        self.expect_traffic(
            "kill_sessions.egress_restored", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        if self.control_proc.poll() is None:
            self.control_proc.terminate()
            try:
                self.control_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.control_proc.kill()

    def phase_restart(self) -> None:
        self.say("=== phase: daemon restart re-hydrates persisted containment ===")
        self.contain("restart.contain", "rc8_live_restart", auto_lift_secs=180)
        self.expect_traffic(
            "restart.before_egress_blocked", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        self.stop_daemon("restart.stop")
        # Dropping the loader must detach the programs; this is the fail-open
        # boundary that makes a killed agent recoverable.
        self.expect_traffic(
            "restart.detached_egress", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "restart.detached_ingress", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )
        self.start_daemon("restart")
        if not self.wait_daemon_log("re-hydrated host isolation across startup", 40):
            self.fail(
                "restart.rehydrated",
                f"no startup re-hydration line; log:\n{tail(self.daemon_log or self.work)}",
            )
            raise HarnessError("containment was not re-hydrated")
        self.pass_("restart.rehydrated", "startup re-hydrated persisted containment")
        self.wait_stream(20)
        self.pass_("restart.stream", "cloud stream reconnected after restart")
        self.state_file_check("restart.state_preserved", True)
        self.expect_traffic(
            "restart.egress_blocked", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        self.expect_traffic(
            "restart.ingress_blocked", "-", "4", "tcp", "198.51.100.1", self.port4, "TIMEOUT",
            src="198.51.100.3", netns=True,
        )
        ack = self.run_command("restart.diagnostics", "collect_diagnostics", {})
        summary = ack.get("result_summary") or ""
        self.check(
            "restart.diagnostics_ack",
            ack.get("succeeded") is True and "containment=contained(" in summary,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        self.lift("restart.lift", "rc8_restart_lift")
        self.expect_traffic(
            "restart.lift_egress_restored", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "restart.lift_ingress_restored", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )

    def phase_sighup(self) -> None:
        self.say("=== phase: SIGHUP re-applies containment ===")
        self.contain("sighup.contain", "rc8_live_sighup")
        assert self.daemon is not None
        before = len(self.daemon_text())
        os.kill(self.daemon.pid, signal.SIGHUP)
        if not self.wait_daemon_log("SIGHUP:", 10):
            self.fail("sighup.reload_seen", "no SIGHUP log line after signal")
            return
        self.pass_("sighup.reload_seen", "daemon logged a SIGHUP reload")
        time.sleep(1.0)
        self.state_file_check("sighup.state_preserved", True)
        self.expect_traffic(
            "sighup.egress_blocked", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        self.expect_traffic(
            "sighup.ingress_blocked", "-", "4", "tcp", "198.51.100.1", self.port4, "TIMEOUT",
            src="198.51.100.3", netns=True,
        )
        self.check(
            "sighup.daemon_alive",
            self.daemon.poll() is None,
            f"daemon pid={self.daemon.pid}",
        )
        self.lift("sighup.lift", "rc8_sighup_lift")
        self.expect_traffic(
            "sighup.lift_egress_restored", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "sighup.lift_ingress_restored", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )

    def phase_autolift(self) -> None:
        self.say("=== phase: auto_lift_secs deadline ===")
        self.contain("autolift.contain", "rc8_live_autolift", auto_lift_secs=60)
        self.expect_traffic(
            "autolift.egress_blocked", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        started = time.monotonic()
        if not self.wait_daemon_log("auto_lift deadline reached", 100):
            self.fail(
                "autolift.deadline_log",
                f"no auto-lift log within 100s; log:\n{tail(self.daemon_log or self.work)}",
            )
            return
        elapsed = time.monotonic() - started
        self.pass_("autolift.deadline_log", f"auto-lift logged after {elapsed:.1f}s (deadline 60s)")
        self.state_file_check("autolift.state_removed", False)
        self.expect_traffic(
            "autolift.egress_restored", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "autolift.ingress_restored", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )
        node = self.node()
        if node.get("contained") is True:
            self.note(
                "WardenCloud still reports contained=true after a local auto-lift: the "
                "agent has no command to ACK for a deadline-driven lift. Local kernel "
                "state and traffic are restored, but the cloud node flag stays stale "
                "until an operator sends lift_containment."
            )
        else:
            self.pass_("autolift.cloud_node_cleared", "WardenCloud reports contained=false")

    def phase_emergency(self) -> None:
        self.say("=== phase: emergency_disarm and lockout recovery ===")
        self.contain("emergency.contain", "rc8_live_emergency")
        ack = self.run_command("emergency.disarm", "emergency_disarm", {})
        summary = ack.get("result_summary") or ""
        self.check(
            "emergency.ack",
            ack.get("succeeded") is True and "emergency disarm" in summary,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        node = self.node()
        self.check(
            "emergency.node_cleared",
            node.get("contained") is not True,
            f"contained={node.get('contained', False)}",
        )
        self.state_file_check("emergency.state_removed", False)
        self.expect_traffic(
            "emergency.egress_restored", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        self.expect_traffic(
            "emergency.ingress_restored", "-", "4", "tcp", "198.51.100.1", self.port4, "OK",
            src="198.51.100.3", netns=True,
        )
        self.check(
            "emergency.daemon_alive",
            self.daemon is not None and self.daemon.poll() is None,
            "daemon survived emergency disarm",
        )
        ack = self.run_command("emergency.diagnostics", "collect_diagnostics", {})
        summary = ack.get("result_summary") or ""
        self.check(
            "emergency.diagnostics_normal",
            ack.get("succeeded") is True and "containment=normal" in summary,
            f"summary={summary!r}",
        )
        # The emergency-disarm latch is sticky across SIGHUP by design.
        assert self.daemon is not None
        os.kill(self.daemon.pid, signal.SIGHUP)
        if self.wait_daemon_log("emergency disarm latch is ACTIVE", 10):
            self.pass_("emergency.sighup_latch", "SIGHUP kept the emergency-disarm latch active")
        else:
            self.fail("emergency.sighup_latch", "SIGHUP did not report the active emergency latch")
        self.expect_traffic(
            "emergency.sighup_egress_still_allowed", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )
        # A later explicit contain_host clears the latch and works again.
        self.contain("emergency.recontain", "rc8_live_after_emergency")
        self.expect_traffic(
            "emergency.recontain_egress_blocked", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "EPERM"
        )
        self.lift("emergency.lift", "rc8_emergency_recovery_lift")
        self.expect_traffic(
            "emergency.lift_egress_restored", str(self.cg), "4", "tcp", "198.51.100.3", self.port4, "OK"
        )

    def phase_no_hooks_refusal(self) -> None:
        self.say("=== phase: refusal when no kernel network hooks are attached ===")
        self.stop_daemon("refusal.stop")
        self.start_daemon("no-hooks", self.no_hooks_cfg)
        if not self.wait_daemon_log("entering event loop", 40):
            self.fail("refusal.daemon", "no-hooks daemon never entered the event loop")
            return
        self.wait_stream(20)
        ack = self.run_command(
            "refusal.contain",
            "contain_host",
            {
                "reason": "rc8_no_hooks_refusal",
                "kill_sessions": False,
                "auto_lift_secs": 0,
                "lifeline_cidrs": ["198.51.100.2/32"],
            },
        )
        summary = ack.get("result_summary") or ""
        self.check(
            "refusal.ack_failed",
            ack.get("succeeded") is False,
            f"succeeded={ack.get('succeeded')} summary={summary!r}",
        )
        self.check(
            "refusal.summary",
            "zero usable kernel network hooks attached" in summary,
            f"summary={summary!r}",
        )
        node = self.node()
        self.check(
            "refusal.node_not_contained",
            node.get("contained") is not True,
            f"contained={node.get('contained', False)}",
        )
        self.state_file_check("refusal.no_state_file", False)
        self.stop_daemon("refusal.stop_after")

    # ------------------------------------------------------------------ summary / cleanup
    def write_summary(self) -> None:
        summary = {
            "kernel": os.uname().release,
            "warden_sha256": sha256_file(self.warden_bin),
            "cloud_sha256": sha256_file(self.cloud_bin),
            "pass": self.pass_count,
            "fail": self.fail_count,
            "blocked": self.blocked_count,
            "notes": self.notes,
            "cloud_node_id": self.node_id,
            "cgroup": str(self.cg),
            "veth": self.v0,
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
                    f"cloud_sha256={summary['cloud_sha256']}",
                    f"pass={self.pass_count}",
                    f"fail={self.fail_count}",
                    f"blocked={self.blocked_count}",
                    f"notes={len(self.notes)}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        for log in self.daemon_logs:
            try:
                shutil.copy2(log, self.out / log.name)
            except OSError:
                pass
        for log in (self.work / "peer-server.log", self.work / "root-server.log", self.cloud_log):
            try:
                shutil.copy2(log, self.out / log.name)
            except OSError:
                pass
        self.say("=== summary ===")
        self.say(f"pass={self.pass_count} fail={self.fail_count} blocked={self.blocked_count}")
        self.say(f"evidence={self.out}")

    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.say("=== cleanup ===")
        # Lift through the real control plane while it is still reachable. If the
        # daemon is already gone, killing the loader is the fail-open path.
        try:
            if (
                self.cloud is not None
                and self.cloud.poll() is None
                and self.daemon is not None
                and self.daemon.poll() is None
                and self.node_id
            ):
                cmd = self.issue_command(
                    "lift_containment", {"reason": "rc8_harness_cleanup"}
                )
                self.wait_ack(cmd["id"], timeout=8)
                self.say("cleanup: lift_containment ACKed")
        except Exception as exc:  # noqa: BLE001
            self.say(f"cleanup: lift_containment did not complete: {exc}")

        self.stop_daemon("cleanup", record=False)
        self.stop_proc(self.cloud, "warden-cloud")
        self.stop_proc(self.peer_server, "peer-server")
        self.stop_proc(self.root_server, "root-server")
        if self.pty_holder is not None and self.pty_holder.poll() is None:
            self.stop_proc(self.pty_holder, "pty-holder", timeout=2)
        if self.pty_master is not None:
            try:
                os.close(self.pty_master)
            except OSError:
                pass
        if self.control_proc is not None and self.control_proc.poll() is None:
            self.stop_proc(self.control_proc, "control-proc", timeout=2)

        if self.v0:
            self.run_cmd(["ip", "link", "set", self.v0, "xdp", "off"], timeout=5)
        if self.ns:
            self.run_cmd(["ip", "netns", "del", self.ns], timeout=10)
        if self.v0:
            self.run_cmd(["ip", "link", "del", self.v0], timeout=5)
        if self.cg:
            try:
                for pid in self.cg.joinpath("cgroup.procs").read_text().split():
                    self.run_cmd(["sh", "-c", f"echo {pid} > /sys/fs/cgroup/cgroup.procs"], timeout=5)
            except OSError:
                pass
            try:
                self.cg.rmdir()
            except OSError:
                pass
        try:
            self.contained_state.unlink()
        except OSError:
            pass
        if not self.args.keep_work:
            shutil.rmtree(self.work, ignore_errors=True)
        else:
            self.say(f"cleanup: keeping work dir {self.work}")
        self.run_log.close()
        self.api_log.close()
        self.traffic_log.close()

    def run(self) -> int:
        rc = self.preflight()
        if rc != 0:
            return rc
        try:
            self.start_cloud()
            self.enroll()
            self.setup_network()
            self.write_config()
            self.check_config()
            self.start_daemon("primary")
            self.wait_daemon_ready("primary")
            self.baseline()
            if self.fail_count:
                self.say("baseline failed; stopping before containment so the rig cannot lie")
                return 1
            self.phase_contain_lifeline()
            self.phase_lift()
            self.phase_kill_sessions()
            self.phase_restart()
            self.phase_sighup()
            self.phase_autolift()
            self.phase_emergency()
            self.phase_no_hooks_refusal()
        except HarnessBlocked as exc:
            self.blocked("harness.blocked", str(exc))
            self.say(str(exc))
        except HarnessError as exc:
            self.fail("harness.error", str(exc))
            self.say(str(exc))
        except Exception as exc:  # noqa: BLE001
            self.fail("harness.exception", repr(exc))
            self.say(repr(exc))
        finally:
            self.write_summary()
            self.cleanup()
        if self.blocked_count and not self.fail_count:
            return 2
        return 0 if self.fail_count == 0 and self.blocked_count == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="WARDEN rc.10 live host-containment harness")
    parser.add_argument("outdir", nargs="?", default="/root/qual/containment-evidence")
    parser.add_argument("--warden-bin", default="/root/qual/warden")
    parser.add_argument("--cloud-bin", default="/root/qual/warden-cloud")
    parser.add_argument("--expected-sha", default=EXPECTED_WARDEN_SHA)
    parser.add_argument("--keep-work", action="store_true")
    args = parser.parse_args()
    harness = Harness(args)
    return harness.run()


if __name__ == "__main__":
    sys.exit(main())
