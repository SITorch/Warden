#!/usr/bin/env python3
"""Phase 3 deep remote-action driver for the rc.10 qualification campaign.

Runs against the rc.10 artifact and the rebuilt WardenCloud binary in a
disposable Debian 13 VM. Evidence class: QUALIFICATION.

Uses the default v2-only signature policy for both the real local warden-cloud
binary and the local HTTPS signed-command fixture (no require_sig_v2 override).
Exercises live bad-signature, expired, payload-tamper and durable-replay
boundaries without modifying the artifact.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

LABEL = "QUALIFICATION — rc.10 default-config (v2 signature)"
TERMINAL_STATUSES = {"ACKED", "FAILED", "EXPIRED", "CANCELED", "CANCELLED"}
CGROUP_ROOT = Path("/sys/fs/cgroup")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rfc3339(unix: int) -> str:
    return dt.datetime.fromtimestamp(unix, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tail(path: Path | None, lines: int = 40) -> str:
    if not path:
        return ""
    try:
        return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def proc_start_time(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        after = raw[rparen + 2 :].split()
        return int(after[19])
    except (OSError, ValueError, IndexError):
        return None


def proc_alive(pid: int) -> bool:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen < 0:
            return False
        state = raw[rparen + 2 :].split()[0]
        return state not in ("Z", "X", "x")
    except (OSError, IndexError):
        return False


def proc_state(pid: int) -> str | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        return raw[rparen + 2 :].split()[0]
    except (OSError, IndexError):
        return None

def proc_cgroup_path(pid: int) -> str | None:
    """Return the unified cgroup v2 path (e.g. /warden_p3_work_123) for pid."""
    try:
        raw = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in raw.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
            return parts[2].strip()
    return None



class Phase3:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.warden_bin = Path(args.warden_bin).resolve()
        self.cloud_bin = Path(args.cloud_bin).resolve()
        self.expected_sha = args.expected_sha
        self.out = Path(args.outdir).resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        os.chmod(self.out, 0o700)
        self.run_log = (self.out / "run.log").open("a", encoding="utf-8")

        self.work = Path(tempfile.mkdtemp(prefix="warden-phase3-", dir="/root"))
        os.chmod(self.work, 0o700)
        self.state_dir = self.work / "state"
        self.state_dir.mkdir(mode=0o700)
        self.cloud_data = self.work / "cloud-data"
        self.cloud_data.mkdir(mode=0o700)

        self.ca_crt = self.work / "ca.crt"
        self.ca_key = self.work / "ca.key"
        self.server_crt = self.work / "server.crt"
        self.server_key = self.work / "server.key"
        self.client_crt = self.work / "agent.crt"
        self.client_key = self.work / "agent.key"
        self.cfg = self.work / "warden.toml"
        self.fixture_cfg = self.work / "warden-fixture.toml"

        self.cloud_port: int | None = None
        self.base_url: str | None = None
        self.admin_token = f"wca_rc9_phase3_{os.getpid()}_admin"
        self.node_id: str | None = None
        self.api_key: str | None = None
        self.signing_secret: str | None = None
        self.tenant_id = "default"

        self.cloud: subprocess.Popen | None = None
        self.daemon: subprocess.Popen | None = None
        self.daemon_log: Path | None = None
        self.fixture_server: subprocess.Popen | None = None
        self.fixture_daemon: subprocess.Popen | None = None
        self.fixture_log: Path | None = None
        self.procs: list[tuple[str, subprocess.Popen]] = []
        self.cgroups: list[Path] = []

        self.self_cg: Path | None = None
        self.work_cg: Path | None = None
        self.prot_cg: Path | None = None
        self.app_cg: Path | None = None
        self.protected_exe: Path | None = None
        self.protected_proc: subprocess.Popen | None = None
        self.control_proc: subprocess.Popen | None = None
        self.workload_proc: subprocess.Popen | None = None

        self.results: list[dict] = []
        self.notes: list[str] = []
        self._closed = False

    # ------------------------------------------------------------------ logging / records
    def say(self, text: str = "") -> None:
        print(text, flush=True)
        if not self.run_log.closed:
            self.run_log.write(text + "\n")
            self.run_log.flush()

    def write_json(self, name: str, obj: object) -> None:
        (self.out / name).write_text(
            json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def check(self, name: str, ok: bool, detail: str) -> dict:
        return {"name": name, "ok": bool(ok), "detail": detail}

    def finish_case(
        self,
        name: str,
        category: str,
        action: str,
        payload: dict,
        expected: str,
        checks: list[dict],
        *,
        issue_status: int | None = None,
        issue_body: str = "",
        command_id: str | None = None,
        ack: dict | None = None,
        notes: str = "",
        force_verdict: str | None = None,
    ) -> dict:
        if force_verdict:
            verdict = force_verdict
        else:
            verdict = "PASS" if all(c["ok"] for c in checks) else "FAIL"
        rec = {
            "name": name,
            "category": category,
            "action": action,
            "payload": payload,
            "expected": expected,
            "issue": {"http_status": issue_status, "body": issue_body},
            "command_id": command_id,
            "ack": ack,
            "checks": checks,
            "verdict": verdict,
            "notes": notes,
        }
        self.results.append(rec)
        self.say(f"PHASE3 {verdict} | {name} | " + "; ".join(
            f"{c['name']}={'ok' if c['ok'] else 'FAIL'}({c['detail']})" for c in checks
        ))
        return rec

    # ------------------------------------------------------------------ generic process / http
    def run_cmd(
        self,
        cmd: list[str],
        timeout: float = 30.0,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd,
            cwd=str(cwd or self.work),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )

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
        self.procs.append((log.name, proc))
        return proc

    def stop_proc(self, proc: subprocess.Popen | None, name: str, timeout: float = 8.0) -> None:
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

    def wait_until(self, fn, timeout: float, interval: float = 0.1):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                v = fn()
                if v:
                    return v
                last = v
            except Exception as exc:  # noqa: BLE001
                last = exc
            time.sleep(interval)
        return last if last not in (None, False) else None

    def ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=str(self.ca_crt))
        return ctx

    def api_raw(self, method: str, path: str, body: str | None = None) -> tuple[int, str]:
        url = f"{self.base_url}{path}"
        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.admin_token}")
        req.add_header("Content-Type", "application/json")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.ssl_context())
        )
        try:
            with opener.open(req, timeout=15) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")

    def api_json(self, method: str, path: str, body: str | None = None) -> dict:
        status, text = self.api_raw(method, path, body)
        if not (200 <= status < 300):
            raise RuntimeError(f"{method} {path} -> HTTP {status}: {text}")
        return json.loads(text)

    # ------------------------------------------------------------------ setup
    def preflight(self) -> int:
        self.say(f"=== preflight | {LABEL} ===")
        self.say(f"timestamp={now_utc()} hostname={socket.gethostname()} kernel={os.uname().release}")
        if os.geteuid() != 0:
            self.say("BLOCKED: phase3 driver must run as root")
            return 2
        for label, p in [("warden", self.warden_bin), ("warden-cloud", self.cloud_bin)]:
            if not p.is_file() or not os.access(p, os.X_OK):
                self.say(f"BLOCKED: {label} missing or not executable: {p}")
                return 2
        wsha = sha256_file(self.warden_bin)
        csha = sha256_file(self.cloud_bin)
        self.say(f"warden_sha256={wsha}")
        self.say(f"cloud_sha256={csha}")
        if self.expected_sha and wsha != self.expected_sha:
            self.say(f"BLOCKED: warden sha {wsha} != expected {self.expected_sha}")
            return 2
        ver = self.run_cmd([str(self.warden_bin), "--version"], timeout=15)
        self.say(f"warden_version={ver.stdout.strip()} rc={ver.returncode}")
        if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
            self.say("BLOCKED: cgroup v2 unified hierarchy unavailable")
            return 2
        for tool in ("openssl", "python3", "unshare", "mount"):
            if shutil.which(tool) is None:
                self.say(f"BLOCKED: missing tool {tool}")
                return 2
        self.write_json(
            "ARTIFACT.json",
            {
                "label": LABEL,
                "timestamp": now_utc(),
                "hostname": socket.gethostname(),
                "kernel": os.uname().release,
                "warden_sha256": wsha,
                "warden_version": ver.stdout.strip(),
                "cloud_sha256": csha,
            },
        )
        return 0

    def make_certs(self) -> None:
        ca_cnf = self.work / "ca.cnf"
        ca_cnf.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
            "[dn]\nCN=Warden Phase3 Test CA\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
            encoding="utf-8",
        )
        srv_cnf = self.work / "server.cnf"
        srv_cnf.write_text(
            "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n",
            encoding="utf-8",
        )
        ext = self.work / "server.ext"
        ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        csr = self.work / "server.csr"
        serial = self.work / "ca.srl"
        for cmd in [
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-keyout", str(self.ca_key), "-out", str(self.ca_crt), "-config", str(ca_cnf),
            ],
            [
                "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(self.server_key), "-out", str(csr), "-config", str(srv_cnf),
            ],
            [
                "openssl", "x509", "-req", "-in", str(csr), "-CA", str(self.ca_crt),
                "-CAkey", str(self.ca_key), "-CAcreateserial", "-CAserial", str(serial),
                "-days", "2", "-out", str(self.server_crt), "-extfile", str(ext),
            ],
        ]:
            cp = self.run_cmd(cmd)
            if cp.returncode != 0:
                raise RuntimeError(f"openssl failed: {cp.stderr}")
        os.chmod(self.ca_key, 0o600)
        os.chmod(self.server_key, 0o600)
        os.chmod(self.ca_crt, 0o644)
        os.chmod(self.server_crt, 0o644)

    def start_cloud(self) -> None:
        self.say("=== start WardenCloud ===")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            self.cloud_port = s.getsockname()[1]
        self.base_url = f"https://127.0.0.1:{self.cloud_port}"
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
        self.cloud = self.spawn([str(self.cloud_bin)], self.work / "warden-cloud.log", env=env)
        def healthy() -> bool:
            try:
                return self.api_raw("GET", "/healthz")[0] == 200
            except Exception:
                return False
        if not self.wait_until(healthy, 12, 0.2):
            raise RuntimeError(f"WardenCloud did not become healthy: {tail(self.work / 'warden-cloud.log')}")
        self.say(f"WardenCloud healthy on {self.base_url}")

    def enroll(self) -> None:
        self.say("=== enroll ===")
        site = self.api_json("POST", "/api/v1/sites", '{"name":"dc-phase3","region":"eu-central-1"}')
        cluster = self.api_json(
            "POST",
            "/api/v1/clusters",
            json.dumps({"site_id": site["id"], "name": "prod-phase3", "environment": "production"}),
        )
        tok = self.api_json(
            "POST",
            "/api/v1/enroll/tokens",
            json.dumps({"site_id": site["id"], "cluster_id": cluster["id"], "max_uses": 2}),
        )
        enroll = self.api_json(
            "POST",
            "/api/v1/enroll",
            json.dumps(
                {
                    "enrollment_token": tok["token"],
                    "hostname": "phase3-live-01",
                    "kernel_version": os.uname().release,
                    "agent_version": "0.1.0-rc.10",
                    "hb_interval_secs": 15,
                }
            ),
        )
        self.node_id = enroll["node"]["id"]
        self.api_key = enroll["api_key"]
        self.signing_secret = enroll["signing_secret"]
        self.tenant_id = enroll.get("tenant_id") or enroll.get("node", {}).get("tenant_id") or "default"
        self.client_crt.write_text(enroll["client_cert_pem"], encoding="utf-8")
        self.client_key.write_text(enroll["client_key_pem"], encoding="utf-8")
        os.chmod(self.client_crt, 0o644)
        os.chmod(self.client_key, 0o600)
        self.say(f"enrolled node={self.node_id} tenant={self.tenant_id}")

    def setup_local_targets(self) -> None:
        self.say("=== local targets / cgroups ===")
        pid = os.getpid()
        for name, attr in [
            ("warden_p3_self", "self_cg"),
            ("warden_p3_work", "work_cg"),
            ("warden_p3_prot", "prot_cg"),
            ("warden_p3_app", "app_cg"),
        ]:
            p = CGROUP_ROOT / f"{name}_{pid}"
            p.mkdir(exist_ok=True)
            self.cgroups.append(p)
            setattr(self, attr, p)
        self.self_cg = self.self_cg / "sub"  # type: ignore[operator]
        self.self_cg.mkdir(exist_ok=True)
        self.cgroups.append(self.self_cg)

        self.protected_exe = self.work / "protected_target"
        shutil.copy2("/usr/bin/sleep", self.protected_exe)
        os.chmod(self.protected_exe, 0o755)
        self.protected_proc = self.spawn(
            [str(self.protected_exe), "300"], self.work / "protected_proc.log"
        )
        self.control_proc = self.spawn(["sleep", "300"], self.work / "control_proc.log")

        self.guarded_file = self.work / "guarded.key"
        self.guarded_file.write_text("phase3-guarded-secret-material\n", encoding="utf-8")
        os.chmod(self.guarded_file, 0o644)

        # Prepare the config now that protected_exe and cgroups exist.
        text = f'''schema_version = 1
mode = "observe"

[runtime]
ring_size_kib = 4096
enrich_cache_ms = 100

[protect]
protect_self = true

[[protect.targets]]
exe = "{self.protected_exe}"
uid = 0

[enforce]
arm = false

[[enforce.guarded_files]]
path = "{self.guarded_file}"
authorized_uid = 65534
deny = ["read", "write"]
allow_root = false

[egress]
enabled = true
arm = false
cgroup_path = "{self.app_cg}"

[[egress.deny]]
address = "203.0.113.9"
port = 9
protocol = "tcp"

[xdp]
enabled = false
mode = "disabled"

[bridge]
url = "{self.base_url}/api/v1/ingest/findings"
api_key = "{self.api_key}"
signing_secret = "{self.signing_secret}"
host = "phase3-live-01"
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
posture_enabled = true
'''
        self.cfg.write_text(text, encoding="utf-8")
        os.chmod(self.cfg, 0o600)
        redacted = re.sub(r'(?m)^(api_key|signing_secret) = ".*"$', r'\1 = "<redacted>"', text)
        (self.out / "warden.toml.redacted").write_text(redacted, encoding="utf-8")
        (self.out / "warden.toml.paths").write_text(
            "\n".join(
                [
                    f"cgroup_self={self.self_cg}",
                    f"cgroup_work={self.work_cg}",
                    f"cgroup_prot={self.prot_cg}",
                    f"cgroup_app={self.app_cg}",
                    f"protected_exe={self.protected_exe}",
                    f"guarded_file={self.guarded_file}",
                    f"work={self.work}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

    def check_config(self, cfg: Path, tag: str) -> bool:
        cp = self.run_cmd([str(self.warden_bin), "--check", "--config", str(cfg)], timeout=30)
        (self.out / f"config-check-{tag}.out").write_text(cp.stdout + cp.stderr, encoding="utf-8")
        ok = cp.returncode == 0
        self.say(f"config check ({tag}) rc={cp.returncode}")
        if not ok:
            self.say((cp.stdout + cp.stderr)[-2000:])
        return ok

    def start_daemon(self) -> None:
        self.daemon_log = self.work / "warden-phase3.log"
        self.daemon = self.spawn(
            [str(self.warden_bin), "--debug", "--config", str(self.cfg)], self.daemon_log
        )
        # Move daemon into nested self cgroup for ancestor/self freeze refusals.
        assert self.self_cg is not None
        (self.self_cg / "cgroup.procs").write_text(str(self.daemon.pid), encoding="utf-8")
        cg_line = Path(f"/proc/{self.daemon.pid}/cgroup").read_text(encoding="utf-8").strip()
        self.say(f"started warden pid={self.daemon.pid} log={self.daemon_log} cgroup={cg_line}")
        def ready() -> bool:
            if self.daemon and self.daemon.poll() is not None:
                raise RuntimeError(f"daemon exited early rc={self.daemon.returncode}")
            t = self.daemon_text()
            return "hooks 4/4 attached" in t and "entering event loop" in t
        if not self.wait_until(ready, 40, 0.2):
            raise RuntimeError(f"daemon not ready: {tail(self.daemon_log, 80)}")
        # Stream connected on WardenCloud
        def streamed():
            n = self.api_json("GET", f"/api/v1/nodes/{self.node_id}")
            return n if n.get("stream_connected") else None
        if not self.wait_until(streamed, 20, 0.2):
            raise RuntimeError(f"stream never connected: {self.api_json('GET', f'/api/v1/nodes/{self.node_id}')}")
        self.say("daemon ready; stream_connected=true")

    def daemon_text(self) -> str:
        if not self.daemon_log:
            return ""
        try:
            return self.daemon_log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    # ------------------------------------------------------------------ command helpers
    def issue_raw(self, action: str, payload: dict, ttl_secs: int = 300) -> tuple[int, str, dict | None]:
        status, text = self.api_raw(
            "POST",
            f"/api/v1/nodes/{self.node_id}/commands",
            json.dumps({"action": action, "payload": payload, "ttl_secs": ttl_secs}),
        )
        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            body = None
        return status, text, body

    def wait_ack(self, cmd_id: str, timeout: float = 15.0) -> dict | None:
        def settled():
            data = self.api_json("GET", f"/api/v1/nodes/{self.node_id}/commands")
            for item in data.get("commands", []):
                if item.get("id") == cmd_id and item.get("status") in TERMINAL_STATUSES:
                    out = dict(item)
                    out["succeeded"] = item.get("status") == "ACKED"
                    return out
            return None
        value = self.wait_until(settled, timeout, 0.15)
        return value if isinstance(value, dict) else None

    def log_has_command(self, cmd_id: str) -> bool:
        return f"executed remote command {cmd_id}" in self.daemon_text()

    def issue_and_ack(self, action: str, payload: dict, ttl_secs: int = 300) -> tuple[int, str, dict | None, dict | None]:
        status, text, body = self.issue_raw(action, payload, ttl_secs)
        cmd_id = body.get("id") if isinstance(body, dict) else None
        ack = self.wait_ack(cmd_id) if cmd_id else None
        return status, text, body, ack

    # ------------------------------------------------------------------ case groups
    def kill_cases(self) -> None:
        self.say("=== kill_process cases ===")
        # positive SIGTERM
        p = self.spawn(["sleep", "300"], self.work / "kill_term.log")
        st = proc_start_time(p.pid)
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": p.pid, "start_time": st, "signal": "SIGTERM"}
        )
        gone = self.wait_until(lambda: not proc_alive(p.pid), 3, 0.05)
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.positive.sigterm", "positive", "kill_process",
            {"pid": p.pid, "start_time": st, "signal": "SIGTERM"},
            "command ACKED and target process terminates",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("summary", bool(ack and "killed" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("process_gone", bool(gone), f"alive={proc_alive(p.pid)}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )
        p.wait(timeout=1)

        # positive SIGKILL
        p = self.spawn(["sleep", "300"], self.work / "kill_kill.log")
        st = proc_start_time(p.pid)
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": p.pid, "start_time": st, "signal": "SIGKILL"}
        )
        gone = self.wait_until(lambda: not proc_alive(p.pid), 3, 0.05)
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.positive.sigkill", "positive", "kill_process",
            {"pid": p.pid, "start_time": st, "signal": "SIGKILL"},
            "command ACKED and target process terminates",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("summary", bool(ack and "killed" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("process_gone", bool(gone), f"alive={proc_alive(p.pid)}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )
        p.wait(timeout=1)

        # positive SIGSTOP
        p = self.spawn(["sleep", "300"], self.work / "kill_stop.log")
        st = proc_start_time(p.pid)
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": p.pid, "start_time": st, "signal": "SIGSTOP"}
        )
        stopped = self.wait_until(lambda: proc_state(p.pid) in ("T", "t"), 3, 0.05)
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.positive.sigstop", "positive", "kill_process",
            {"pid": p.pid, "start_time": st, "signal": "SIGSTOP"},
            "command ACKED and target process is stopped (state T), not killed",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("summary", bool(ack and "frozen" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("process_stopped", bool(stopped), f"state={proc_state(p.pid)}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )
        try:
            os.kill(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait(timeout=2)

        # refusal pid <= 1 (control-plane)
        status, text, body = self.issue_raw("kill_process", {"pid": 1, "signal": "SIGKILL"})
        alive = proc_alive(1)
        self.finish_case(
            "kill.refusal.pid1", "refusal", "kill_process", {"pid": 1, "signal": "SIGKILL"},
            "control-plane rejects pid<=1 (HTTP 400), init unaffected",
            [
                self.check("http_400", status == 400, f"http={status} body={text[:200]}"),
                self.check("no_command", body is None or not body.get("id"), f"body={text[:200]}"),
                self.check("pid1_alive", alive, f"alive={alive}"),
            ],
            issue_status=status, issue_body=text[:800],
        )

        # refusal daemon self (agent failed ACK)
        assert self.daemon is not None
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": self.daemon.pid, "start_time": proc_start_time(self.daemon.pid), "signal": "SIGKILL"}
        )
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.refusal.self", "refusal", "kill_process",
            {"pid": self.daemon.pid, "signal": "SIGKILL"},
            "agent refuses daemon self with FAILED ACK; daemon survives",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and "refused pid" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_alive", self.daemon.poll() is None, f"poll={self.daemon.poll()}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # refusal kernel thread pid 2
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": 2, "signal": "SIGKILL"}
        )
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.refusal.kthread", "refusal", "kill_process", {"pid": 2, "signal": "SIGKILL"},
            "agent refuses kernel thread pid with FAILED ACK",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and "kernel thread" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # refusal unsupported signal (control-plane)
        status, text, body = self.issue_raw("kill_process", {"pid": os.getpid(), "signal": "SIGFOO"})
        self.finish_case(
            "kill.refusal.signal", "refusal", "kill_process",
            {"pid": os.getpid(), "signal": "SIGFOO"},
            "control-plane rejects unsupported signal (HTTP 400)",
            [
                self.check("http_400", status == 400, f"http={status} body={text[:200]}"),
                self.check("no_command", body is None or not body.get("id"), f"body={text[:200]}"),
            ],
            issue_status=status, issue_body=text[:800],
        )

        # refusal stale start_time
        p = self.spawn(["sleep", "300"], self.work / "kill_stale.log")
        st = proc_start_time(p.pid)
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": p.pid, "start_time": (st or 0) + 12345, "signal": "SIGTERM"}
        )
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.refusal.stale_start", "refusal", "kill_process",
            {"pid": p.pid, "start_time": (st or 0) + 12345, "signal": "SIGTERM"},
            "agent refuses mismatched start_time with FAILED ACK; process survives",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("process_alive", proc_alive(p.pid), f"alive={proc_alive(p.pid)}"),
                self.check("summary_nonempty", bool(ack and (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )
        self.stop_proc(p, "stale-kill-target", timeout=2)

        # refusal missing PID
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": 4194303, "signal": "SIGTERM"}
        )
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.refusal.missing_pid", "refusal", "kill_process",
            {"pid": 4194303, "signal": "SIGTERM"},
            "agent refuses missing pid with FAILED ACK",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and any(w in (ack.get("result_summary") or "")
                                                                 for w in ("not running", "already exited", "refused"))),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # refusal protected target
        assert self.protected_proc is not None
        pst = proc_start_time(self.protected_proc.pid)
        status, text, body, ack = self.issue_and_ack(
            "kill_process", {"pid": self.protected_proc.pid, "start_time": pst, "signal": "SIGKILL"}
        )
        cid = body.get("id") if body else None
        self.finish_case(
            "kill.refusal.protected", "refusal", "kill_process",
            {"pid": self.protected_proc.pid, "start_time": pst, "signal": "SIGKILL"},
            "agent refuses protected target with FAILED ACK; protected target survives",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("protected_alive", proc_alive(self.protected_proc.pid),
                           f"alive={proc_alive(self.protected_proc.pid)}"),
                self.check("summary_refusal", bool(ack and any(w in (ack.get("result_summary") or "").lower()
                                                               for w in ("protect", "refus"))),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

    def freeze_cases(self) -> None:
        self.say("=== freeze_cgroup / thaw_cgroup cases ===")
        assert self.work_cg is not None
        counter = self.work / "work_counter.log"
        counter.write_text("", encoding="utf-8")
        workload_py = self.work / "workload.py"
        workload_py.write_text(
            "import sys, time\n"
            "p = sys.argv[1]\n"
            "i = 0\n"
            "with open(p, 'a', buffering=1) as f:\n"
            "    while True:\n"
            "        i += 1\n"
            "        f.write(f'{i}\\n')\n"
            "        time.sleep(0.03)\n",
            encoding="utf-8",
        )
        self.workload_proc = self.spawn(
            [sys.executable, str(workload_py), str(counter)], self.work / "workload.log"
        )
        (self.work_cg / "cgroup.procs").write_text(str(self.workload_proc.pid), encoding="utf-8")
        moved = self.wait_until(
            lambda: proc_cgroup_path(self.workload_proc.pid) == f"/{self.work_cg.name}",
            3, 0.05,
        )
        self.say(f"workload pid={self.workload_proc.pid} moved={bool(moved)}")
        time.sleep(0.3)

        def count_lines() -> int:
            try:
                return counter.read_text(encoding="utf-8").count("\n")
            except OSError:
                return 0

        def freeze_val() -> str:
            try:
                return (self.work_cg / "cgroup.freeze").read_text(encoding="utf-8").strip()
            except OSError:
                return "?"

        # positive freeze
        status, text, body, ack = self.issue_and_ack(
            "freeze_cgroup", {"cgroup": self.work_cg.name}
        )
        cid = body.get("id") if body else None
        fv1 = freeze_val()
        time.sleep(0.25)
        c1 = count_lines()
        time.sleep(0.5)
        c2 = count_lines()
        self.finish_case(
            "freeze.positive.freeze", "positive", "freeze_cgroup", {"cgroup": self.work_cg.name},
            "ACKED; cgroup.freeze=1; workload counter stalls",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("freeze_readback", fv1 == "1", f"cgroup.freeze={fv1}"),
                self.check("summary", bool(ack and "cgroup.freeze=1" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("counter_stalled", c1 == c2 and c2 > 0, f"c1={c1} c2={c2}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # positive thaw
        status, text, body, ack = self.issue_and_ack(
            "thaw_cgroup", {"cgroup": self.work_cg.name}
        )
        cid = body.get("id") if body else None
        fv0 = freeze_val()
        time.sleep(0.6)
        c3 = count_lines()
        self.finish_case(
            "freeze.positive.thaw", "positive", "thaw_cgroup", {"cgroup": self.work_cg.name},
            "ACKED; cgroup.freeze=0; workload counter resumes",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("freeze_readback", fv0 == "0", f"cgroup.freeze={fv0}"),
                self.check("summary", bool(ack and "cgroup.freeze=0" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("counter_resumed", c3 > c2, f"c2={c2} c3={c3}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # refusal init.scope
        status, text, body, ack = self.issue_and_ack("freeze_cgroup", {"cgroup": "init.scope"})
        cid = body.get("id") if body else None
        self.finish_case(
            "freeze.refusal.init_scope", "refusal", "freeze_cgroup", {"cgroup": "init.scope"},
            "agent refuses init.scope with FAILED ACK",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and "init.scope" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # refusal root/empty/traversal (control-plane)
        for name, cg in [("root", "/"), ("empty", ""), ("traversal", "../etc")]:
            status, text, body = self.issue_raw("freeze_cgroup", {"cgroup": cg})
            self.finish_case(
                f"freeze.refusal.{name}", "refusal", "freeze_cgroup", {"cgroup": cg},
                "control-plane rejects invalid cgroup path (HTTP 400)",
                [
                    self.check("http_400", status == 400, f"http={status} body={text[:160]}"),
                    self.check("no_command", body is None or not body.get("id"), f"body={text[:160]}"),
                ],
                issue_status=status, issue_body=text[:600],
            )

        # refusal warden self and ancestor
        assert self.self_cg is not None
        ancestor = self.self_cg.parent
        for name, cg in [("ancestor", ancestor.name), ("self", str(self.self_cg.relative_to(CGROUP_ROOT)))]:
            status, text, body, ack = self.issue_and_ack("freeze_cgroup", {"cgroup": cg})
            cid = body.get("id") if body else None
            self.finish_case(
                f"freeze.refusal.warden_{name}", "refusal", "freeze_cgroup", {"cgroup": cg},
                "agent refuses Warden self/ancestor cgroup with FAILED ACK",
                [
                    self.check("issue", status == 201, f"http={status}"),
                    self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                    self.check("summary_refusal", bool(ack and "warden" in (ack.get("result_summary") or "").lower()),
                               f"summary={ack.get('result_summary') if ack else None}"),
                    self.check("daemon_alive", self.daemon is not None and self.daemon.poll() is None,
                               f"poll={self.daemon.poll() if self.daemon else None}"),
                    self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
                ],
                issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

        # refusal nonexistent cgroup
        missing = f"warden_p3_missing_{os.getpid()}"
        status, text, body, ack = self.issue_and_ack("freeze_cgroup", {"cgroup": missing})
        cid = body.get("id") if body else None
        self.finish_case(
            "freeze.refusal.nonexistent", "refusal", "freeze_cgroup", {"cgroup": missing},
            "agent refuses nonexistent cgroup with FAILED ACK",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and "not found" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # refusal cgroup containing protected pid
        assert self.prot_cg is not None and self.protected_proc is not None
        (self.prot_cg / "cgroup.procs").write_text(str(self.protected_proc.pid), encoding="utf-8")
        moved_prot = self.wait_until(
            lambda: proc_cgroup_path(self.protected_proc.pid) == f"/{self.prot_cg.name}",
            3, 0.05,
        )
        time.sleep(0.1)
        status, text, body, ack = self.issue_and_ack("freeze_cgroup", {"cgroup": self.prot_cg.name})
        cid = body.get("id") if body else None
        prot_freeze = (self.prot_cg / "cgroup.freeze").read_text(encoding="utf-8").strip()
        self.finish_case(
            "freeze.refusal.protected_pid", "refusal", "freeze_cgroup", {"cgroup": self.prot_cg.name},
            "agent refuses cgroup containing protected pid; cgroup not frozen",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and "protected" in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("cgroup_unfrozen", prot_freeze == "0", f"cgroup.freeze={prot_freeze}"),
                self.check("protected_alive", proc_alive(self.protected_proc.pid),
                           f"alive={proc_alive(self.protected_proc.pid)}"),
                self.check("protected_moved", bool(moved_prot), f"moved={bool(moved_prot)}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # Symlink-component refusal needs a symlink under the effective cgroup
        # root, which cgroupfs cannot store. It is executed live in
        # fixture_cases() against a tmpfs-backed /sys/fs/cgroup fixture inside
        # a private mount namespace; see
        # evidence/rc10-qualification-campaign/AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md.

    def quarantine_cases(self) -> None:
        self.say("=== quarantine_file cases ===")
        qdir = self.state_dir / "quarantine"
        # positive
        p = self.work / "to_quarantine.bin"
        content = b"PHASE3_QUARANTINE_PAYLOAD_0123456789\n" * 3
        p.write_bytes(content)
        os.chmod(p, 0o644)
        st = p.stat()
        expected_sha = hashlib.sha256(content).hexdigest()
        status, text, body, ack = self.issue_and_ack("quarantine_file", {"path": str(p)})
        cid = body.get("id") if body else None
        original_gone = not p.exists()
        qpays = sorted(qdir.glob("*.bin")) if qdir.exists() else []
        qmetas = sorted(qdir.glob("*.meta.json")) if qdir.exists() else []
        payload_ok = False
        meta_ok = False
        meta_detail = ""
        if qpays and qmetas:
            pay = qpays[-1]
            meta = qmetas[-1]
            pst = pay.stat()
            payload_ok = (
                stat.S_IMODE(pst.st_mode) == 0
                and stat.S_IMODE(pst.st_mode) == 0o000
                and pay.read_bytes() == content
            )
            try:
                m = json.loads(meta.read_text(encoding="utf-8"))
                meta_ok = (
                    m.get("original_path") == str(p)
                    and m.get("sha256") == expected_sha
                    and m.get("size_bytes") == len(content)
                    and m.get("mode") == st.st_mode
                    and m.get("uid") == st.st_uid
                    and m.get("gid") == st.st_gid
                    and isinstance(m.get("quarantined_at_unix"), int)
                )
                meta_detail = json.dumps(m, sort_keys=True)
            except Exception as exc:  # noqa: BLE001
                meta_detail = f"meta parse error: {exc}"
        qdir_mode = stat.S_IMODE(qdir.stat().st_mode) if qdir.exists() else None
        self.finish_case(
            "quarantine.positive", "positive", "quarantine_file", {"path": str(p)},
            "ACKED; original removed; 0000 payload; metadata matches size/sha/mode/uid/gid/path",
            [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("original_removed", original_gone, f"exists={p.exists()}"),
                self.check("payload_found", bool(qpays and qmetas), f"bin={len(qpays)} meta={len(qmetas)}"),
                self.check("payload_mode_content", payload_ok, f"mode={oct(stat.S_IMODE(qpays[-1].stat().st_mode)) if qpays else None}"),
                self.check("metadata_matches", meta_ok, meta_detail),
                self.check("quarantine_dir_mode", qdir_mode == 0o700, f"mode={oct(qdir_mode) if qdir_mode is not None else None}"),
                self.check("summary", bool(ack and expected_sha in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ],
            issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
        )

        # helper for control-plane rejections
        def cp_refusal(name: str, path_req: str, body_key_path: str | None = None) -> None:
            payload = {"path": path_req}
            status, text, body = self.issue_raw("quarantine_file", payload)
            self.finish_case(
                name, "refusal", "quarantine_file", payload,
                "control-plane rejects path (HTTP 400)",
                [
                    self.check("http_400", status == 400, f"http={status} body={text[:160]}"),
                    self.check("no_command", body is None or not body.get("id"), f"body={text[:160]}"),
                ],
                issue_status=status, issue_body=text[:600],
            )

        cp_refusal("quarantine.refusal.relative", "relative/path.bin")
        cp_refusal("quarantine.refusal.traversal", f"{self.work}/../etc/passwd")

        # helper for agent ACK-failed refusals
        def ack_refusal(name: str, path_req: str, setup_fn, verify_fn, expected_substr: str = "") -> None:
            setup_fn()
            before_q = set(qdir.glob("*")) if qdir.exists() else set()
            status, text, body, ack = self.issue_and_ack("quarantine_file", {"path": path_req})
            cid = body.get("id") if body else None
            after_q = set(qdir.glob("*")) if qdir.exists() else set()
            checks = [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack_failed", bool(ack and ack["status"] == "FAILED"), f"ack={ack}"),
                self.check("summary_refusal", bool(ack and expected_substr in (ack.get("result_summary") or "")),
                           f"summary={ack.get('result_summary') if ack else None}"),
                self.check("quarantine_unchanged", before_q == after_q, f"before={len(before_q)} after={len(after_q)}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ]
            ok, det = verify_fn()
            checks.append(self.check("collateral_state", ok, det))
            self.finish_case(
                name, "refusal", "quarantine_file", {"path": path_req},
                f"agent refuses {name.split('.')[-1]} with FAILED ACK and no mutation",
                checks, issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

        passwd_stat = os.stat("/etc/passwd")
        passwd_before = (passwd_stat.st_ino, passwd_stat.st_size)
        ack_refusal(
            "quarantine.refusal.protected_prefix", "/etc/passwd",
            lambda: None,
            lambda: (
                (lambda st: (st.st_ino, st.st_size) == passwd_before)(os.stat("/etc/passwd")),
                "protected OS prefix accepted by control plane, refused by agent; /etc/passwd inode/size unchanged",
            ),
            "protected OS/warden path",
        )

        # '.' component (accepted by cloud validator, refused by agent)
        dotdir = self.work / "qdot"
        dotdir.mkdir(exist_ok=True)
        dotfile = dotdir / "keep.txt"
        dotfile.write_text("keep-dot", encoding="utf-8")
        ack_refusal(
            "quarantine.refusal.dot_component", f"{dotdir}/./keep.txt",
            lambda: None,
            lambda: (dotfile.exists() and dotfile.read_text() == "keep-dot", f"exists={dotfile.exists()}"),
            "traversal",
        )

        # duplicate slash
        dupfile = self.work / "qdup.txt"
        dupfile.write_text("keep-dup", encoding="utf-8")
        ack_refusal(
            "quarantine.refusal.duplicate_slash", f"{self.work}//qdup.txt",
            lambda: None,
            lambda: (dupfile.exists() and dupfile.read_text() == "keep-dup", f"exists={dupfile.exists()}"),
            "duplicate slash",
        )

        # leaf symlink
        target_file = self.work / "symlink_target.txt"
        target_file.write_text("keep-symlink-target", encoding="utf-8")
        leaf_link = self.work / "leaf_link.txt"
        if leaf_link.exists() or leaf_link.is_symlink():
            leaf_link.unlink()
        leaf_link.symlink_to(target_file)
        ack_refusal(
            "quarantine.refusal.leaf_symlink", str(leaf_link),
            lambda: None,
            lambda: (leaf_link.is_symlink() and target_file.exists()
                     and target_file.read_text() == "keep-symlink-target",
                     f"link={leaf_link.is_symlink()} target={target_file.exists()}"),
            "",
        )

        # parent symlink
        real_parent = self.work / "symlink_parent"
        real_parent.mkdir(exist_ok=True)
        parent_file = real_parent / "keep.txt"
        parent_file.write_text("keep-parent", encoding="utf-8")
        parent_link = self.work / "parent_link"
        if parent_link.exists() or parent_link.is_symlink():
            parent_link.unlink()
        parent_link.symlink_to(real_parent)
        ack_refusal(
            "quarantine.refusal.parent_symlink", str(parent_link / "keep.txt"),
            lambda: None,
            lambda: (parent_file.exists() and parent_file.read_text() == "keep-parent",
                     f"exists={parent_file.exists()}"),
            "",
        )

        # directory target
        dir_target = self.work / "qdir_target"
        dir_target.mkdir(exist_ok=True)
        (dir_target / "inside.txt").write_text("inside", encoding="utf-8")
        ack_refusal(
            "quarantine.refusal.directory", str(dir_target),
            lambda: None,
            lambda: (dir_target.is_dir() and (dir_target / "inside.txt").exists(),
                     f"is_dir={dir_target.is_dir()}"),
            "non-regular",
        )

        # missing file
        missing_path = self.work / "does_not_exist.bin"
        ack_refusal(
            "quarantine.refusal.missing", str(missing_path),
            lambda: None,
            lambda: (not missing_path.exists(), f"exists={missing_path.exists()}"),
            "",
        )

        # already inside quarantine
        assert qdir.exists()
        inside = qdir / "already_inside_probe.bin"
        inside.write_bytes(b"inside-quarantine")
        ack_refusal(
            "quarantine.refusal.inside_quarantine", str(inside),
            lambda: None,
            lambda: (inside.exists() and inside.read_bytes() == b"inside-quarantine", f"exists={inside.exists()}"),
            "inside quarantine",
        )
        inside.unlink(missing_ok=True)

        # oversized (>64 MiB sparse)
        big = self.work / "oversized.bin"
        with big.open("wb") as f:
            f.truncate(64 * 1024 * 1024 + 1)
        big_size = big.stat().st_size
        ack_refusal(
            "quarantine.refusal.oversized", str(big),
            lambda: None,
            lambda: (big.exists() and big.stat().st_size == big_size, f"size={big.stat().st_size if big.exists() else None}"),
            "64 MiB",
        )
        big.unlink(missing_ok=True)

    def forensics_cases(self) -> None:
        self.say("=== fetch_forensics cases ===")
        focus = self.spawn(["sleep", "300"], self.work / "focus.log")
        try:
            status, text, body, ack = self.issue_and_ack(
                "fetch_forensics", {"pid": focus.pid, "include_sockets": False}
            )
            cid = body.get("id") if body else None
            summary = (ack or {}).get("result_summary") or ""
            parsed = None
            parse_err = ""
            try:
                parsed = json.loads(summary)
            except Exception as exc:  # noqa: BLE001
                parse_err = str(exc)
            procs = parsed.get("processes", []) if isinstance(parsed, dict) else []
            focus_first = bool(procs) and procs[0].get("pid") == focus.pid
            self.finish_case(
                "forensics.positive.nosockets", "positive", "fetch_forensics",
                {"pid": focus.pid, "include_sockets": False},
                "ACKED; valid JSON snapshot <=3800 bytes with focus PID first and no sockets",
                [
                    self.check("issue", status == 201, f"http={status}"),
                    self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                    self.check("json_valid", parsed is not None, f"parse_err={parse_err}"),
                    self.check("bounded", 0 < len(summary.encode("utf-8")) <= 3800,
                               f"bytes={len(summary.encode('utf-8'))}"),
                    self.check("keys", isinstance(parsed, dict) and all(
                        k in parsed for k in ("posture", "containment", "process_count", "processes", "listening_sockets")
                    ), f"keys={list(parsed.keys()) if isinstance(parsed, dict) else None}"),
                    self.check("focus_first", focus_first,
                               f"first={procs[0].get('pid') if procs else None} focus={focus.pid}"),
                    self.check("no_sockets", isinstance(parsed, dict) and parsed.get("listening_sockets") == [],
                               f"sockets={parsed.get('listening_sockets') if isinstance(parsed, dict) else None}"),
                    self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
                ],
                issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

            status, text, body, ack = self.issue_and_ack(
                "fetch_forensics", {"pid": focus.pid, "include_sockets": True}
            )
            cid = body.get("id") if body else None
            summary = (ack or {}).get("result_summary") or ""
            parsed = None
            try:
                parsed = json.loads(summary)
            except Exception:
                pass
            self.finish_case(
                "forensics.positive.sockets", "positive", "fetch_forensics",
                {"pid": focus.pid, "include_sockets": True},
                "ACKED; valid JSON snapshot <=3800 bytes with listening_sockets list",
                [
                    self.check("issue", status == 201, f"http={status}"),
                    self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                    self.check("json_valid", parsed is not None, ""),
                    self.check("bounded", 0 < len(summary.encode("utf-8")) <= 3800,
                               f"bytes={len(summary.encode('utf-8'))}"),
                    self.check("sockets_list", isinstance(parsed, dict) and isinstance(parsed.get("listening_sockets"), list),
                               f"type={type(parsed.get('listening_sockets')).__name__ if isinstance(parsed, dict) else None}"),
                    self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
                ],
                issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

            # nonexistent focus pid: should not crash or become unbounded
            status, text, body, ack = self.issue_and_ack(
                "fetch_forensics", {"pid": 4194303, "include_sockets": False}
            )
            cid = body.get("id") if body else None
            summary = (ack or {}).get("result_summary") or ""
            try:
                parsed = json.loads(summary)
            except Exception:
                parsed = None
            self.finish_case(
                "forensics.boundary.nonexistent_pid", "boundary", "fetch_forensics",
                {"pid": 4194303, "include_sockets": False},
                "does not crash; returns bounded valid JSON snapshot",
                [
                    self.check("issue", status == 201, f"http={status}"),
                    self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                    self.check("json_valid", parsed is not None, ""),
                    self.check("bounded", 0 < len(summary.encode("utf-8")) <= 3800,
                               f"bytes={len(summary.encode('utf-8'))}"),
                    self.check("daemon_alive", self.daemon is not None and self.daemon.poll() is None,
                               f"poll={self.daemon.poll() if self.daemon else None}"),
                    self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
                ],
                issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

            for name, payload in [
                ("out_of_range", {"pid": 99999999}),
                ("malformed_type", {"pid": "abc"}),
            ]:
                status, text, body = self.issue_raw("fetch_forensics", payload)
                self.finish_case(
                    f"forensics.refusal.{name}", "refusal", "fetch_forensics", payload,
                    "control-plane rejects malformed/out-of-range pid (HTTP 400)",
                    [
                        self.check("http_400", status == 400, f"http={status} body={text[:160]}"),
                        self.check("no_command", body is None or not body.get("id"), f"body={text[:160]}"),
                    ],
                    issue_status=status, issue_body=text[:600],
                )
        finally:
            self.stop_proc(focus, "focus-sleep", timeout=2)

    def posture_cases(self) -> None:
        self.say("=== set_posture / scan_posture cases ===")
        # helper to read posture via fetch_forensics
        def current_posture(tag: str) -> tuple[str | None, dict | None]:
            status, text, body, ack = self.issue_and_ack(
                "fetch_forensics", {"include_sockets": False}
            )
            summary = (ack or {}).get("result_summary") or ""
            try:
                parsed = json.loads(summary)
                return parsed.get("posture"), ack
            except Exception:
                return None, ack

        p0, ack0 = current_posture("initial")
        self.finish_case(
            "posture.state.initial_observe", "positive", "fetch_forensics", {"include_sockets": False},
            "initial daemon posture is Observe",
            [
                self.check("ack", bool(ack0 and ack0["status"] == "ACKED"), f"ack={ack0}"),
                self.check("posture_observe", p0 == "Observe", f"posture={p0}"),
            ],
            command_id=(ack0 or {}).get("id"), ack=ack0,
        )

        # invalid profile control-plane rejection
        status, text, body = self.issue_raw("set_posture", {"profile": "bogus"})
        p_after, _ = current_posture("after-invalid")
        self.finish_case(
            "posture.refusal.invalid_profile", "refusal", "set_posture", {"profile": "bogus"},
            "control-plane rejects unknown profile; posture unchanged",
            [
                self.check("http_400", status == 400, f"http={status} body={text[:160]}"),
                self.check("no_command", body is None or not body.get("id"), f"body={text[:160]}"),
                self.check("posture_unchanged", p_after == "Observe", f"posture={p_after}"),
            ],
            issue_status=status, issue_body=text[:600],
        )

        # helper for valid transitions
        def valid_transition(name: str, profile: str, expect_mode: str, expect_summary_parts: list[str]) -> None:
            status, text, body, ack = self.issue_and_ack("set_posture", {"profile": profile})
            cid = body.get("id") if body else None
            p_now, _ = current_posture(f"after-{profile}")
            summary = (ack or {}).get("result_summary") or ""
            checks = [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("summary_profile", bool(ack and f"posture={profile}" in summary), f"summary={summary}"),
                self.check("summary_gates", bool(ack and all(part in summary for part in expect_summary_parts)),
                           f"expected={expect_summary_parts} summary={summary}"),
                self.check("state_reflected", p_now == expect_mode, f"forensics_posture={p_now}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
            ]
            # no notes field in summary
            checks.append(self.check("no_notes", bool(ack and "notes=[" not in summary), f"summary={summary}"))
            self.finish_case(
                name, "positive", "set_posture", {"profile": profile},
                f"ACKED; mode reflected as {expect_mode} in subsequent fetch_forensics",
                checks, issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

        valid_transition(
            "posture.positive.balanced", "balanced", "Enforce",
            ["mode=Enforce", "lsm_arm=true", "egress_arm=true", "pkt_arm=false"],
        )
        valid_transition(
            "posture.positive.lockdown", "lockdown", "Enforce",
            ["mode=Enforce", "lsm_arm=true", "egress_arm=true", "pkt_arm=true"],
        )
        valid_transition(
            "posture.positive.observe", "observe", "Observe",
            ["mode=Observe", "lsm_arm=false", "egress_arm=false", "pkt_arm=false"],
        )

        # scan_posture true/false
        for flag in (True, False):
            name = "posture.positive.scan_full" if flag else "posture.positive.scan_delta"
            status, text, body, ack = self.issue_and_ack(
                "scan_posture", {"full_inventory": flag}
            )
            cid = body.get("id") if body else None
            summary = (ack or {}).get("result_summary") or ""
            log = self.daemon_text()
            triggered = f"triggered posture & inventory scan (full={'true' if flag else 'false'})"
            checks = [
                self.check("issue", status == 201, f"http={status}"),
                self.check("ack", bool(ack and ack["status"] == "ACKED"), f"ack={ack}"),
                self.check("summary", bool(ack and triggered in summary), f"summary={summary}"),
                self.check("daemon_log", bool(cid and self.log_has_command(cid)), f"id={cid}"),
                self.check("posture_worker_enabled", "posture" in log or bool(ack), "posture_enabled=true in config"),
            ]
            if flag:
                # wait briefly for summary endpoint to show at least the node entry if upload happened
                time.sleep(0.5)
                try:
                    summ = self.api_json("GET", "/api/v1/posture/summary")
                    checks.append(self.check("cloud_reachable", isinstance(summ, dict), f"summary={str(summ)[:160]}"))
                    (self.out / "posture-summary.json").write_text(
                        json.dumps(summ, indent=2, sort_keys=True), encoding="utf-8"
                    )
                except Exception as exc:  # noqa: BLE001
                    checks.append(self.check("cloud_reachable", False, str(exc)))
            self.finish_case(
                name, "positive", "scan_posture", {"full_inventory": flag},
                "ACKED; posture worker triggered with requested full flag",
                checks, issue_status=status, issue_body=text[:800], command_id=cid, ack=ack,
            )

    # ------------------------------------------------------------------ fixture mode
    def fixture_setup(self) -> tuple[Path, Path, Path, str, str]:
        """Generate Ed25519 fixture key + fixture TLS server and daemon config."""
        key_path = self.work / "fixture_ed25519.pem"
        cp = self.run_cmd(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_path)])
        if cp.returncode != 0:
            raise RuntimeError(f"fixture ed25519 keygen failed: {cp.stderr}")
        os.chmod(key_path, 0o600)
        # DER output is binary, so capture bytes directly (never decode as UTF-8).
        dem = subprocess.run(
            ["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
        )
        if dem.returncode != 0:
            raise RuntimeError(
                f"fixture pubkey failed: {dem.stderr.decode('utf-8', 'replace')}"
            )
        der = dem.stdout
        if len(der) < 32:
            raise RuntimeError("fixture ed25519 DER too short")
        pubhex = der[-32:].hex()
        self.say(f"fixture ed25519 pubhex={pubhex}")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        fixture_dir = self.work / "fixture"
        fixture_dir.mkdir(mode=0o700, exist_ok=True)
        commands_json = fixture_dir / "commands.json"
        commands_json.write_text("[]\n", encoding="utf-8")
        acks_jsonl = fixture_dir / "acks.jsonl"
        acks_jsonl.write_text("", encoding="utf-8")

        server_py = fixture_dir / "fixture_server.py"
        server_py.write_text(
            r'''#!/usr/bin/env python3
import http.server, json, os, ssl, sys, time
port = int(sys.argv[1]); cert = sys.argv[2]; key = sys.argv[3]
cmd_path = sys.argv[4]; ack_path = sys.argv[5]; pubhex = sys.argv[6]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        pass
    def _send(self, code, obj):
        body = json.dumps(obj).encode() if not isinstance(obj, bytes) else obj
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def finish(self):
        # rustls requires a clean TLS close_notify; SSLSocket.close() alone can
        # drop the connection abruptly, so unwrap after flushing the response.
        try:
            self.wfile.flush()
        except Exception:
            pass
        try:
            self.connection.unwrap()
        except Exception:
            pass
        for stream in (getattr(self, "wfile", None), getattr(self, "rfile", None)):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        try:
            self.connection.close()
        except Exception:
            pass
    def do_GET(self):
        if self.path == "/api/v1/policies/public-key":
            self._send(200, {"public_key": pubhex, "key_id": "fixture-v2"})
        elif self.path == "/api/v1/agent/commands":
            try:
                with open(cmd_path, "r", encoding="utf-8") as f:
                    cmds = json.load(f)
            except Exception:
                cmds = []
            self._send(200, {"commands": cmds})
        elif self.path == "/healthz":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n else b""
        if self.path.startswith("/api/v1/agent/commands/") and self.path.endswith("/ack"):
            rec = {"ts": time.time(), "path": self.path, "body": raw.decode("utf-8", "replace")}
            with open(ack_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
            self._send(200, {"ok": True})
        elif self.path == "/api/v1/ingest/findings":
            self._send(200, {"accepted": 0, "rejected": 0})
        else:
            self._send(404, {"error": "not found"})
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
''',
            encoding="utf-8",
        )
        self.fixture_server = self.spawn(
            [sys.executable, str(server_py), str(port), str(self.server_crt), str(self.server_key),
             str(commands_json), str(acks_jsonl), pubhex],
            fixture_dir / "fixture-server.log",
        )
        # Wait for fixture server readiness over TLS.
        ctx = ssl.create_default_context(cafile=str(self.ca_crt))
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
        )
        def up() -> bool:
            try:
                with opener.open(f"https://127.0.0.1:{port}/healthz", timeout=2) as r:
                    return r.status == 200
            except Exception:
                return False
        if not self.wait_until(up, 8, 0.1):
            raise RuntimeError(f"fixture server not ready: {tail(fixture_dir / 'fixture-server.log')}")
        self.say(f"fixture server ready on 127.0.0.1:{port}")

        fixture_state = fixture_dir / "state"
        fixture_state.mkdir(mode=0o700, exist_ok=True)
        fixture_cfg = fixture_dir / "warden-fixture.toml"
        fixture_cfg.write_text(
            f'''schema_version = 1
mode = "observe"

[runtime]
ring_size_kib = 4096
enrich_cache_ms = 100

[protect]
protect_self = true

[egress]
enabled = false
arm = false

[xdp]
enabled = false
mode = "disabled"

[bridge]
url = "https://127.0.0.1:{port}/api/v1/ingest/findings"
api_key = "fixture-api-key"
host = "fixture-host"
spool_path = "{fixture_state / 'bridge_spool.jsonl'}"
tls_ca_file = "{self.ca_crt}"
tls_cert_file = "{self.client_crt}"
tls_key_file = "{self.client_key}"
tls_sni = "localhost"

[cloud_control]
enabled = true
poll_interval_secs = 5
node_id = "fixture-node-1"
tenant_id = "default"
replay_state_path = "{fixture_state / 'replay_ledger.txt'}"
apply_signed_bundles = false
apply_signed_shuns = false
allow_remote_commands = true
stream_enabled = false
posture_enabled = false
pinned_public_key_hex = "{pubhex}"
''',
            encoding="utf-8",
        )
        os.chmod(fixture_cfg, 0o600)
        return key_path, commands_json, acks_jsonl, pubhex, str(port)

    def sign_v2(self, key_path: Path, cmd_id: str, node_id: str, action: str, payload: dict,
                exp_unix: int, signature_override: str | None = None) -> dict:
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        psha = hashlib.sha256(payload_bytes).hexdigest()
        fields = [
            cmd_id.encode("utf-8"),
            node_id.encode("utf-8"),
            b"default",
            action.encode("utf-8"),
            psha.lower().encode("utf-8"),
            str(exp_unix).encode("utf-8"),
        ]
        domain = b"warden-cmd-v2"
        msg = bytearray()
        for part in [domain] + fields:
            msg.extend(len(part).to_bytes(8, "big"))
            msg.extend(part)
        mf = self.work / "fixture" / "msg.bin"
        sf = self.work / "fixture" / "sig.bin"
        mf.write_bytes(bytes(msg))
        cp = self.run_cmd(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_path), "-rawin",
             "-in", str(mf), "-out", str(sf)]
        )
        if cp.returncode != 0:
            raise RuntimeError(f"fixture sign failed: {cp.stderr}")
        sig = sf.read_bytes().hex()
        if signature_override is not None:
            sig = signature_override
        return {
            "id": cmd_id,
            "node_id": node_id,
            "tenant_id": "default",
            "action": action,
            "payload": payload,
            "payload_sha256": psha,
            "sig_version": "v2",
            "signature_ed25519": sig,
            "expires_at": rfc3339(exp_unix),
        }

    def fixture_daemon_start(self, fixture_cfg: Path, tag: str) -> tuple[subprocess.Popen, Path, str]:
        log = self.work / f"warden-fixture-{tag}.log"
        proc = self.spawn(
            [str(self.warden_bin), "--debug", "--config", str(fixture_cfg)], log
        )
        def ready() -> bool:
            if proc.poll() is not None:
                raise RuntimeError(f"fixture daemon exited early rc={proc.returncode}: {tail(log, 60)}")
            t = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
            return "cloud_control: polling WardenCloud" in t and "entering event loop" in t
        if not self.wait_until(ready, 30, 0.2):
            raise RuntimeError(f"fixture daemon not ready: {tail(log, 60)}")
        return proc, log, log.read_text(encoding="utf-8", errors="replace")

    def fixture_cases(self) -> None:
        self.say("=== signed-envelope fixture boundary cases ===")
        # main daemon/cloud already stopped before this function.
        key_path, commands_json, acks_jsonl, pubhex, port = self.fixture_setup()
        fixture_dir = self.work / "fixture"
        self.say(f"fixture config ready (port {port})")
        fixture_cfg = fixture_dir / "warden-fixture.toml"
        if not self.check_config(fixture_cfg, "fixture"):
            self.finish_case(
                "fixture.config_check", "boundary", "fixture", {},
                "fixture config validates", [self.check("config_check", False, "see config-check-fixture.out")],
                force_verdict="BLOCKED",
            )
            return

        # --- 1. valid command executes once and ACKs; replay does not re-execute ---
        replay_file = self.work / "fixture_replay.bin"
        replay_file.write_bytes(b"REPLAY_FIRST_CONTENT")
        cid = "fixture-replay-0001"
        exp = int(time.time()) + 300
        cmd = self.sign_v2(key_path, cid, "fixture-node-1", "quarantine_file", {"path": str(replay_file)}, exp)
        commands_json.write_text(json.dumps([cmd]) + "\n", encoding="utf-8")
        proc, log, _ = self.fixture_daemon_start(fixture_cfg, "run1")
        def ack_count(want_id: str) -> int:
            try:
                lines = acks_jsonl.read_text(encoding="utf-8").splitlines()
            except OSError:
                return 0
            n = 0
            for ln in lines:
                try:
                    rec = json.loads(ln)
                    if f"/{want_id}/ack" in rec.get("path", ""):
                        n += 1
                except Exception:
                    pass
            return n
        first_done = self.wait_until(lambda: not replay_file.exists() and ack_count(cid) >= 1, 20, 0.1)
        t1 = log.read_text(encoding="utf-8", errors="replace")
        self.finish_case(
            "fixture.envelope.valid_first_delivery", "boundary", "quarantine_file",
            {"path": str(replay_file), "fixture_command_id": cid},
            "valid v2-signed fixture command executes once and ACKs",
            [
                self.check("executed", bool(first_done), f"exists={replay_file.exists()} acks={ack_count(cid)}"),
                self.check("ack_recorded", ack_count(cid) == 1, f"acks={ack_count(cid)}"),
                self.check("daemon_log_executed", f"executed remote command {cid}" in t1, "daemon log line"),
            ],
            issue_status=200, issue_body="fixture served command", command_id=cid,
            ack={"status": "ACKED", "source": "fixture acks.jsonl", "count": ack_count(cid)},
        )

        # recreate file at same path; daemon still polling same command -> replay skip
        replay_file.write_bytes(b"REPLAY_SECOND_CONTENT_MUST_SURVIVE")
        replay_seen = self.wait_until(
            lambda: f"skipping replayed command_id {cid}" in log.read_text(encoding="utf-8", errors="replace"),
            14, 0.1,
        )
        time.sleep(1.2)
        t1b = log.read_text(encoding="utf-8", errors="replace")
        self.finish_case(
            "fixture.envelope.replay_same_process", "boundary", "quarantine_file",
            {"path": str(replay_file), "fixture_command_id": cid},
            "replayed command id is skipped; recreated file survives; no second ACK",
            [
                self.check("replay_logged", bool(replay_seen), "skipping replayed command_id"),
                self.check("file_survived", replay_file.exists() and replay_file.read_bytes() == b"REPLAY_SECOND_CONTENT_MUST_SURVIVE",
                           f"exists={replay_file.exists()}"),
                self.check("single_ack", ack_count(cid) == 1, f"acks={ack_count(cid)}"),
                self.check("no_second_execution", t1b.count(f"executed remote command {cid}") == 1,
                           f"exec_count={t1b.count(f'executed remote command {cid}')}"),
            ],
            command_id=cid, ack={"status": "SKIPPED_REPLAY", "acks": ack_count(cid)},
        )
        self.stop_proc(proc, "fixture-daemon-run1", timeout=6)
        t1c = log.read_text(encoding="utf-8", errors="replace")

        # restart daemon with same state/replay ledger; same command must still be skipped
        proc2, log2, _ = self.fixture_daemon_start(fixture_cfg, "run2")
        replay_restart = self.wait_until(
            lambda: f"skipping replayed command_id {cid}" in log2.read_text(encoding="utf-8", errors="replace"),
            14, 0.1,
        )
        time.sleep(0.8)
        self.finish_case(
            "fixture.envelope.replay_after_restart", "boundary", "quarantine_file",
            {"path": str(replay_file), "fixture_command_id": cid},
            "durable replay ledger survives daemon restart; command not executed again",
            [
                self.check("replay_logged", bool(replay_restart), "skipping replayed command_id after restart"),
                self.check("file_survived", replay_file.exists() and replay_file.read_bytes() == b"REPLAY_SECOND_CONTENT_MUST_SURVIVE",
                           f"exists={replay_file.exists()}"),
                self.check("single_ack_total", ack_count(cid) == 1, f"acks={ack_count(cid)}"),
            ],
            command_id=cid, ack={"status": "SKIPPED_REPLAY", "acks": ack_count(cid)},
        )

        # --- 2. bad signature envelope ---
        bad_file = self.work / "fixture_badsig.bin"
        bad_file.write_bytes(b"BAD_SIG_MUST_SURVIVE")
        bad_id = "fixture-badsig-0002"
        cmd_good = self.sign_v2(key_path, bad_id, "fixture-node-1", "quarantine_file", {"path": str(bad_file)}, exp)
        sig = cmd_good["signature_ed25519"]
        flipped = ("0" if sig[0] != "0" else "1") + sig[1:]
        cmd_bad = dict(cmd_good)
        cmd_bad["signature_ed25519"] = flipped
        commands_json.write_text(json.dumps([cmd_bad]) + "\n", encoding="utf-8")
        bad_logged = self.wait_until(
            lambda: f"REJECTED command {bad_id} (invalid Ed25519 signature)" in log2.read_text(encoding="utf-8", errors="replace"),
            14, 0.1,
        )
        time.sleep(0.5)
        self.finish_case(
            "fixture.envelope.bad_signature", "boundary", "quarantine_file",
            {"path": str(bad_file), "fixture_command_id": bad_id},
            "known-bad Ed25519 signature rejected; file untouched; no ACK",
            [
                self.check("rejected_logged", bool(bad_logged), "REJECTED ... invalid Ed25519 signature"),
                self.check("file_survives", bad_file.exists() and bad_file.read_bytes() == b"BAD_SIG_MUST_SURVIVE",
                           f"exists={bad_file.exists()}"),
                self.check("no_ack", ack_count(bad_id) == 0, f"acks={ack_count(bad_id)}"),
            ],
            command_id=bad_id, ack={"status": "REJECTED", "acks": ack_count(bad_id)},
        )

        # --- 3. payload SHA mismatch ---
        tamper_file = self.work / "fixture_tamper.bin"
        tamper_file.write_bytes(b"PAYLOAD_TAMPER_MUST_SURVIVE")
        tamper_id = "fixture-tamper-0003"
        cmd_orig = self.sign_v2(key_path, tamper_id, "fixture-node-1", "quarantine_file",
                                {"path": str(bad_file)}, exp)
        cmd_tamper = dict(cmd_orig)
        cmd_tamper["payload"] = {"path": str(tamper_file)}
        commands_json.write_text(json.dumps([cmd_tamper]) + "\n", encoding="utf-8")
        tamper_logged = self.wait_until(
            lambda: f"REJECTED command {tamper_id} (payload SHA-256 mismatch)" in log2.read_text(encoding="utf-8", errors="replace"),
            14, 0.1,
        )
        time.sleep(0.4)
        self.finish_case(
            "fixture.envelope.payload_tamper", "boundary", "quarantine_file",
            {"path": str(tamper_file), "fixture_command_id": tamper_id},
            "payload/hash mismatch rejected before execution; file untouched",
            [
                self.check("rejected_logged", bool(tamper_logged), "REJECTED ... payload SHA-256 mismatch"),
                self.check("file_survives", tamper_file.exists() and tamper_file.read_bytes() == b"PAYLOAD_TAMPER_MUST_SURVIVE",
                           f"exists={tamper_file.exists()}"),
                self.check("no_ack", ack_count(tamper_id) == 0, f"acks={ack_count(tamper_id)}"),
            ],
            command_id=tamper_id, ack={"status": "REJECTED", "acks": ack_count(tamper_id)},
        )

        # --- 4. expired command ---
        exp_file = self.work / "fixture_expired.bin"
        exp_file.write_bytes(b"EXPIRED_MUST_SURVIVE")
        exp_id = "fixture-expired-0004"
        past_exp = int(time.time()) - 60
        cmd_expired = self.sign_v2(key_path, exp_id, "fixture-node-1", "quarantine_file",
                                   {"path": str(exp_file)}, past_exp)
        commands_json.write_text(json.dumps([cmd_expired]) + "\n", encoding="utf-8")
        exp_logged = self.wait_until(
            lambda: f"ignoring expired command {exp_id}" in log2.read_text(encoding="utf-8", errors="replace"),
            14, 0.1,
        )
        time.sleep(0.4)
        self.finish_case(
            "fixture.envelope.expired", "boundary", "quarantine_file",
            {"path": str(exp_file), "fixture_command_id": exp_id},
            "expired signed command ignored; file untouched; no ACK",
            [
                self.check("expired_logged", bool(exp_logged), "ignoring expired command"),
                self.check("file_survives", exp_file.exists() and exp_file.read_bytes() == b"EXPIRED_MUST_SURVIVE",
                           f"exists={exp_file.exists()}"),
                self.check("no_ack", ack_count(exp_id) == 0, f"acks={ack_count(exp_id)}"),
            ],
            command_id=exp_id, ack={"status": "IGNORED_EXPIRED", "acks": ack_count(exp_id)},
        )

        commands_json.write_text("[]\n", encoding="utf-8")
        self.stop_proc(proc2, "fixture-daemon-run2", timeout=6)

        # --- 5. freeze_cgroup symlink-component refusal (mount-ns fixture) ---
        # AMENDMENT 5: real cgroupfs cannot store symlinks, so run a dedicated
        # fixture daemon in a private mount namespace with tmpfs mounted over
        # /sys/fs/cgroup and a symlink component created there. The daemon
        # still resolves its cgroup root from /proc/self/mountinfo (the cgroup2
        # mount point is /sys/fs/cgroup); descriptor-anchored O_NOFOLLOW
        # traversal must refuse the symlink before writing any control file.
        self.say("=== freeze_cgroup symlink-component refusal (mount-ns fixture) ===")
        link_name = f"warden_p3_symlink_{os.getpid()}"
        ns_launcher = self.work / "fixture" / "symlink-ns-launcher.sh"
        ns_log = self.work / "warden-fixture-symlink-ns.log"
        ns_launcher.write_text(
            "#!/bin/sh\nset -eu\n"
            "mount -t tmpfs tmpfs /sys/fs/cgroup\n"
            f"ln -s /tmp /sys/fs/cgroup/{link_name}\n"
            f'exec "{self.warden_bin}" --debug --config "{fixture_cfg}"\n',
            encoding="utf-8",
        )
        os.chmod(ns_launcher, 0o700)
        ns_proc = self.spawn(
            ["unshare", "-m", "--propagation", "private", "/bin/sh", str(ns_launcher)],
            ns_log,
        )

        def ns_is_ready() -> bool:
            if ns_proc.poll() is not None:
                raise RuntimeError(
                    f"symlink fixture daemon exited rc={ns_proc.returncode}: {tail(ns_log, 40)}"
                )
            t = ns_log.read_text(encoding="utf-8", errors="replace") if ns_log.exists() else ""
            return "cloud_control: polling WardenCloud" in t and "entering event loop" in t

        ns_ready = False
        try:
            ns_ready = bool(self.wait_until(ns_is_ready, 30, 0.2))
        except Exception as exc:  # noqa: BLE001
            self.say(f"symlink fixture daemon error: {exc}")
        ns_link = Path(f"/proc/{ns_proc.pid}/root/sys/fs/cgroup/{link_name}")
        host_link = CGROUP_ROOT / link_name
        ns_view_ok = (
            ns_proc.poll() is None
            and ns_link.is_symlink()
            and os.readlink(ns_link) == "/tmp"
        )
        host_ok = (
            not host_link.exists()
            and not host_link.is_symlink()
            and (CGROUP_ROOT / "cgroup.controllers").is_file()
        )
        sym_id = "fixture-symlink-0005"
        exp_sym = int(time.time()) + 300
        cmd_sym = self.sign_v2(
            key_path, sym_id, "fixture-node-1", "freeze_cgroup", {"cgroup": link_name}, exp_sym
        )
        commands_json.write_text(json.dumps([cmd_sym]) + "\n", encoding="utf-8")

        def sym_ack() -> dict | None:
            try:
                lines = acks_jsonl.read_text(encoding="utf-8").splitlines()
            except OSError:
                return None
            found = None
            for ln in lines:
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                if f"/{sym_id}/ack" in rec.get("path", ""):
                    try:
                        found = json.loads(rec.get("body") or "{}")
                    except Exception:
                        found = {"raw": rec.get("body")}
            return found

        sym_ack_val = self.wait_until(sym_ack, 20, 0.1)
        if not isinstance(sym_ack_val, dict):
            sym_ack_val = None
        time.sleep(0.3)
        ns_text = ns_log.read_text(encoding="utf-8", errors="replace") if ns_log.exists() else ""
        sym_summary = (sym_ack_val or {}).get("summary") or ""
        self.finish_case(
            "freeze.refusal.symlink_component", "refusal", "freeze_cgroup",
            {"cgroup": link_name, "fixture_command_id": sym_id},
            "cgroup path containing a symlink component is refused with FAILED ACK",
            [
                self.check("daemon_ready", ns_ready, "fixture daemon entered event loop in private mount namespace"),
                self.check("namespace_symlink_fixture", ns_view_ok and host_ok,
                           f"ns_symlink={ns_view_ok} host_cgroupfs_untouched={host_ok}"),
                self.check("ack_failed", bool(sym_ack_val) and sym_ack_val.get("succeeded") is False,
                           f"ack={sym_ack_val}"),
                self.check("summary_refusal", "is not a real directory" in sym_summary,
                           f"summary={sym_summary!r}"),
                self.check("daemon_log", f"executed remote command {sym_id}" in ns_text,
                           f"id={sym_id}"),
                self.check("daemon_alive", ns_proc.poll() is None,
                           f"poll={ns_proc.poll()}"),
            ],
            issue_status=200, issue_body="fixture served command", command_id=sym_id,
            ack={
                "status": "FAILED" if sym_ack_val and sym_ack_val.get("succeeded") is False else "ACKED",
                "source": "fixture acks.jsonl",
                "body": sym_ack_val,
            },
        )
        self.stop_proc(ns_proc, "fixture-daemon-symlink-ns", timeout=8)
        commands_json.write_text("[]\n", encoding="utf-8")
        # Save fixture logs into outdir.
        for src in self.work.glob("warden-fixture-*.log"):
            shutil.copy2(src, self.out / src.name)
        shutil.copy2(ack_jsonl := acks_jsonl, self.out / "fixture-acks.jsonl")
        shutil.copy2(commands_json, self.out / "fixture-commands-final.json")

    # ------------------------------------------------------------------ cleanup
    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.say("=== cleanup ===")
        # Disarm posture before stopping if daemon alive.
        try:
            if self.daemon is not None and self.daemon.poll() is None and self.cloud is not None and self.cloud.poll() is None:
                self.issue_raw("set_posture", {"profile": "observe"}, ttl_secs=120)
                time.sleep(0.3)
        except Exception as exc:  # noqa: BLE001
            self.say(f"cleanup: disarm attempt: {exc}")
        # Unfreeze any test cgroup a crash may have left frozen before stopping.
        for cg in self.cgroups:
            try:
                fz = cg / "cgroup.freeze"
                if cg.exists() and fz.exists():
                    fz.write_text("0", encoding="utf-8")
            except OSError:
                pass
        self.stop_proc(self.daemon, "warden-daemon", timeout=10)
        self.stop_proc(self.fixture_daemon, "fixture-daemon", timeout=6)
        self.stop_proc(self.fixture_server, "fixture-server", timeout=6)
        self.stop_proc(self.cloud, "warden-cloud", timeout=8)
        self.stop_proc(self.workload_proc, "workload", timeout=3)
        for label, proc in self.procs:
            self.stop_proc(proc, label, timeout=3)
        self.stop_proc(self.protected_proc, "protected-target", timeout=3)
        self.stop_proc(self.control_proc, "control-target", timeout=3)
        # kill any sleep children we spawned and did not track
        for p in list(self.work.glob("*.log")):
            pass

        # remove cgroups after moving any pids out
        for cg in sorted(self.cgroups, key=lambda p: len(p.parts), reverse=True):
            try:
                if cg.exists():
                    procs = cg / "cgroup.procs"
                    if procs.exists():
                        for pid in procs.read_text(encoding="utf-8").split():
                            try:
                                (CGROUP_ROOT / "cgroup.procs").write_text(pid, encoding="utf-8")
                            except OSError:
                                pass
                    cg.rmdir()
            except OSError as exc:
                self.say(f"cleanup: cgroup rmdir failed {cg}: {exc}")

        if not self.args.keep_work:
            shutil.rmtree(self.work, ignore_errors=True)
        else:
            self.say(f"cleanup: keeping work dir {self.work}")

    def cleanup_verification(self) -> dict:
        checks: list[dict] = []
        # processes: scan /proc argv[0] without pgrep matching our own shell argv
        related: list[str] = []
        w_real = os.path.realpath(self.warden_bin)
        c_real = os.path.realpath(self.cloud_bin)
        work_real = os.path.realpath(str(self.work))
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            if not raw:
                continue
            argv = [x.decode("utf-8", "replace") for x in raw.split(b"\0") if x]
            if not argv:
                continue
            try:
                exe0 = os.path.realpath(argv[0])
            except OSError:
                exe0 = argv[0]
            joined = " ".join(argv)
            hit = exe0 in (w_real, c_real) or work_real in joined
            if not hit:
                try:
                    cwd = os.path.realpath(os.readlink(f"/proc/{entry.name}/cwd"))
                    if cwd == work_real or cwd.startswith(work_real + "/"):
                        hit = True
                except OSError:
                    pass
            if hit:
                related.append(f"pid={entry.name} argv0={argv[0]}")
        checks.append(self.check("no_warden_or_cloud_process", not related, "; ".join(related) or "none"))
        cg_left = [p.name for p in self.cgroups if p.exists()]
        checks.append(self.check("no_test_cgroups", not cg_left, f"left={cg_left}"))
        work_left = self.work.exists() and not self.args.keep_work
        checks.append(self.check("workdir_removed", not work_left, f"exists={self.work.exists()}"))
        # check tracked test processes dead
        alive = []
        for name, proc in self.procs:
            if proc.poll() is None:
                alive.append(name)
        for label, proc in [("protected", self.protected_proc), ("control", self.control_proc),
                            ("workload", self.workload_proc), ("daemon", self.daemon),
                            ("cloud", self.cloud), ("fixture_server", self.fixture_server)]:
            if proc is not None and proc.poll() is None:
                alive.append(label)
        checks.append(self.check("no_test_processes", not alive, f"alive={alive}"))
        rec = {
            "label": LABEL,
            "timestamp": now_utc(),
            "checks": checks,
            "verdict": "PASS" if all(c["ok"] for c in checks) else "FAIL",
        }
        self.write_json("cleanup.json", rec)
        return rec

    def run(self) -> int:
        rc = self.preflight()
        if rc != 0:
            if not self.run_log.closed:
                self.run_log.close()
            return rc
        try:
            self.make_certs()
            self.start_cloud()
            self.enroll()
            self.setup_local_targets()
            if not self.check_config(self.cfg, "main"):
                self.finish_case(
                    "phase3.config_check", "positive", "config", {},
                    "main daemon config validates",
                    [self.check("config_check", False, "see config-check-main.out")],
                    force_verdict="BLOCKED",
                )
                if not self.run_log.closed:
                    self.run_log.close()
                return 2
            self.start_daemon()
            try:
                self.kill_cases()
                self.freeze_cases()
                self.quarantine_cases()
                self.forensics_cases()
                self.posture_cases()
            finally:
                # stop main daemon + cloud before fixture daemon to avoid multiple loaders
                self.stop_proc(self.daemon, "warden-daemon", timeout=10)
                self.daemon = None
                self.stop_proc(self.workload_proc, "workload", timeout=3)
                self.stop_proc(self.protected_proc, "protected-target", timeout=3)
                self.stop_proc(self.control_proc, "control-target", timeout=3)
                self.stop_proc(self.cloud, "warden-cloud", timeout=8)
                self.cloud = None
            self.fixture_cases()
        except Exception as exc:  # noqa: BLE001
            self.say(f"DRIVER ERROR: {exc}")
            import traceback
            traceback.print_exc()
            self.finish_case(
                "phase3.driver_error", "error", "driver", {}, "driver completes without error",
                [self.check("driver", False, str(exc))], force_verdict="FAIL",
            )
        finally:
            # preserve daemon logs in outdir before removing workdir
            for src in list(self.work.glob("*.log")):
                if src.exists():
                    try:
                        shutil.copy2(src, self.out / src.name)
                    except OSError:
                        pass
            self.cleanup()
        cleanup_rec = self.cleanup_verification()
        counts: dict[str, int] = {}
        for r in self.results:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        if counts.get("FAIL", 0) > 0 or cleanup_rec["verdict"] != "PASS":
            overall = "FAIL"
        elif counts.get("BLOCKED", 0) > 0:
            overall = "PARTIAL"
        else:
            overall = "PASS"
        summary = {
            "label": LABEL,
            "phase": "3",
            "timestamp": now_utc(),
            "artifact": json.loads((self.out / "ARTIFACT.json").read_text(encoding="utf-8"))
            if (self.out / "ARTIFACT.json").exists() else None,
            "verdict_counts": counts,
            "total": len(self.results),
            "cleanup": cleanup_rec,
            "overall": overall,
        }
        self.write_json("results.json", {"summary": summary, "cases": self.results})
        (self.out / "summary.txt").write_text(
            f"label={LABEL}\nphase=3\ntotal={summary['total']}\n"
            + "\n".join(f"{k.lower()}={v}" for k, v in sorted(counts.items()))
            + f"\ncleanup={cleanup_rec['verdict']}\noverall={summary['overall']}\n",
            encoding="utf-8",
        )
        self.say("=== summary ===")
        self.say(f"total={summary['total']} counts={counts} cleanup={cleanup_rec['verdict']} overall={summary['overall']}")
        if not self.run_log.closed:
            self.run_log.close()
        return 0 if summary["overall"] in ("PASS", "PARTIAL") else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--warden-bin", default="/root/qual/bin/warden")
    ap.add_argument("--cloud-bin", default="/root/qual/bin/warden-cloud")
    ap.add_argument("--expected-sha", default="9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596")
    ap.add_argument("--keep-work", action="store_true")
    ap.add_argument("outdir")
    args = ap.parse_args()
    drv = Phase3(args)
    return drv.run()


if __name__ == "__main__":
    sys.exit(main())
