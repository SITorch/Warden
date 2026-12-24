#!/usr/bin/env python3
"""Focused live Phase 2 posture-upload / CIS-audit qualification row for rc.10.

Runs the frozen rc.10 artifact as root against a real local `warden-cloud`
binary over loopback mTLS/SSE with default v2 signatures, and verifies:

  * startup baseline posture upload (real host package inventory, CIS checks,
    os_hardening attestation) into WardenCloud;
  * signed v2 `scan_posture` full and delta triggers;
  * live CIS config drift detection after an accepted `set_posture` change;
  * invalid-profile refusal leaves posture unchanged;
  * clean process/cgroup/workdir cleanup.

Evidence is bounded to one disposable Debian 13 VM and a loopback WardenCloud
fixture. It does not exercise a production endpoint or SENTINEL delivery.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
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


def tail(path: Path, n: int = 40) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return ""


class PostureLive:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.warden_bin = Path(args.warden_bin)
        self.cloud_bin = Path(args.cloud_bin)
        self.out = Path(args.outdir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.run_log = (self.out / "run.log").open("w", encoding="utf-8")
        self.work = Path(tempfile.mkdtemp(prefix="warden-posture-", dir="/root"))
        self.state_dir = self.work / "state"
        self.state_dir.mkdir()
        self.cloud_data = self.work / "cloud-data"
        self.cloud_data.mkdir()
        self.ca_key = self.work / "ca.key"
        self.ca_crt = self.work / "ca.crt"
        self.server_key = self.work / "server.key"
        self.server_crt = self.work / "server.crt"
        self.client_crt = self.work / "agent.crt"
        self.client_key = self.work / "agent.key"
        self.cfg = self.work / "warden.toml"
        self.admin_token = "wca_posture_" + secrets.token_hex(16)
        self.results: list[dict] = []
        self.procs: list[tuple[str, subprocess.Popen]] = []
        self.cgroups: list[Path] = []
        self.daemon: subprocess.Popen | None = None
        self.cloud: subprocess.Popen | None = None
        self.daemon_log: Path | None = None
        self.cloud_port = 0
        self.base_url = ""
        self.node_id = ""
        self.api_key = ""
        self.signing_secret = ""
        self.tenant_id = "default"
        self.cgroup_leaf: Path | None = None
        self._closed = False

    # ------------------------------------------------------------------ logging
    def say(self, msg: str) -> None:
        self.run_log.write(msg + "\n")
        self.run_log.flush()

    def write_json(self, name: str, data: object) -> None:
        (self.out / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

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
        verdict = force_verdict or ("PASS" if all(c["ok"] for c in checks) else "FAIL")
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
        self.say(
            f"POSTURE {verdict} | {name} | "
            + "; ".join(
                f"{c['name']}={'ok' if c['ok'] else 'FAIL'}({c['detail']})" for c in checks
            )
        )
        return rec

    # ------------------------------------------------------------------ process / HTTP
    def run_cmd(
        self, cmd: list[str], timeout: float = 30.0, cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd, cwd=str(cwd or self.work), env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        )

    def spawn(
        self, cmd: list[str], log: Path, env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> subprocess.Popen:
        fh = log.open("ab")
        try:
            proc = subprocess.Popen(
                cmd, cwd=str(cwd or self.work), env=env,
                stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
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
        return ssl.create_default_context(cafile=str(self.ca_crt))

    def api_raw(self, method: str, path: str, body: str | None = None) -> tuple[int, str]:
        url = f"{self.base_url}{path}"
        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.admin_token}")
        req.add_header("Content-Type", "application/json")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self.ssl_context()),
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
            self.say("BLOCKED: posture driver must run as root")
            return 2
        for label, p in [("warden", self.warden_bin), ("warden-cloud", self.cloud_bin)]:
            if not p.is_file() or not os.access(p, os.X_OK):
                self.say(f"BLOCKED: {label} missing or not executable: {p}")
                return 2
        wsha = sha256_file(self.warden_bin)
        csha = sha256_file(self.cloud_bin)
        self.say(f"warden_sha256={wsha}")
        self.say(f"cloud_sha256={csha}")
        if self.args.expected_sha and wsha != self.args.expected_sha:
            self.say(f"BLOCKED: warden sha {wsha} != expected {self.args.expected_sha}")
            return 2
        ver = self.run_cmd([str(self.warden_bin), "--version"], timeout=15)
        self.say(f"warden_version={ver.stdout.strip()} rc={ver.returncode}")
        if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
            self.say("BLOCKED: cgroup v2 unified hierarchy unavailable")
            return 2
        for tool in ("openssl", "python3", "dpkg-query"):
            if shutil.which(tool) is None:
                self.say(f"BLOCKED: missing tool {tool}")
                return 2
        self.write_json(
            "ARTIFACT.json",
            {
                "label": LABEL,
                "phase": "2-posture-cis",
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
            "[dn]\nCN=Warden Posture Test CA\n"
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
        site = self.api_json("POST", "/api/v1/sites", '{"name":"dc-posture","region":"eu-central-1"}')
        cluster = self.api_json(
            "POST", "/api/v1/clusters",
            json.dumps({"site_id": site["id"], "name": "prod-posture", "environment": "production"}),
        )
        tok = self.api_json(
            "POST", "/api/v1/enroll/tokens",
            json.dumps({"site_id": site["id"], "cluster_id": cluster["id"], "max_uses": 2}),
        )
        enroll = self.api_json(
            "POST", "/api/v1/enroll",
            json.dumps(
                {
                    "enrollment_token": tok["token"],
                    "hostname": "posture-live-01",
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
            enroll.get("tenant_id") or enroll.get("node", {}).get("tenant_id") or "default"
        )
        self.client_crt.write_text(enroll["client_cert_pem"], encoding="utf-8")
        self.client_key.write_text(enroll["client_key_pem"], encoding="utf-8")
        os.chmod(self.client_crt, 0o644)
        os.chmod(self.client_key, 0o600)
        self.say(f"enrolled node={self.node_id} tenant={self.tenant_id}")

    def setup_config(self) -> None:
        self.say("=== config / cgroup ===")
        self.cgroup_leaf = CGROUP_ROOT / f"warden_posture_{os.getpid()}"
        self.cgroup_leaf.mkdir(exist_ok=True)
        self.cgroups.append(self.cgroup_leaf)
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
cgroup_path = "{self.cgroup_leaf}"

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
host = "posture-live-01"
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
        (self.out / "config-check.out").write_text("", encoding="utf-8")

    def check_config(self) -> bool:
        cp = self.run_cmd([str(self.warden_bin), "--check", "--config", str(self.cfg)], timeout=30)
        (self.out / "config-check.out").write_text(cp.stdout + cp.stderr, encoding="utf-8")
        ok = cp.returncode == 0
        self.say(f"config check rc={cp.returncode}")
        if not ok:
            self.say((cp.stdout + cp.stderr)[-2000:])
        return ok

    def start_daemon(self) -> None:
        self.daemon_log = self.work / "warden-posture.log"
        self.daemon = self.spawn(
            [str(self.warden_bin), "--debug", "--config", str(self.cfg)], self.daemon_log
        )
        self.say(f"started warden pid={self.daemon.pid} log={self.daemon_log}")

        def ready() -> bool:
            if self.daemon and self.daemon.poll() is not None:
                raise RuntimeError(f"daemon exited early rc={self.daemon.returncode}")
            t = self.daemon_text()
            return "hooks 4/4 attached" in t and "entering event loop" in t

        if not self.wait_until(ready, 40, 0.2):
            raise RuntimeError(f"daemon not ready: {tail(self.daemon_log, 80)}")

        def streamed():
            n = self.api_json("GET", f"/api/v1/nodes/{self.node_id}")
            return n if n.get("stream_connected") else None

        if not self.wait_until(streamed, 20, 0.2):
            raise RuntimeError(
                f"stream never connected: {self.api_json('GET', f'/api/v1/nodes/{self.node_id}')}"
            )
        self.say("daemon ready; stream_connected=true")

    def daemon_text(self) -> str:
        if not self.daemon_log:
            return ""
        try:
            return self.daemon_log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    # ------------------------------------------------------------------ commands
    def issue_raw(self, action: str, payload: dict, ttl_secs: int = 300) -> tuple[int, str, dict | None]:
        status, text = self.api_raw(
            "POST", f"/api/v1/nodes/{self.node_id}/commands",
            json.dumps({"action": action, "payload": payload, "ttl_secs": ttl_secs}),
        )
        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            body = None
        return status, text, body

    def wait_ack(self, cmd_id: str, timeout: float = 20.0) -> dict | None:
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

    def issue_and_ack(self, action: str, payload: dict, ttl_secs: int = 300):
        status, text, body = self.issue_raw(action, payload, ttl_secs)
        cmd_id = body.get("id") if isinstance(body, dict) else None
        ack = self.wait_ack(cmd_id) if cmd_id else None
        return status, text, body, ack

    def log_has_command(self, cmd_id: str | None) -> bool:
        return bool(cmd_id and f"executed remote command {cmd_id}" in self.daemon_text())

    def posture_summary(self) -> dict:
        return self.api_json("GET", "/api/v1/posture/summary")

    @staticmethod
    def node_of(summary: dict, node_id: str) -> dict | None:
        for n in summary.get("nodes", []):
            if n.get("node_id") == node_id:
                return n
        return None

    # ------------------------------------------------------------------ cases
    def case_baseline(self) -> None:
        self.say("=== baseline startup posture upload ===")

        def have_node():
            s = self.posture_summary()
            n = self.node_of(s, self.node_id)
            if n and n.get("packages") and n.get("cis_checks"):
                return s
            return None

        baseline = self.wait_until(have_node, 20, 0.25)
        if isinstance(baseline, dict):
            self.write_json("posture-summary-baseline.json", baseline)
        else:
            baseline = self.posture_summary()
            self.write_json("posture-summary-baseline.json", baseline)
        node = self.node_of(baseline, self.node_id)
        summary = baseline.get("summary", {})
        if node is None:
            checks = [
                self.check("node_present", False, f"node_id={self.node_id} not in summary"),
                self.check("packages_uploaded", False, "no node"),
                self.check("cis_audit_uploaded", False, "no node"),
                self.check("os_hardening_uploaded", False, "no node"),
            ]
            self.finish_case(
                "posture.baseline.startup_upload", "positive", "startup_posture_worker", {},
                "real daemon startup uploads baseline inventory, CIS checks and os_hardening",
                checks,
            )
            return

        packages = node.get("packages") or []
        cis_checks = node.get("cis_checks") or []
        os_hard = node.get("os_hardening") or {}
        # Compare real host dpkg versions for a few standard packages.
        dpkg_ok = True
        dpkg_detail = "no packages compared"
        pkg_by_name = {p.get("name"): p for p in packages if isinstance(p, dict)}
        checked_names = [n for n in ("bash", "libc6", "coreutils", "systemd") if n in pkg_by_name]
        if checked_names:
            cp = self.run_cmd(["dpkg-query", "-W", "-f=${Package} ${Version}\\n", *checked_names], timeout=15)
            host_versions = {}
            for line in cp.stdout.splitlines():
                parts = line.split(" ", 1)
                if len(parts) == 2:
                    host_versions[parts[0]] = parts[1]
            mismatches = [
                f"{n}:cloud={pkg_by_name[n].get('version')} host={host_versions.get(n)}"
                for n in checked_names
                if host_versions.get(n) != pkg_by_name[n].get("version")
            ]
            dpkg_ok = cp.returncode == 0 and bool(host_versions) and not mismatches
            dpkg_detail = (
                f"compared={len(host_versions)} mismatches={mismatches}"
                if checked_names else "no checked package present"
            )

        inv_hash = node.get("inventory_hash") or ""
        hash_ok = bool(re.fullmatch(r"[0-9a-f]{64}", inv_hash))
        check_fields_ok = bool(cis_checks) and all(
            isinstance(c, dict) and c.get("id") and c.get("status") and c.get("severity") and c.get("title")
            for c in cis_checks
        )
        score = node.get("cis_score")
        score_ok = isinstance(score, int) and 0 <= score <= 100 and summary.get("avg_cis_score") == score
        os_ok = node.get("os", {}).get("id") == "debian" and node.get("os", {}).get("kernel_release") == os.uname().release
        hard_ok = (
            isinstance(os_hard, dict)
            and all(k in os_hard for k in ("secure_boot", "lockdown", "ima", "dm_verity"))
            and isinstance(os_hard.get("tier"), str)
            and bool(os_hard.get("tier"))
        )
        loopback_ok = self.base_url.startswith("https://127.0.0.1:")
        checks = [
            self.check(
                "node_present",
                node.get("hostname") == "posture-live-01" and node.get("node_id") == self.node_id,
                f"hostname={node.get('hostname')} node_id={node.get('node_id')}",
            ),
            self.check(
                "packages_uploaded",
                len(packages) >= 50
                and summary.get("packages_tracked") == len(packages)
                and summary.get("nodes_scanned") == 1
                and dpkg_ok,
                f"count={len(packages)} summary_tracked={summary.get('packages_tracked')} {dpkg_detail}",
            ),
            self.check(
                "inventory_hash",
                hash_ok,
                f"sha256={inv_hash}",
            ),
            self.check(
                "cis_audit_uploaded",
                len(cis_checks) >= 15 and check_fields_ok and score_ok,
                f"checks={len(cis_checks)} score={score} avg={summary.get('avg_cis_score')} fields_ok={check_fields_ok}",
            ),
            self.check(
                "os_hardening_uploaded",
                hard_ok,
                f"tier={os_hard.get('tier')} secure_boot={os_hard.get('secure_boot')} "
                f"lockdown={os_hard.get('lockdown', {}).get('status')} ima={os_hard.get('ima', {}).get('status')} "
                f"dm_verity={os_hard.get('dm_verity', {}).get('status')}",
            ),
            self.check(
                "host_os_identity",
                os_ok,
                f"os={node.get('os')}",
            ),
            self.check(
                "loopback_boundary",
                loopback_ok,
                f"base_url={self.base_url}",
            ),
        ]
        self.finish_case(
            "posture.baseline.startup_upload", "positive", "startup_posture_worker", {},
            "startup baseline posture upload carries real host packages, CIS audit and os_hardening",
            checks,
            notes="loopback WardenCloud fixture only; no production endpoint or SENTINEL delivery",
        )

    def case_scan_full(self) -> None:
        self.say("=== scan_posture full ===")
        before = self.posture_summary()
        before_node = self.node_of(before, self.node_id) or {}
        before_updated = before_node.get("updated_at")
        status, text, body, ack = self.issue_and_ack("scan_posture", {"full_inventory": True})
        cmd_id = body.get("id") if isinstance(body, dict) else None
        summary = (ack or {}).get("result_summary") or ""

        def refreshed():
            s = self.posture_summary()
            n = self.node_of(s, self.node_id)
            if n and n.get("updated_at") != before_updated and n.get("packages"):
                return s
            return None

        after = self.wait_until(refreshed, 20, 0.25)
        if isinstance(after, dict):
            self.write_json("posture-summary-after-full.json", after)
        else:
            after = self.posture_summary()
            self.write_json("posture-summary-after-full.json", after)
        after_node = self.node_of(after, self.node_id) or {}
        checks = [
            self.check("issue", status == 201, f"http={status}"),
            self.check("ack", bool(ack and ack.get("status") == "ACKED"), f"ack={ack}"),
            self.check(
                "summary",
                "triggered posture & inventory scan (full=true)" in summary,
                f"summary={summary!r}",
            ),
            self.check("daemon_log", self.log_has_command(cmd_id), f"id={cmd_id}"),
            self.check(
                "upload_refreshed",
                after_node.get("updated_at") != before_updated and bool(after_node.get("packages")),
                f"before={before_updated} after={after_node.get('updated_at')} packages={len(after_node.get('packages') or [])}",
            ),
        ]
        self.finish_case(
            "posture.scan.full", "positive", "scan_posture", {"full_inventory": True},
            "signed v2 full scan ACKed, logged, and refreshes cloud posture state",
            checks, issue_status=status, issue_body=text[:800], command_id=cmd_id, ack=ack,
        )

    def case_scan_delta(self) -> None:
        self.say("=== scan_posture delta ===")
        before = self.posture_summary()
        before_node = self.node_of(before, self.node_id) or {}
        status, text, body, ack = self.issue_and_ack("scan_posture", {"full_inventory": False})
        cmd_id = body.get("id") if isinstance(body, dict) else None
        summary = (ack or {}).get("result_summary") or ""
        time.sleep(1.0)
        after = self.posture_summary()
        self.write_json("posture-summary-after-delta.json", after)
        after_node = self.node_of(after, self.node_id) or {}
        checks = [
            self.check("issue", status == 201, f"http={status}"),
            self.check("ack", bool(ack and ack.get("status") == "ACKED"), f"ack={ack}"),
            self.check(
                "summary",
                "triggered posture & inventory scan (full=false)" in summary,
                f"summary={summary!r}",
            ),
            self.check("daemon_log", self.log_has_command(cmd_id), f"id={cmd_id}"),
            self.check(
                "node_retained",
                bool(after_node.get("packages")) and after_node.get("inventory_hash") == before_node.get("inventory_hash"),
                f"packages={len(after_node.get('packages') or [])} hash_same={after_node.get('inventory_hash') == before_node.get('inventory_hash')}",
            ),
            self.check("daemon_alive", self.daemon is not None and self.daemon.poll() is None,
                       f"poll={self.daemon.poll() if self.daemon else None}"),
        ]
        self.finish_case(
            "posture.scan.delta", "positive", "scan_posture", {"full_inventory": False},
            "signed v2 delta scan ACKed, logged, and leaves cloud baseline intact",
            checks, issue_status=status, issue_body=text[:800], command_id=cmd_id, ack=ack,
        )

    def case_cis_drift(self) -> None:
        self.say("=== CIS drift on accepted set_posture ===")
        status, text, body, ack = self.issue_and_ack("set_posture", {"profile": "balanced"})
        cmd_id = body.get("id") if isinstance(body, dict) else None
        summary = (ack or {}).get("result_summary") or ""
        # The daemon pushes the live runtime context (mode, arm state) to the
        # posture worker on the 10s PROTECT_REFRESH tick, not inside the
        # set_posture handler. Wait for one full tick so the follow-up scan
        # evaluates the accepted posture rather than the stale startup context.
        time.sleep(11.5)
        # Trigger a scan so the CIS engine evaluates the new runtime context.
        s2, t2, b2, ack_scan = self.issue_and_ack("scan_posture", {"full_inventory": True})
        scan_id = b2.get("id") if isinstance(b2, dict) else None

        def drift_seen():
            dr = self.api_json("GET", "/api/v1/posture/drifts")
            arr = dr.get("drifts") or []
            hit = [
                d for d in arr
                if d.get("node_id") == self.node_id and d.get("control_id") == "CIS-AGENT-1"
            ]
            if hit:
                return dr
            return None

        drifts = self.wait_until(drift_seen, 20, 0.25)
        if not isinstance(drifts, dict):
            drifts = self.api_json("GET", "/api/v1/posture/drifts")
        self.write_json("posture-drifts.json", drifts)
        summ = self.posture_summary()
        self.write_json("posture-summary-after-drift.json", summ)
        hit = [
            d for d in (drifts.get("drifts") or [])
            if d.get("node_id") == self.node_id and d.get("control_id") == "CIS-AGENT-1"
        ]
        log = self.daemon_text()
        checks = [
            self.check("set_posture_issue", status == 201, f"http={status}"),
            self.check("set_posture_ack", bool(ack and ack.get("status") == "ACKED"), f"ack={ack}"),
            self.check("set_posture_summary", "posture=balanced" in summary and "mode=Enforce" in summary,
                       f"summary={summary!r}"),
            self.check("set_posture_daemon_log", self.log_has_command(cmd_id), f"id={cmd_id}"),
            self.check("scan_issue", s2 == 201, f"http={s2}"),
            self.check("scan_ack", bool(ack_scan and ack_scan.get("status") == "ACKED"), f"ack={ack_scan}"),
            self.check("scan_daemon_log", self.log_has_command(scan_id), f"id={scan_id}"),
            self.check("cis_drift_persisted", bool(hit), f"hits={hit[:2]}"),
            self.check("recent_drifts", int(summ.get("summary", {}).get("recent_drifts", 0)) >= 1,
                       f"recent_drifts={summ.get('summary', {}).get('recent_drifts')}"),
            self.check("daemon_drift_log", "CONFIG DRIFT CIS-AGENT-1" in log,
                       "daemon log has CONFIG DRIFT CIS-AGENT-1"),
        ]
        self.finish_case(
            "posture.cis.drift_detection", "positive", "set_posture+scan_posture",
            {"profile": "balanced", "scan_full": True},
            "accepted posture change produces a persisted CIS-AGENT-1 config drift and recent_drifts",
            checks, issue_status=status, issue_body=text[:800], command_id=cmd_id, ack=ack,
        )

    def case_refusal_restore(self) -> None:
        self.say("=== invalid profile refusal + restore observe ===")
        # Restore Observe first.
        r_status, r_text, r_body, r_ack = self.issue_and_ack("set_posture", {"profile": "observe"})
        r_id = r_body.get("id") if isinstance(r_body, dict) else None
        # Invalid profile must be refused at cloud API.
        i_status, i_text, i_body = self.issue_raw("set_posture", {"profile": "bogus"})
        # Fetch forensics through signed v2 command to observe current posture.
        f_status, f_text, f_body, f_ack = self.issue_and_ack("fetch_forensics", {"include_sockets": False})
        f_id = f_body.get("id") if isinstance(f_body, dict) else None
        f_summary = (f_ack or {}).get("result_summary") or ""
        try:
            f_posture = json.loads(f_summary).get("posture")
        except Exception:
            f_posture = None
        checks = [
            self.check("restore_issue", r_status == 201, f"http={r_status}"),
            self.check("restore_ack", bool(r_ack and r_ack.get("status") == "ACKED"), f"ack={r_ack}"),
            self.check("restore_summary", "posture=observe" in ((r_ack or {}).get("result_summary") or ""),
                       f"summary={(r_ack or {}).get('result_summary')!r}"),
            self.check("restore_daemon_log", self.log_has_command(r_id), f"id={r_id}"),
            self.check("invalid_http_400", i_status == 400, f"http={i_status} body={i_text[:200]}"),
            self.check("invalid_no_command", not (isinstance(i_body, dict) and i_body.get("id")),
                       f"body={i_text[:200]}"),
            self.check("forensics_issue", f_status == 201, f"http={f_status}"),
            self.check("forensics_ack", bool(f_ack and f_ack.get("status") == "ACKED"), f"ack={f_ack}"),
            self.check("forensics_daemon_log", self.log_has_command(f_id), f"id={f_id}"),
            self.check("posture_unchanged_observe", f_posture == "Observe",
                       f"posture={f_posture}"),
        ]
        self.finish_case(
            "posture.refusal.invalid_profile_and_restore", "refusal", "set_posture+fetch_forensics",
            {"profile": "bogus"},
            "invalid profile rejected HTTP 400; valid restore to Observe is reflected and observed",
            checks, issue_status=i_status, issue_body=i_text[:600],
            command_id=r_id, ack=r_ack,
        )

    # ------------------------------------------------------------------ cleanup
    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.say("=== cleanup ===")
        self.stop_proc(self.daemon, "warden-posture-daemon", timeout=10)
        self.stop_proc(self.cloud, "warden-cloud", timeout=8)
        for label, proc in list(self.procs):
            self.stop_proc(proc, label, timeout=3)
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
        alive = [name for name, proc in self.procs if proc.poll() is None]
        checks.append(self.check("no_test_processes", not alive, f"alive={alive}"))
        rec = {
            "label": LABEL,
            "timestamp": now_utc(),
            "checks": checks,
            "verdict": "PASS" if all(c["ok"] for c in checks) else "FAIL",
        }
        self.write_json("cleanup.json", rec)
        return rec

    # ------------------------------------------------------------------ run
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
            self.setup_config()
            if not self.check_config():
                self.finish_case(
                    "posture.config_check", "positive", "config", {},
                    "daemon config validates",
                    [self.check("config_check", False, "see config-check.out")],
                    force_verdict="BLOCKED",
                )
                return 2
            self.start_daemon()
            self.case_baseline()
            self.case_scan_full()
            self.case_scan_delta()
            self.case_cis_drift()
            self.case_refusal_restore()
        except Exception as exc:  # noqa: BLE001
            self.say(f"DRIVER ERROR: {exc}")
            import traceback
            traceback.print_exc()
            self.finish_case(
                "posture.driver_error", "error", "driver", {},
                "driver completes without error",
                [self.check("driver", False, str(exc))],
                force_verdict="FAIL",
            )
        finally:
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
            "phase": "2-posture-cis",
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
            f"label={LABEL}\nphase=2-posture-cis\ntotal={summary['total']}\n"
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
    ap.add_argument(
        "--expected-sha",
        default="9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596",
    )
    ap.add_argument("--keep-work", action="store_true")
    ap.add_argument("outdir")
    args = ap.parse_args()
    return PostureLive(args).run()


if __name__ == "__main__":
    sys.exit(main())
