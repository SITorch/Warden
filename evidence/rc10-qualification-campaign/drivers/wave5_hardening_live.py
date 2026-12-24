#!/usr/bin/env python3
"""Privileged live validation for Wave-5 OS-hardening profile and tracefs grant.

Runs on the disposable Debian 13 VM as root against the frozen rc.10 binary
and the shipped verification/lifecycle scripts. It:

  * runs the read-only `verify_os_hardening.sh` and `warden --check/--doctor`
    on the VM's real `/sys` (UEFI Secure Boot + lockdown=integrity) and on a
    live negative policy threshold (`minimum_lockdown = "confidentiality"`);
  * exercises `verify_os_hardening.sh` with positive/negative/unknown fixture
    sysroots via `WARDEN_SYS_ROOT`;
  * exercises the tracefs grant lifecycle (`apply`/`check`/`restore`,
    external remount reset detection, re-apply, idempotent restore, missing
    group refusal) on the VM's real tracefs mount, restoring the original
    `0700 root:root` state and removing temporary user/group/helper in
    cleanup.

No artifact/object is modified. Raw stdout/stderr/rc for every step is kept
under the output directory; fixtures are temporary under `/root` and removed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

LABEL = "QUALIFICATION — rc.10 Wave-5 OS hardening + tracefs live"
TRACEFS = Path("/sys/kernel/tracing")
TRACEFS_STATE = Path("/run/warden-tracefs-grant.state")
LEAF = TRACEFS / "events/sched/sched_switch/id"
HELPER_DIR = Path("/usr/local/libexec/warden")
HELPER_PATH = HELPER_DIR / "warden-tracefs-grant"
GROUP_NAME = "warden"
USER_NAME = "wardentest"
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stat_triplet(path: Path) -> tuple[int, int, int]:
    st = path.stat()
    return st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)


def mode_octal(mode: int) -> str:
    return format(mode, "o")


class Wave5Live:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.warden_bin = Path(args.warden_bin)
        self.verify_script = Path(args.verify_script)
        self.tracefs_script = Path(args.tracefs_script)
        self.profile = Path(args.profile)
        self.out = Path(args.outdir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="warden-wave5-", dir="/root"))
        self.run_log = (self.out / "run.log").open("w", encoding="utf-8")
        self.results: list[dict] = []
        self.created_group = False
        self.created_user = False
        self.installed_helper = False
        self.pre_tracefs: tuple[int, int, int] | None = None
        self.pre_state_exists = False
        self._closed = False

    # ------------------------------------------------------------------ util
    def say(self, msg: str) -> None:
        self.run_log.write(msg + "\n")
        self.run_log.flush()

    def check(self, name: str, ok: bool, detail: str) -> dict:
        return {"name": name, "ok": bool(ok), "detail": detail}

    def write_text(self, name: str, text: str) -> None:
        (self.out / name).write_text(text, encoding="utf-8")

    def write_json(self, name: str, data: object) -> None:
        (self.out / name).write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def record_case(self, name: str, checks: list[dict], *, notes: str = "") -> dict:
        verdict = "PASS" if all(c["ok"] for c in checks) else "FAIL"
        rec = {"name": name, "checks": checks, "verdict": verdict, "notes": notes}
        self.results.append(rec)
        self.say(
            f"WAVE5 {verdict} | {name} | "
            + "; ".join(
                f"{c['name']}={'ok' if c['ok'] else 'FAIL'}({c['detail']})"
                for c in checks
            )
        )
        return rec

    def run(
        self,
        cmd: list[str],
        *,
        capture_name: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> subprocess.CompletedProcess:
        cp = subprocess.run(
            cmd,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
        )
        if capture_name:
            self.write_text(f"{capture_name}.out", cp.stdout)
            self.write_text(f"{capture_name}.err", cp.stderr)
            self.write_text(f"{capture_name}.rc", f"{cp.returncode}\n")
        return cp

    def user_ids(self) -> tuple[int, int]:
        pw = subprocess.run(
            ["getent", "passwd", USER_NAME], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        gr = subprocess.run(
            ["getent", "group", GROUP_NAME], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if pw.returncode != 0 or gr.returncode != 0:
            raise RuntimeError(f"temporary user/group missing: {pw.stdout!r} {gr.stdout!r}")
        uid = int(pw.stdout.split(":")[2])
        gid = int(gr.stdout.split(":")[2])
        return uid, gid

    def run_as_user(self, cmd: list[str], *, capture_name: str | None = None) -> subprocess.CompletedProcess:
        uid, gid = self.user_ids()
        env = {"PATH": SAFE_PATH, "HOME": "/tmp", "LANG": "C"}
        full = [
            "/usr/bin/setpriv",
            f"--reuid={uid}",
            f"--regid={gid}",
            "--clear-groups",
            *cmd,
        ]
        cp = self.run(full, capture_name=capture_name, env=env)
        return cp

    # --------------------------------------------------------------- preflight
    def preflight(self) -> int:
        self.say(f"=== preflight | {LABEL} ===")
        self.say(f"timestamp={now_utc()} hostname={socket.gethostname()} kernel={os.uname().release}")
        if os.geteuid() != 0:
            self.say("BLOCKED: driver must run as root")
            return 2
        for label, p in [
            ("warden", self.warden_bin),
            ("verify_os_hardening.sh", self.verify_script),
            ("warden-tracefs-grant.sh", self.tracefs_script),
            ("os-hardening profile", self.profile),
        ]:
            if not p.is_file():
                self.say(f"BLOCKED: missing {label}: {p}")
                return 2
        wsha = sha256_file(self.warden_bin)
        self.say(f"warden_sha256={wsha}")
        if self.args.expected_sha and wsha != self.args.expected_sha:
            self.say(f"BLOCKED: warden sha {wsha} != expected {self.args.expected_sha}")
            return 2
        ver = self.run([str(self.warden_bin), "--version"])
        self.say(f"warden_version={ver.stdout.strip()} rc={ver.returncode}")
        if ver.returncode != 0:
            return 2
        if not TRACEFS.is_dir():
            self.say("BLOCKED: tracefs not mounted")
            return 2
        fs = subprocess.run(
            ["stat", "-f", "-c", "%T", str(TRACEFS)], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout.strip()
        if fs != "tracefs":
            self.say(f"BLOCKED: {TRACEFS} fstype is {fs!r}, expected tracefs")
            return 2
        if not LEAF.is_file():
            self.say(f"BLOCKED: tracepoint leaf missing: {LEAF}")
            return 2
        self.pre_state_exists = TRACEFS_STATE.exists()
        if self.pre_state_exists:
            self.say("BLOCKED: pre-existing tracefs grant state file; refusing to guess")
            return 2
        self.pre_tracefs = stat_triplet(TRACEFS)
        self.say(
            f"pre_tracefs uid={self.pre_tracefs[0]} gid={self.pre_tracefs[1]} "
            f"mode={mode_octal(self.pre_tracefs[2])}"
        )
        if self.pre_tracefs != (0, 0, 0o700):
            self.say("BLOCKED: expected pre-test tracefs root 0700 root:root")
            return 2
        # Copy the shipped profile into a root-owned 0600 file in the work dir.
        self.root_profile = self.work / "warden-os-hardening-profile.toml"
        shutil.copyfile(self.profile, self.root_profile)
        os.chown(self.root_profile, 0, 0)
        os.chmod(self.root_profile, 0o600)
        # Install the shipped tracefs helper at its production path for testing.
        HELPER_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(HELPER_DIR, 0o755)
        shutil.copyfile(self.tracefs_script, HELPER_PATH)
        os.chown(HELPER_PATH, 0, 0)
        os.chmod(HELPER_PATH, 0o755)
        self.installed_helper = True
        # Record artifact/script hashes.
        self.write_json(
            "ARTIFACT.json",
            {
                "label": LABEL,
                "timestamp": now_utc(),
                "hostname": socket.gethostname(),
                "kernel": os.uname().release,
                "warden_sha256": wsha,
                "warden_version": ver.stdout.strip(),
                "verify_script_sha256": sha256_file(self.verify_script),
                "tracefs_script_sha256": sha256_file(self.tracefs_script),
                "profile_sha256": sha256_file(self.profile),
            },
        )
        # Snapshot real host evidence used by the live rows.
        snap = {}
        live = {
            "secureboot_efivar": Path(
                "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
            ),
            "setupmode_efivar": Path(
                "/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"
            ),
        }
        for key, path in live.items():
            try:
                snap[key] = path.read_bytes().hex()
            except OSError as exc:
                snap[key] = f"unreadable: {exc}"
        for key, path in {
            "lockdown": Path("/sys/kernel/security/lockdown"),
            "kernel_release": Path("/proc/sys/kernel/osrelease"),
            "tracefs_root_stat": None,
        }.items():
            if path is None:
                snap[key] = {
                    "uid": self.pre_tracefs[0],
                    "gid": self.pre_tracefs[1],
                    "mode": mode_octal(self.pre_tracefs[2]),
                }
            else:
                try:
                    snap[key] = path.read_text(encoding="utf-8", errors="replace").strip()
                except OSError as exc:
                    snap[key] = f"unreadable: {exc}"
        self.write_json("live-host-snapshot.json", snap)
        return 0

    # --------------------------------------------------------------- live rows
    def live_cases(self) -> None:
        self.say("=== live verify_os_hardening.sh ===")
        env = os.environ.copy()
        env.pop("WARDEN_SYS_ROOT", None)
        cp = self.run(
            ["/bin/bash", str(self.verify_script)],
            capture_name="live-verify",
            env=env,
        )
        checks = [
            self.check("exit_0", cp.returncode == 0, f"rc={cp.returncode}"),
            self.check("secure_boot_enabled", "secure_boot=enabled" in cp.stdout, cp.stdout.strip()),
            self.check(
                "lockdown_integrity",
                "lockdown_status=observed" in cp.stdout
                and "lockdown_active_mode=integrity" in cp.stdout,
                cp.stdout.strip(),
            ),
            self.check("profile_met", "result=PROFILE_MET" in cp.stdout, cp.stdout.strip()),
        ]
        self.record_case(
            "live.verify_os_hardening",
            checks,
            notes="real VM /sys: UEFI Secure Boot enabled, lockdown active integrity; read-only",
        )

        self.say("=== live warden --check --strict ===")
        cp = self.run(
            [str(self.warden_bin), "--check", "--strict", "--config", str(self.root_profile)],
            capture_name="live-check-strict",
        )
        self.record_case(
            "live.warden_check_strict",
            [
                self.check("exit_0", cp.returncode == 0, f"rc={cp.returncode}"),
                self.check(
                    "config_ok",
                    "warden: config OK (mode=Observe)" in cp.stdout,
                    cp.stdout.splitlines()[0] if cp.stdout else cp.stderr[:200],
                ),
            ],
        )

        self.say("=== live warden --doctor (shipped profile) ===")
        cp = self.run(
            [str(self.warden_bin), "--doctor", "--config", str(self.root_profile)],
            capture_name="live-doctor",
        )
        out = cp.stdout
        count_m = re.search(r"count=Some\((\d+)\)", out)
        count_val = int(count_m.group(1)) if count_m else 0
        checks = [
            self.check("exit_0", cp.returncode == 0, f"rc={cp.returncode}"),
            self.check(
                "tier_baseline",
                "os-hardening: tier=baseline " in out
                and "require_secure_boot=true, minimum_lockdown=integrity, "
                "require_ima=false, require_dm_verity=false" in out,
                "tier=baseline with shipped profile" if "tier=baseline" in out else out[-400:],
            ),
            self.check(
                "secure_boot_observed_enabled",
                "os-hardening secure-boot: status=enabled" in out,
                "efivars /sys/firmware/efi/efivars",
            ),
            self.check(
                "lockdown_meets_minimum",
                "os-hardening lockdown: status=observed, active_mode=integrity, "
                "minimum_required=integrity, meets_minimum=Some(true)" in out,
                "lockdown active integrity observed live",
            ),
            self.check(
                "ima_complete_weak_sha1_reported",
                "os-hardening ima: status=active, evidence_complete=true," in out
                and count_val > 1
                and "violations=Some(0)" in out
                and "hash_algorithm=sha1" in out
                and "ima_weak_hash_algorithm(medium)" in out,
                f"count={count_val} violations=Some(0) hash=sha1 issue=ima_weak_hash_algorithm(medium)",
            ),
            self.check(
                "dm_verity_unsupported",
                "os-hardening dm-verity: status=unsupported" in out,
                "no dm-verity on this VM; reported unsupported, not active",
            ),
            self.check(
                "report_only_statement",
                "Report-only attestation" in out and "loaded nothing, attached nothing" in out,
                "doctor performed no load/attach/open",
            ),
        ]
        self.record_case(
            "live.warden_doctor_profile",
            checks,
            notes="real VM kernel evidence, shipped profile, read-only --doctor",
        )

        self.say("=== live warden --doctor (minimum_lockdown=confidentiality negative) ===")
        conf_text = self.root_profile.read_text(encoding="utf-8").replace(
            'minimum_lockdown = "integrity"', 'minimum_lockdown = "confidentiality"'
        )
        conf = self.work / "profile-confidentiality.toml"
        conf.write_text(conf_text, encoding="utf-8")
        os.chown(conf, 0, 0)
        os.chmod(conf, 0o600)
        cp = self.run(
            [str(self.warden_bin), "--doctor", "--config", str(conf)],
            capture_name="live-doctor-confidentiality",
        )
        out = cp.stdout
        checks = [
            self.check("exit_0", cp.returncode == 0, f"rc={cp.returncode}"),
            self.check(
                "tier_standard",
                "os-hardening: tier=standard " in out
                and "minimum_lockdown=confidentiality" in out,
                "tier=standard under confidentiality threshold",
            ),
            self.check(
                "lockdown_below_minimum",
                "os-hardening lockdown: status=observed, active_mode=integrity, "
                "minimum_required=confidentiality, meets_minimum=Some(false)" in out
                and "lockdown_below_minimum(high)" in out,
                "integrity observed vs confidentiality required -> high issue",
            ),
        ]
        self.record_case(
            "live.warden_doctor_lockdown_below_minimum",
            checks,
            notes="live negative policy threshold against real kernel evidence",
        )

    # ----------------------------------------------------------------- fixtures
    def make_fixture(
        self,
        root: Path,
        *,
        sb: bytes | None,
        setup: bytes | None,
        lockdown: str | None,
        efivars_present: bool = True,
        security_present: bool = True,
        lockdown_symlink: bool = False,
        efivars_symlink: bool = False,
    ) -> Path:
        sysroot = root / "sys"
        support = root / "support"
        support.mkdir(parents=True, exist_ok=True)
        efivars = sysroot / "firmware/efi/efivars"
        security = sysroot / "kernel/security"
        if efivars_present:
            efivars.parent.mkdir(parents=True, exist_ok=True)
            if efivars_symlink:
                real = support / "efivars-real"
                real.mkdir(parents=True, exist_ok=True)
                efivars.symlink_to(real)
                target_vars = real
            else:
                efivars.mkdir(parents=True, exist_ok=True)
                target_vars = efivars
            if sb is not None:
                (target_vars / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(sb)
            if setup is not None:
                (target_vars / "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(setup)
        if security_present:
            security.mkdir(parents=True, exist_ok=True)
            if lockdown is not None:
                lf = security / "lockdown"
                if lockdown_symlink:
                    real = support / "lockdown-real"
                    real.write_text(lockdown, encoding="utf-8")
                    lf.symlink_to(real)
                else:
                    lf.write_text(lockdown, encoding="utf-8")
        return sysroot

    def fixture_cases(self) -> None:
        self.say("=== verify_os_hardening.sh WARDEN_SYS_ROOT fixtures ===")
        good = bytes([6, 0, 0, 0, 1])
        zero = bytes([6, 0, 0, 0, 0])
        fixtures = [
            ("met_integrity", dict(sb=good, setup=zero, lockdown="none [integrity] confidentiality"), "PROFILE_MET", 0),
            ("met_confidentiality", dict(sb=good, setup=zero, lockdown="none integrity [confidentiality]"), "PROFILE_MET", 0),
            ("sb_disabled", dict(sb=zero, setup=zero, lockdown="[integrity]"), "PROFILE_NOT_MET", 1),
            ("setup_mode", dict(sb=good, setup=good, lockdown="[integrity]"), "PROFILE_NOT_MET", 1),
            ("lockdown_none", dict(sb=good, setup=zero, lockdown="[none] integrity confidentiality"), "PROFILE_NOT_MET", 1),
            ("no_efivars", dict(sb=None, setup=None, lockdown="[integrity]", efivars_present=False), "PROFILE_NOT_MET", 1),
            ("empty_efivars", dict(sb=None, setup=None, lockdown="[integrity]"), "UNKNOWN", 2),
            ("malformed_sb_short", dict(sb=bytes([6, 0, 0, 0]), setup=zero, lockdown="[integrity]"), "UNKNOWN", 2),
            ("malformed_lockdown_two_brackets", dict(sb=good, setup=zero, lockdown="[integrity] [none]"), "UNKNOWN", 2),
            ("lockdown_adjacent_text", dict(sb=good, setup=zero, lockdown="foo[integrity]bar"), "UNKNOWN", 2),
            ("lockdown_symlink", dict(sb=good, setup=zero, lockdown="[integrity]", lockdown_symlink=True), "UNKNOWN", 2),
            ("efivars_symlink", dict(sb=good, setup=zero, lockdown="[integrity]", efivars_symlink=True), "UNKNOWN", 2),
            ("lockdown_unsupported", dict(sb=good, setup=zero, lockdown=None), "PROFILE_NOT_MET", 1),
            ("security_dir_missing", dict(sb=good, setup=zero, lockdown=None, security_present=False), "PROFILE_NOT_MET", 1),
            ("setup_var_missing", dict(sb=good, setup=None, lockdown="[integrity]"), "UNKNOWN", 2),
        ]
        (self.out / "fixtures").mkdir(exist_ok=True)
        for name, opts, expected_result, expected_rc in fixtures:
            root = self.work / "fixtures" / name
            sysroot = self.make_fixture(root, **opts)
            env = os.environ.copy()
            env["WARDEN_SYS_ROOT"] = str(sysroot)
            cp = self.run(
                ["/bin/bash", str(self.verify_script)],
                capture_name=f"fixtures/{name}",
                env=env,
            )
            result_line = next(
                (ln for ln in cp.stdout.splitlines() if "result=" in ln), ""
            )
            checks = [
                self.check("exit", cp.returncode == expected_rc, f"rc={cp.returncode} want={expected_rc}"),
                self.check(
                    "result",
                    f"result={expected_result}" in cp.stdout,
                    result_line or "(no result line)",
                ),
            ]
            checks.append(
                self.check("no_stderr", cp.stderr == "", f"stderr={cp.stderr[:160]!r}")
            )
            self.record_case(
                f"fixture.verify_os_hardening.{name}",
                checks,
                notes=f"fixture sysroot; expected {expected_result} rc={expected_rc}",
            )

    # ------------------------------------------------------------------ tracefs
    def tracefs_cases(self) -> None:
        self.say("=== tracefs grant lifecycle ===")
        # Create disposable group/user for grant tests.
        gr = subprocess.run(["getent", "group", GROUP_NAME], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if gr.returncode != 0:
            cp = self.run(["groupadd", "--system", GROUP_NAME], capture_name="tracefs-groupadd")
            self.created_group = cp.returncode == 0
            if cp.returncode != 0:
                self.record_case(
                    "tracefs.setup_group",
                    [self.check("groupadd", False, cp.stderr[:300])],
                )
                return
        pw = subprocess.run(["getent", "passwd", USER_NAME], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if pw.returncode != 0:
            cp = self.run(
                [
                    "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
                    "--shell", "/bin/sh", "--gid", GROUP_NAME, USER_NAME,
                ],
                capture_name="tracefs-useradd",
            )
            self.created_user = cp.returncode == 0
            if cp.returncode != 0:
                self.record_case(
                    "tracefs.setup_user",
                    [self.check("useradd", False, cp.stderr[:300])],
                )
                return
        uid, gid = self.user_ids()
        self.say(f"temporary test user={USER_NAME} uid={uid} group={GROUP_NAME} gid={gid}")

        def leaf_read():
            return self.run_as_user(["/bin/cat", str(LEAF)], capture_name="tracefs-leaf-read")

        def helper(subcmd: str, capture: str, extra_env: dict[str, str] | None = None, as_user: bool = False):
            env = os.environ.copy()
            env["PATH"] = SAFE_PATH
            if extra_env:
                env.update(extra_env)
            if as_user:
                full = [
                    "/usr/bin/setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups",
                    str(HELPER_PATH), subcmd,
                ]
                return self.run(full, capture_name=capture, env={"PATH": SAFE_PATH, "HOME": "/tmp"})
            return self.run([str(HELPER_PATH), subcmd], capture_name=capture, env=env)

        # Pre-grant: root can read leaf, service user cannot traverse tracefs.
        leaf_expected = LEAF.read_text(encoding="utf-8").strip()
        cp_pre = leaf_read()
        checks = [
            self.check("leaf_exists", bool(leaf_expected), f"leaf={LEAF} value={leaf_expected}"),
            self.check(
                "service_user_denied_pre_grant",
                cp_pre.returncode != 0,
                f"rc={cp_pre.returncode} stderr={cp_pre.stderr.strip()[:120]}",
            ),
        ]
        self.record_case("tracefs.pre_grant_denied", checks, notes="0700 root:root tracefs blocks service user")

        # Apply grant.
        cp = helper("apply", "tracefs-apply")
        st = stat_triplet(TRACEFS)
        state_text = TRACEFS_STATE.read_text(encoding="utf-8") if TRACEFS_STATE.exists() else ""
        checks = [
            self.check("apply_rc0", cp.returncode == 0, f"rc={cp.returncode}"),
            self.check("publication", "tracefs grant active" in cp.stdout, cp.stdout.strip()),
            self.check(
                "root_gid_mode",
                st == (0, gid, 0o750),
                f"uid={st[0]} gid={st[1]} mode={mode_octal(st[2])} want gid={gid} mode=750",
            ),
            self.check(
                "state_file_recorded",
                TRACEFS_STATE.exists()
                and state_text == "uid=0\ngid=0\nmode=700\n",
                f"state={state_text!r}",
            ),
        ]
        self.record_case("tracefs.apply_grants_scoped_access", checks)

        # Root check and service-user check.
        cp_root = helper("check", "tracefs-check-root")
        cp_user = helper("check", "tracefs-check-user", as_user=True)
        cp_leaf = leaf_read()
        checks = [
            self.check(
                "root_check_ok",
                cp_root.returncode == 0 and "tracefs grant verified" in cp_root.stdout,
                f"rc={cp_root.returncode} out={cp_root.stdout.strip()}",
            ),
            self.check(
                "service_user_check_ok",
                cp_user.returncode == 0
                and "tracefs grant verified" in cp_user.stdout
                and f"verified: gid={gid} mode=750" in cp_user.stdout,
                f"rc={cp_user.returncode} out={cp_user.stdout.strip()} err={cp_user.stderr.strip()}",
            ),
            self.check(
                "service_user_reads_leaf",
                cp_leaf.returncode == 0 and cp_leaf.stdout.strip() == leaf_expected,
                f"rc={cp_leaf.returncode} value={cp_leaf.stdout.strip()!r}",
            ),
        ]
        self.record_case("tracefs.check_service_account", checks)

        # Simulate external remount resetting the grant.
        cp_reset = self.run(
            ["/bin/mount", "-o", "remount,mode=0700,gid=0", str(TRACEFS)],
            capture_name="tracefs-external-remount-reset",
        )
        st_reset = stat_triplet(TRACEFS)
        cp_check = helper("check", "tracefs-check-after-reset", as_user=True)
        checks = [
            self.check(
                "external_reset_applied",
                cp_reset.returncode == 0 and st_reset == (0, 0, 0o700),
                f"rc={cp_reset.returncode} uid={st_reset[0]} gid={st_reset[1]} mode={mode_octal(st_reset[2])}",
            ),
            self.check(
                "check_detects_reset",
                cp_check.returncode != 0
                and "tracefs grant is not active" in cp_check.stderr
                and "restart" in cp_check.stderr,
                f"rc={cp_check.returncode} err={cp_check.stderr.strip()[:260]}",
            ),
        ]
        self.record_case("tracefs.reset_detected_by_check", checks)

        # Re-apply after reset; state file should not be rewritten.
        state_before = TRACEFS_STATE.read_text(encoding="utf-8") if TRACEFS_STATE.exists() else None
        cp_reapply = helper("apply", "tracefs-reapply")
        st_re = stat_triplet(TRACEFS)
        state_after = TRACEFS_STATE.read_text(encoding="utf-8") if TRACEFS_STATE.exists() else None
        cp_user2 = helper("check", "tracefs-check-after-reapply", as_user=True)
        checks = [
            self.check("reapply_rc0", cp_reapply.returncode == 0, f"rc={cp_reapply.returncode}"),
            self.check(
                "grant_reapplied",
                st_re == (0, gid, 0o750),
                f"uid={st_re[0]} gid={st_re[1]} mode={mode_octal(st_re[2])}",
            ),
            self.check(
                "state_not_overwritten",
                state_before is not None and state_after == state_before,
                f"before={state_before!r} after={state_after!r}",
            ),
            self.check(
                "service_user_check_ok_again",
                cp_user2.returncode == 0,
                f"rc={cp_user2.returncode} out={cp_user2.stdout.strip()} err={cp_user2.stderr.strip()}",
            ),
        ]
        self.record_case("tracefs.reapply_recovers", checks)

        # Restore original owner/mode and verify.
        cp_restore = helper("restore", "tracefs-restore")
        st_final = stat_triplet(TRACEFS)
        cp_user3 = helper("check", "tracefs-check-after-restore", as_user=True)
        cp_leaf3 = leaf_read()
        checks = [
            self.check("restore_rc0", cp_restore.returncode == 0, f"rc={cp_restore.returncode}"),
            self.check("restore_message", "restored tracefs root owner uid=0 gid=0 mode=700" in cp_restore.stdout, cp_restore.stdout.strip()),
            self.check(
                "original_owner_mode",
                st_final == self.pre_tracefs,
                f"uid={st_final[0]} gid={st_final[1]} mode={mode_octal(st_final[2])} want={self.pre_tracefs}",
            ),
            self.check("state_removed", not TRACEFS_STATE.exists(), f"exists={TRACEFS_STATE.exists()}"),
            self.check(
                "service_user_denied_after_restore",
                cp_user3.returncode != 0 and cp_leaf3.returncode != 0,
                f"check_rc={cp_user3.returncode} leaf_rc={cp_leaf3.returncode}",
            ),
        ]
        self.record_case("tracefs.restore_returns_pre_grant", checks)

        # Restore with no state is idempotent.
        cp_restore2 = helper("restore", "tracefs-restore-no-state")
        st_final2 = stat_triplet(TRACEFS)
        self.record_case(
            "tracefs.restore_idempotent",
            [
                self.check("rc0", cp_restore2.returncode == 0, f"rc={cp_restore2.returncode}"),
                self.check(
                    "nothing_to_restore",
                    "no recorded grant state; nothing to restore" in cp_restore2.stdout,
                    cp_restore2.stdout.strip(),
                ),
                self.check("unchanged", st_final2 == self.pre_tracefs, f"stat={st_final2}"),
            ],
        )

        # Missing group must refuse before creating state or changing tracefs.
        cp_missing = helper(
            "apply", "tracefs-apply-missing-group",
            extra_env={"WARDEN_TRACEFS_GROUP": "warden_missing_group"},
        )
        st_missing = stat_triplet(TRACEFS)
        self.record_case(
            "tracefs.missing_group_refused",
            [
                self.check("rc_nonzero", cp_missing.returncode != 0, f"rc={cp_missing.returncode}"),
                self.check(
                    "actionable_error",
                    "does not exist" in cp_missing.stderr,
                    cp_missing.stderr.strip()[:260],
                ),
                self.check(
                    "no_state_and_unchanged",
                    not TRACEFS_STATE.exists() and st_missing == self.pre_tracefs,
                    f"state_exists={TRACEFS_STATE.exists()} stat={st_missing}",
                ),
            ],
        )

    # ----------------------------------------------------------------- cleanup
    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.say("=== cleanup ===")
        # Ensure tracefs is always restored even after a failed case.
        try:
            if self.installed_helper and TRACEFS_STATE.exists() and HELPER_PATH.is_file():
                env = os.environ.copy()
                env["PATH"] = SAFE_PATH
                cp = self.run([str(HELPER_PATH), "restore"], capture_name="tracefs-cleanup-restore", env=env)
                self.say(f"cleanup restore rc={cp.returncode} out={cp.stdout.strip()} err={cp.stderr.strip()}")
            elif TRACEFS_STATE.exists():
                # Helper missing but state exists: restore directly from state.
                vals = dict(
                    line.split("=", 1)
                    for line in TRACEFS_STATE.read_text(encoding="utf-8").splitlines()
                    if "=" in line
                )
                cp = self.run(
                    [
                        "/bin/mount", "-o",
                        f"remount,uid={vals['uid']},gid={vals['gid']},mode={vals['mode']}",
                        str(TRACEFS),
                    ],
                    capture_name="tracefs-cleanup-mount-restore",
                )
                if cp.returncode == 0:
                    TRACEFS_STATE.unlink(missing_ok=True)
                self.say(f"cleanup fallback restore rc={cp.returncode}")
        except Exception as exc:  # noqa: BLE001
            self.say(f"cleanup restore error: {exc}")
        # Remove installed helper.
        try:
            if self.installed_helper:
                HELPER_PATH.unlink(missing_ok=True)
                try:
                    HELPER_DIR.rmdir()
                except OSError:
                    pass
        except OSError as exc:
            self.say(f"cleanup helper removal error: {exc}")
        # Remove disposable user/group if created here.
        if self.created_user:
            self.run(["userdel", USER_NAME], capture_name="tracefs-userdel")
        if self.created_group:
            self.run(["groupdel", GROUP_NAME], capture_name="tracefs-groupdel")
        if not self.args.keep_work:
            shutil.rmtree(self.work, ignore_errors=True)
        else:
            self.say(f"cleanup: keeping work dir {self.work}")

    def cleanup_verification(self) -> dict:
        checks: list[dict] = []
        try:
            st = stat_triplet(TRACEFS)
            ok = self.pre_tracefs is not None and st == self.pre_tracefs
            checks.append(self.check("tracefs_restored", ok, f"uid={st[0]} gid={st[1]} mode={mode_octal(st[2])}"))
        except Exception as exc:  # noqa: BLE001
            checks.append(self.check("tracefs_restored", False, str(exc)))
        checks.append(self.check("grant_state_absent", not TRACEFS_STATE.exists(), f"exists={TRACEFS_STATE.exists()}"))
        checks.append(self.check("helper_removed", not HELPER_PATH.exists(), f"exists={HELPER_PATH.exists()}"))
        user_left = subprocess.run(
            ["getent", "passwd", USER_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode == 0
        group_left = subprocess.run(
            ["getent", "group", GROUP_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode == 0
        checks.append(
            self.check(
                "temp_identities_removed",
                not user_left and not group_left,
                f"user_left={user_left} group_left={group_left}",
            )
        )
        work_left = self.work.exists() and not self.args.keep_work
        checks.append(self.check("workdir_removed", not work_left, f"exists={self.work.exists()}"))
        rec = {
            "label": LABEL,
            "timestamp": now_utc(),
            "checks": checks,
            "verdict": "PASS" if all(c["ok"] for c in checks) else "FAIL",
        }
        self.write_json("cleanup.json", rec)
        return rec

    # -------------------------------------------------------------------- run
    def run_all(self) -> int:
        rc = self.preflight()
        if rc != 0:
            self.cleanup()
            self.run_log.close()
            return rc
        try:
            self.live_cases()
            self.fixture_cases()
            self.tracefs_cases()
        except Exception as exc:  # noqa: BLE001
            self.say(f"DRIVER ERROR: {exc}")
            import traceback
            traceback.print_exc()
            self.record_case(
                "driver.error",
                [self.check("driver", False, str(exc))],
            )
        finally:
            self.cleanup()
        cleanup_rec = self.cleanup_verification()
        counts: dict[str, int] = {}
        for r in self.results:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        if counts.get("FAIL", 0) > 0 or cleanup_rec["verdict"] != "PASS":
            overall = "FAIL"
        else:
            overall = "PASS"
        summary = {
            "label": LABEL,
            "timestamp": now_utc(),
            "artifact": json.loads((self.out / "ARTIFACT.json").read_text(encoding="utf-8")),
            "verdict_counts": counts,
            "total": len(self.results),
            "cleanup": cleanup_rec,
            "overall": overall,
        }
        self.write_json("results.json", {"summary": summary, "cases": self.results})
        lines = [
            f"label={LABEL}",
            "phase=wave5-os-hardening-tracefs",
            f"total={summary['total']}",
        ]
        lines += [f"{k.lower()}={v}" for k, v in sorted(counts.items())]
        lines += [f"cleanup={cleanup_rec['verdict']}", f"overall={overall}"]
        (self.out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.say(f"=== summary: total={summary['total']} counts={counts} cleanup={cleanup_rec['verdict']} overall={overall} ===")
        self.run_log.close()
        return 0 if overall == "PASS" else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--warden-bin", default="/root/qual/warden")
    ap.add_argument("--verify-script", default="/root/qual/verify_os_hardening.sh")
    ap.add_argument("--tracefs-script", default="/root/qual/warden-tracefs-grant.sh")
    ap.add_argument("--profile", default="/root/qual/warden-os-hardening-profile.toml")
    ap.add_argument(
        "--expected-sha",
        default="9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596",
    )
    ap.add_argument("--keep-work", action="store_true")
    ap.add_argument("outdir")
    args = ap.parse_args()
    return Wave5Live(args).run_all()


if __name__ == "__main__":
    sys.exit(main())
