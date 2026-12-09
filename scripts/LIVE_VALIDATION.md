# Warden BUG-10 live validation runbook

**Status: procedure only — the fourteen scenarios below have not been run on a
live host, and this document is not evidence that they pass.** The collector's
own `selftest` does pass (ten checks over real sockets, including the 401/503/
200 verdicts and the aggregate counters). The in-process tests in
`src/deliver.rs` already cover a burst larger than the queue, a reconnect
inside one process, restart ordering, the spool cap and permanent refusals.
This runbook covers what those tests cannot: the real binary, real sockets, a
real restart, and the heartbeat's persisted sequence.

Run it on a disposable VM. Warden needs root (or `CAP_BPF` + `CAP_PERFMON`);
the collector needs nothing.

## 0. Check the collector itself

```sh
python3 Warden/scripts/live_bridge_check.py selftest
```

Expect `SELFTEST PASS` and exit status 0. If it fails, stop here: the
collector is what every later observation is read through.

## 1. Baseline: one finding, one beat

```sh
mkdir -p /var/tmp/warden-live
rm -f /var/tmp/warden-live/*
python3 Warden/scripts/live_bridge_check.py serve \
    --port 9099 --api-key test-key --secret shared-secret \
    --log /var/tmp/warden-live/run.jsonl &
```

Minimal config for the run:

```toml
mode = "observe"

[bridge]
url = "http://127.0.0.1:9099/api/v1/sentinel/host/"
api_key = "test-key"
host = "lab-01"
timeout_ms = 500
queue_max = 4
spool_path = "/var/tmp/warden-live/bridge_spool.jsonl"
spool_max_bytes = 1048576
backoff_ms = 200
max_backoff_ms = 2000

[heartbeat]
url = "http://127.0.0.1:9099/beat"
interval_secs = 2
secret = "shared-secret"
seq_file = "/var/tmp/warden-live/warden.seq"
```

Start Warden with `--debug` and trigger one finding. Expect:

- Warden: `[HIGH] …`, `heartbeat ok → http://127.0.0.1:9099/beat (seq=N)`, and
  `bridge: uplink healthy — 1 produced, 1 delivered …`.
- Collector: one `post` with status 200 and one `beat` with status 200.

Pass: the finding's `event_id` appears exactly once in the collector log.

## 2. Outage: the spool takes over

Restart the collector so it refuses until a flag file exists:

```sh
kill -TERM %1        # the collector from step 1
rm -f /var/tmp/warden-live/heal
python3 Warden/scripts/live_bridge_check.py serve \
    --port 9099 --api-key test-key --secret shared-secret \
    --fail-until-file /var/tmp/warden-live/heal \
    --log /var/tmp/warden-live/run.jsonl &
```

Trigger more findings than `queue_max` (at least 6) so both the channel and the
overflow-to-disk path are used. Expect:

- Warden: `bridge: delivery failed (… HTTP 503); buffering to disk and backing
  off. The finding is not lost …`, then every 10 s
  `bridge: Sentinel has not accepted N finding(s) — … bytes buffered on disk`.
- Collector: `post` entries with status 503 only.
- `stat -c '%a' /var/tmp/warden-live/bridge_spool.jsonl` → `600`.
- `wc -l` and `grep -c event_id` on the spool agree with the number produced.

Pass: no `LOST` line and no `LOST` count in the shutdown summary, spool mode
0600, every produced finding is on disk exactly once.

## 3. Reconnect: the backlog drains once, oldest first

```sh
touch /var/tmp/warden-live/heal
```

Expect, within `max_backoff_ms` plus one attempt:

- Warden: the 10 s health line stops reporting pending findings; at debug,
  `bridge: uplink healthy — … delivered (N replayed from disk) … 0 waiting on
  disk`.
- Collector: every event_id from the spool appears with status 200, in the
  order the findings were produced.

Then:

```sh
python3 Warden/scripts/live_bridge_check.py summarize \
    --log /var/tmp/warden-live/run.jsonl
```

Pass: exit 0 (`beats_rejected` is 0 and no host's accepted seqs decrease);
`duplicate_deliveries` empty, or non-empty only if a response was lost after
the collector stored the row — at-least-once is the contract, and the repeated
id is what makes it safe.

## 4. Restart replay: the spool survives Warden

Repeat step 2, but before touching `heal`, stop Warden with `SIGTERM`. Expect:

- Warden shutdown: `bridge: N finding(s) (… bytes) are waiting in … and will be
  delivered on the next start — Sentinel has not seen them yet`.
- The spool still holds N lines.

Stop the refusing collector, start one in accept mode, and start Warden again.
Expect:

- Warden startup: `bridge: N finding(s) recovered from … and queued for
  delivery first — they are from an earlier run whose Sentinel uplink failed`.
- Collector: those N ids arrive, oldest first, with no new id substituted.

Pass: every id in the spool is accepted after the restart, and `pending_on_disk`
reaches 0.

## 5. Spool full: loss is loud and it is the newest

On the disposable VM, set `spool_max_bytes = 1024`, keep the collector refusing,
and produce enough findings to exceed it. Expect:

- Warden: `bridge: SPOOL FULL — … of 1024 bytes used, N finding(s) LOST so far,
  most recently …`, and the 10 s `bridge: X finding(s) LOST in the last 10s`.
- Shutdown summary: `… N LOST …` and the `LOST during this run` error.

Pass: the cap refuses the incoming record, keeps the oldest (a missing tail is
a reportable boundary; an evicted middle is a silent hole), and the loss is
reported rather than inferred.

## 6. SIGHUP: restart-required fields are named, never printed

Change only `[bridge] api_key` in the running config and send `SIGHUP`. Expect:

- `SIGHUP: …` applied summary, plus a `warn` naming `[bridge] api_key` and
  saying a restart is required.
- The old and new key values appear **nowhere** in the log.

Change `[enforce] arm` (or a detector section) and reload: it is applied, and
the warning is absent.

Pass: field names only for `[bridge]`/`[heartbeat]`, applied sections in the
summary, secrets absent from the journal.

## 7. Heartbeat: MAC, climb, restart

With `secret` set, the collector rejects a bad or missing MAC and a `seq` that
does not strictly climb. During the run:

- `stat -c '%a' /var/tmp/warden-live/warden.seq` → `600`.
- After a Warden restart, the first accepted beat's `seq` is greater than the
  last accepted before the restart, and no collector entry has status 401.
- `summarize` exits 0.

If `seq_file` is unwritable, Warden warns `the beat sequence is NOT being
persisted`; after a restart the collector may reject beats until the sequence
climbs past what it already accepted. That is the designed anti-replay
behaviour, and the warning is the evidence that it is a local persistence
fault, not an outage.

## 8. Signal filter: `kill -0` is not a takedown

Status: **procedure only — not run in this round.** It verifies the filter added
to `security_task_kill` (sig ≤ 0 and kernel-sentinel `info` are ignored).

1. Start a target that will not exit early: `sleep 300 & victim=$!`.
2. Protect it by identity, not by comm alone, in the run config:

   ```toml
   [[protect.targets]]
   comm = "sleep"
   ```

3. Start Warden on that config and wait for startup.
4. Probe permission only: `kill -0 "$victim"`.
   Expect: **no** `endpoint:self_tamper` line. Before the filter, this probe was
   reported as an attempt to kill a protected process.
5. Positive control: `setsid /bin/kill -TERM "$victim"`.
   Expect: one `endpoint:self_tamper` line, `action=Observed` in observe mode,
   with the W2K-04 delivery suffix: `takedown attempt: pid P (comm) sent SIGTERM
   to protected pid V via kill`. The summary string gained `via <class>` in this
   stage, so a grep pinned to the old wording stops matching — use
   `takedown attempt:` as the anchor.

The positive control uses `/bin/kill` under `setsid` on purpose: bash's `kill`
builtin sends from the shell, which is the victim's parent, and a parent's
signal to its child is reported as supervision rather than a takedown (see the
signal-lineage change). A takedown test needs a sender that is not the parent.

What this does not cover: which user call delivered the signal, and whether the
victim aimed it at itself. Both are §14. The sentence that used to sit here —
that "a signal carrying a real siginfo with `SI_KERNEL` is still reported,
because distinguishing it needs a guarded `si_code` read" — was wrong in the
direction that mattered: a kernel-generated signal never reaches
`security_task_kill` at all, so no guarded read was ever going to see one.
`check_kill_permission()` returns before the hook unless `si_fromuser(info)`
holds, and `SI_FROMUSER` is `si_code <= 0`; the OOM killer and every
synchronous fault (`SEGV_*`, `BUS_*`, `FPE_*`, `ILL_*`) take paths that do not
call this hook. The crash Warden used to be at risk of misjudging is a
self-termination, not an outside `SI_KERNEL` delivery — §14.

## Evidence to attach

- The collector's shutdown summary and `summarize` output with its exit code.
- The Warden journal lines quoted above (outage, SPOOL FULL, recovered from
  disk, SIGHUP field names, shutdown summary).
- `stat` of the spool and `seq_file`.
- The spool line count after the outage and after the drain.

## 9. Ring loss is attributed per sensor

Status: **procedure only — not run in this round.** It verifies W2K-14: both
counter maps carry one slot per event kind, and the journal names the sensor
instead of reporting a bare total.

1. Run Warden with `RUST_LOG=debug` so the clean-tick line is visible.
2. Produce load on ONE sensor: a tight loop of `fork+exec` (e.g. `while :; do
   /bin/true; done`) drives `exec`; a loop of `kill -0 <pid>` on a protected pid
   drives `signal`.
3. Expected on an unloaded ring (debug line): `ringbuf: clean — N received, 0
   dropped … (M record(s) submitted by the kernel since start)` with M growing on
   the sensor being driven.
4. Expected under a deliberately overflowing ring (warn line): `ringbuf: … DROPPED
   … (worst: exec (K since start))` — the name must be the sensor driven in step 2.
   A `worst:` naming a different sensor means the kernel's index and the reader's
   `Kind` have drifted.
5. A sensor whose `submitted` slot stays at 0 for the whole run while its hook
   should be firing is the second half of W2K-14: a dead sensor and a quiet host
   are now different observations.

## 10. A recycled protected pid does not claim a takedown

Status: **procedure only — not run in this round.** It verifies W2K-10: the
signal/ptrace judges compare the target's live start time against the identity the
kernel map was written from, and silence only a *proven* change of hands.

1. Run Warden with `RUST_LOG=debug` and add a short-lived, deliberately matchable
   victim: `comms = ["sleep"]` under `[protect]`, then `sleep 20 &`. Note its pid.
2. Within the same 10 s refresh window (before the tick rewrites the map), kill
   that `sleep` and force pid reuse fast enough to land on the freed number — the
   cheap way is a loop of short-lived children (`for i in $(seq 1 200000); do
   /bin/true & wait; done`) on a host with a high `kernel.pid_max`; the number is
   handed out sequentially, so the freed pid comes round.
3. Signal whichever process now holds that pid: `kill -TERM <pid>`.
4. Expected: **no** `endpoint:self_tamper` in the journal, and one debug line
   naming the recycling — `detect: pid <pid> is still in the kernel's protected
   map but now starts at <live>, not the recorded <recorded>`. If the finding
   appears, the recorded set was not refreshed alongside the map.
5. Control, and the one that matters: `kill -TERM` the *live* `sleep 20` from step
   1. The finding must appear even though the victim is gone by the time the ring
   drains — a start time that cannot be read is never treated as innocence. A
   silent step 5 is a fail-negative and means this change went too far.
6. Second control: point the signal at the protected pid while it is still alive
   and unrecycled. Fires, unchanged from before.

## 11. A peer that does not speak HTTP cannot claim a delivery or a beat

Status: **procedure only — not run in this round.** It verifies W2K-17: both
status-line parsers now require `HTTP/<version>` at the very start of the line and
a code of exactly three ASCII digits (RFC 9112), because the lenient version read
`proxy 200 OK` — or any banner carrying a bare `200` — as a successful delivery
and dropped the record from the spool.

1. Point `bridge.url` and `heartbeat.url` at a listener that answers with a
   banner rather than a status line:
   `python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",9099));s.listen(8);
   while True:
       c,_=s.accept();c.recv(65536);c.sendall(b"nginx is alive 200 OK\r\n\r\n");c.close()'`
2. Generate one finding and wait for a beat.
3. Expected: Warden logs the delivery as **transient** (`unparseable response:
   not an HTTP status line: …`) and keeps the record in the spool; the heartbeat
   logs `no HTTP status line in response`. The collector-side banner must never
   produce `heartbeat ok` or a drained queue. Retry — not loss — is the correct
   outcome, because Sentinel deduplicates on the event id.
4. Control: repeat with a conforming responder
   (`printf "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"`). Both must now
   succeed. If step 3 succeeded instead, the strictness is not in the binary you
   are running; if step 4 failed, the parser is too strict for this edge and a
   real collector would silently stop accepting findings — report it either way.
5. Boundary worth a look while you are here: a `Content-Length` that lies, or a
   status line split across two TCP segments (send 9 bytes, sleep, send the rest).
   The reader must still decide from the first complete line only.

## 12. A renamed copy of a shell is caught by where it came from

Status: **procedure only — not run in this round.** It verifies W2K-15: the exec
rule matches the identity the kernel owns (resolved `/proc/<pid>/exe`, then the
path the `execve` tracepoint reported, then `comm`), and a binary executed out of
a world-writable staging directory inside the app cgroup is reported even when no
shell name appears anywhere in the event.

Premises measured on this (unprivileged) host, which is what shapes the scenario:

| what was exec'd | `comm` the kernel reports | `/proc/self/exe` resolves to |
|---|---|---|
| `cp /bin/bash /tmp/w2k15-probe` | `w2k15-probe` | `/tmp/w2k15-probe` |
| `ln -s /bin/dash deploy-task` | `deploy-task` | `/usr/bin/dash` |
| `cp /bin/bash /tmp/abcdefghijklmnopqrstuvwxyz` | `abcdefghijklmno` (15 bytes) | `/tmp/abcdefghijklmnopqrstuvwxyz` |

`comm` is the invoked file's name, truncated, and never the shell's — so the old
comm-only list was blind to all three rows. Row 2 is caught by the resolved exe,
rows 1 and 3 only by the staging location.

1. In a throwaway container or a systemd unit whose cgroup matches
   `[app] cgroup_contains` (never the running production unit), run
   `cp /bin/bash /tmp/w2k15-probe && /tmp/w2k15-probe -c 'sleep 5'`.
2. Expected: one `endpoint:process_creation` finding with
   `reason = "untrusted_exe_location"`, `severity = medium`,
   `staged_path = "/tmp/w2k15-probe"`, and **no responder action** even with
   `respond.kill_reverse_shell = true` — the process must still be alive after
   the finding. Medium-and-silent is the whole point: an unexplained exec is not
   a proven shell.
3. Control A (the identity half — the symlink row above): from the same cgroup,
   `ln -s /bin/dash /usr/local/bin/deploy-task && /usr/local/bin/deploy-task -c
   'sleep 5'`. Expected: `reason = "shell_in_app_cgroup"`, `severity = high`,
   `matched_by = "exe"`, `matched_name = "dash"`. If it reports only
   `untrusted_exe_location` or nothing, the readlink is not reaching the judge
   (check that `/proc` is not mounted `hidepid=` inside that unit) — that is a
   fail-negative on the exact case this stage added.
4. Control B, and the one that matters: the same copy executed from an installed
   path (`cp /bin/bash /usr/local/bin/svc-agent && /usr/local/bin/svc-agent -c
   'sleep 5'`). Expected: **no finding at all** — attribution plus an innocent
   name outside the staging list is not evidence, and this is the documented
   residual gap. If it fires, the prefix list is wrong; if you *wanted* it to
   fire, the rule is not comprehensive and the README must not claim it is.
5. Suppression check: put the actor's real resolved exe in
   `[app] exe_allowlist`, reload with SIGHUP, repeat step 1. Expected: quiet for
   the location rule. Two controls on the same edit: the step-3 symlink must
   **still** report (the allowlist suppresses location only, never a shell name),
   and a *different* process that renames its comm to that allowlisted string
   (its readlink still points somewhere else) must still report, because the
   match is on the readlink, not on comm.
6. Volume check before anyone deploys this: run a normal startup of the app in
   the same cgroup and count `untrusted_exe_location` findings. Pip installs,
   build scripts and unpacked helpers all legitimately come out of `/tmp`. A rule
   that fires on boot is a rule the operator will mute, so measure it here first.

## 13. The ring is the size the operator asked for, and enrichment is not four reads per event

Status: **procedure only — not run. The load-path half (steps 3–6) needs
`CAP_BPF` and is UNVERIFIED on this host.** Steps 1–2 run unprivileged and *were*
run here; their outputs are recorded below, and they are the only part of this
stage that is evidence rather than procedure.

W2K-13 changed two costs that were both fixed at build time: the 256 KiB events
ring, and the four `/proc` reads (`stat`, `cmdline`, `cgroup`, `exe`) taken for
*every* record before a rule ever looked at it. Neither is now policy in
`[runtime]` — but a knob nobody verified is a knob that can lie, so the ring has to
be measured in the kernel's own bookkeeping, not in the log line.

Measured on this (unprivileged, 4 KiB-page) host:

| what ran | what it printed |
|---|---|
| `ring_size_kib = 200` in a throwaway config | refused at load: 200 KiB rounds to 256 KiB on this host's pages, "Say 256 instead" |
| `ring_size_kib = 0`, `= 32`, `= 17408` | refused (outside 64–16384 KiB) |
| `ring_size_kib = 1024` | accepted, `--check` prints `1024 KiB requested, 1024 KiB on this host's 4096-byte pages` |
| `enrich_cache_ms = 5001` | refused; `= 0` accepted and means "no cache" |
| `strace -e trace=openat,readlink` over 51 same-process events | **204** `/proc` ops with `enrich_cache_ms = 0`, **54** with the default 100 (51 `stat` + one each of `exe`/`cmdline`/`cgroup`) |

1. On a 4 KiB-page host, `warden --config /tmp/ring-200.toml --check` must exit 1
   and print the rounding refusal (`ring_size_kib = 200 would not be the ring
   Warden gets… Say 256 instead.` — verified on this host, including the exit
   status). Then the same file with `ring_size_kib = 1024`: `--check` must print
   both the requested and the on-host capacity. Record the line — on a 64 KiB-page
   host the same 1024 must still print 1024, while 96 becomes 128 and is refused
   here rather than silently resized.
2. Run with `[runtime] ring_size_kib = 1024` and grep the startup journal for
   `events ring buffer: 1024 KiB`. That line is read *back* from
   `MapData::info()` after the load, so it is the kernel's answer and not a
   restatement of the config — but confirm it independently:
   `sudo bpftool -j map list | python3 -c 'import json,sys;
   print([m for m in json.load(sys.stdin) if m.get("name")=="events"])'`.
   Expected `max_entries: 1048576`. **If it says 262144, the override did not
   apply** and the whole stage is a config that changes nothing — that is the
   finding this step exists to catch, and it is exactly the unverified claim.
3. Prove the knob does the job it was added for, on the same host, before quoting
   any drop ratio. With `ring_size_kib = 64`, generate a connect or unlink storm
   (§9's generator) and read the per-sensor drop warning; repeat at 1024. Expected:
   fewer drops at the larger ring. Report the two counts, not a verdict of
   "eliminated" — the ring is lossy by contract and a big enough storm still
   overflows it, which is why the warning tells you to mute the noisiest sensor
   rather than grow the buffer forever.
4. SIGHUP split, both directions: raise `ring_size_kib` and reload — the journal
   must say it was **not** applied and name the live value, because the size is
   fixed when the map is created. Change `enrich_cache_ms` and reload — the
   "applied" line must name the new `runtime (enrich cache = … ms)`. A reload that
   silently kept the old ring is the failure mode this table row was written for.
5. Cost on the live host (this is what step 1–2 of §8 could not see): while a
   known number of events flow, `sudo strace -f -e trace=openat,readlink -p
   $(pgrep -x warden)` for a fixed window and divide the `/proc` operations by the
   events received in the same window (the journal's `received` counter). Expect
   ~4 per event at `enrich_cache_ms = 0` and ~1 per *process* per window at 100.
   The in-process `enrich_fetches`/`enrich_hits` counters assert this in
   `src/detect.rs` tests; they are **not exposed on the journal or the bridge**, so
   a live operator can only see the effect through strace. If this stage is ever
   revisited for observability, that is the gap.
6. The bypass has to hold under real churn: in the app cgroup, run
   `sh -c 'for i in $(seq 300); do /bin/true; done'` with `enrich_cache_ms = 100`.
   Every `execve` must re-read (the rule is `Kind::Exec` is never served from
   cache), so findings must name the freshly executed image, not the previous one.
   Then the accepted staleness, in the open: within the window, an actor that
   overwrites its own `argv` or is moved between cgroups is reported with the
   evidence from before the change. No rule keys on `cmdline`, and `cgroup`
   membership is re-checked by the protect refresh, so the lag costs precision on
   descriptive fields only — but confirm on a live host that no finding you care
   about depends on a field that can be 100 ms old, and lower the window if one
   does.

## 14. The delivery class and the self-termination judgement

Status: **procedure only — not run in this round, and UNVERIFIED on this host.**
This host refuses unprivileged BPF loads (`kernel.unprivileged_bpf_disabled =
2`, no non-interactive sudo for the privileged tests), so the BPF half below is
the kernel's behaviour as read from source and measured with `strace`, not a
Warden observation. The userspace half — the decode, the judgement, the ABI
round-trip — is covered by unit tests and by
`tests/signal_delivery_abi.rs`, and those are the only evidence this stage
currently has.

What is being verified: the SIGNAL record now carries the `si_code` **class** in
`aux2` bits 2..5 — a 4-bit class rather than the raw number, because the number is
partly attacker-chosen. `si_code_reserved_to_kernel()` (`si_code >= 0 || si_code ==
SI_TKILL`) is enforced only when the target is *not* the sender, so a process can hand
`rt_sigqueueinfo` any code for a signal aimed at itself — measured, as expected, that
128, 1, 0, -1 and -6 are all accepted there — while the same call aimed at another
process is refused with EPERM for every reserved number (0, -6, anything positive) and
admits -1..-5 freely. The class table maps whatever it cannot place, positive codes
included, to `kill`: the attack class. A lethal signal whose `actor_pid == target_pid`
becomes a Medium self-termination with the responder withheld — except on the
`aio_or_usb` class, where that equality proves nothing about who aimed it — and an
outside actor stays Critical exactly as before. No record is silenced.

Run with a throwaway protected target — never the live guardian or the signer:

```toml
mode = "observe"

[[protect.targets]]
comm = "sleep"
```

1. **External, plain `kill`.** `sleep 600 & victim=$!`, then from a process that
   is not its parent: `setsid /bin/kill -TERM "$victim"`.
   Expected: `takedown attempt: pid P (…) sent SIGTERM to protected pid V via
   kill`, severity critical, class `kill` (that is `si_code == SI_USER == 0`).
2. **Self-termination, the judgement that changed.** Make the victim kill
   itself: `sh -c 'exec -a sleep-measured "$0" …'` is fiddly, so the clean form
   is a tiny C probe copied to a throwaway path and protected by that comm —
   `kill(getpid(), SIGTERM)` in step 2a and `abort()` in step 2b.
   Expected for both: severity **medium**, `reason=self_termination`, and the
   summary `protected pid V aimed SIGTERM at itself via kill — a self-termination,
   not an outside takedown` (step 2b: `SIGABRT … via tkill`). **`wants_kill`
   must be false even with `respond.kill_takedown_attacker = true`** — in enforce
   mode, confirm the victim is not signalled by Warden.
   A process that raised its own alarm is already on its way out; killing the
   pid afterwards can hit whatever recycles the number.
3. **The classes an outside actor uses.** Same protected target, sender neither its
   parent nor itself (same uid, or the sends are refused before the hook):
   - `sigqueue(3)` → `via sigqueue` (`SI_QUEUE`, -1);
   - a probe calling `tgkill(victim_pid, victim_tid, SIGTERM)` → `via tkill`
     (`SI_TKILL`, -6). This number cannot be forged across processes:
     `si_code_reserved_to_kernel()` treats -6 (and every non-negative code) as
     kernel-only, and the sigqueue syscalls enforce it whenever the target is not the
     sender;
   - `rt_sigqueueinfo(victim, SIGTERM, info)` with `info.si_code` set by hand to -2,
     -3, -5 → `via timer_claimed`, `via mqueue_claimed`, `via sigio_claimed`. These are
     the disguise cases the naming is honest about: no real timer expiry, `mq_notify`
     or fasync delivery can produce a record here, so one naming a mechanism means a
     sender chose that number;
   - the same call with `si_code = -4` → `via aio_or_usb`, and — the one asymmetry in
     the rule — a **-4 record aimed at the sender's own pid keeps the attack tier too**,
     because the kernel's only in-tree -4 send (`kill_pid_usb_asyncio`) calls the hook
     from a completion context where the pid beside the record names no sender.
   Expected for every one of them: the class string appears verbatim in the summary and
   in `detail.delivery`, severity stays critical and `wants_kill` stays true with
   `respond.kill_takedown_attacker = true`. Nothing about the class softens an outside
   attack; it only ever says *how*.
4. **A real crash, and a real timer, produce no signal record — both are claims to
   test.** Make a throwaway protected probe dereference a null pointer, and confirm the
   journal has **no** `endpoint:self_tamper` line for that death. `strace` on the same
   probe shows no signal syscall at all: the fault is delivered by the arch code, never
   through `security_task_kill`. Then arm the other unreachable one deliberately —
   `timer_create` with `SIGEV_SIGNAL` aimed at the protected victim, wait for the expiry
   — and expect the same silence, because `posixtimer_send_sigqueue()` queues the
   signal without consulting `check_kill_permission()`. Do not confuse either with
   `kill -SEGV <pid>`, which *is* a user send (`SI_USER`) and must still record — that
   is the control inside this step, and a synthetic SIGSEGV that goes unrecorded means
   the hook's own filter went too far. If a genuine crash or a genuine timer expiry
   *does* produce a record here, this stage's reading of the hook's reach is wrong and
   has to be re-read from the kernel source, not patched around.
5. **The unreadable case stays an attack.** A record whose class bits are 0 is
   `kill` by definition — class 0 doubles as the default when the `si_code` read
   fails — and an out-of-range class (7) makes the whole record undecodable, so
   it is dropped by the decoder with the ring's own accounting, not silently
   reinterpreted. There is no way to exercise the first on a live host without
   tampering with the ring; the second is asserted in
   `tests/signal_delivery_abi.rs` and `src/events.rs`'s fuzz corpus.
6. **What the backend sees.** A self-termination arrives as
   `endpoint:self_tamper` with `severity=medium` and `detail.reason =
   "self_termination"` — deliberately *not* a new event type, because Sentinel's
   `SUBMITTABLE_HOST_EVENT_TYPES` allowlist rejects an unknown label for the
   entire batch and Warden would then drop the finding permanently. Confirm with
   the §0 collector (`live_bridge_check.py`) that the line is accepted, and keep
   §14's finding in the same category as every other signal finding when you
   aggregate.

## 15. The network record says what it was dialed *with*

Status: **procedure only — no record below was produced by Warden.** The dev host
refuses unprivileged BPF loads (`kernel.unprivileged_bpf_disabled = 2`, no
non-interactive sudo). One step has since been answered on the deployment kernel, and it
is the one that can fail a whole deploy: step 1's load check — `bpftool prog loadall` of
the stage-13 object returned 0 on `6.12.107+deb13-amd64`. Steps 2–9 remain UNVERIFIED
there and everywhere else. What *is* covered:
the decode and the finding detail (`src/events.rs`, `src/detect.rs` unit tests) and
the four-file ABI chain (`tests/network_abi.rs`, which parses `bpf/warden.h`,
`bpf/warden.bpf.c` and `src/events.rs` as text). Those prove the userspace half
agrees with the documented packing; they do not prove the kernel wrote the bytes,
which is what this section is for.

What is being verified: CONNECT and LISTEN now pack `aux2` as family in bits 0..15
plus the socket's `sk_protocol` in bits 16..23, read with
`BPF_CORE_READ(sk, sk_protocol)`. The reason it is read off the socket rather than
inferred is N-01: a UDP dial to `203.0.113.9:53` and a TCP one to the same endpoint
used to arrive byte-identical, so no flow contract column could be filled and no
policy could tell a resolver from a tunnel. Two rules have to survive the run
unchanged, because both are things a future edit can quietly break:

- **Append-only.** A record from the previous object carries 0 in the high byte and
  must still decode — family right, transport *absent*.
- **Absence is not a value.** 0 is also a legal `sk_protocol` (`IPPROTO_IP` on a raw
  socket), so both cases render as `null` in the finding, never `"other"` and never
  `"tcp"` by default.

Config for the run — the app cgroup must be named or the network axis is judged
against nothing (§12's throwaway container or unit, never the production one):

```toml
mode = "observe"

[app]
cgroup_contains = ["/warden-net-probe"]

[network_rules]
allow_loopback = true
```

1. **The object loads on the kernel you are about to deploy to.** Start with this,
   because it is the step that can fail the whole agent: `sk_protocol` is a CO-RE
   relocation, and `Loaded::attach` propagates the first program-load error, so on a
   kernel whose `struct sock` does not expose that member Warden exits instead of
   running without the network sensor. Either `sudo env "PATH=$PATH" make
   test-privileged` (its `tests/ring_size_override.rs` loads all twenty programs,
   which is the verification the kernel performs) or run the agent briefly in
   observe mode. Pass: it reaches the event loop. Fail with a CO-RE relocation
   message naming `sk_protocol`: **do not deploy this object to that kernel**, record
   the kernel version here, and treat N-14 (per-sensor degradation, so an
   observational field cannot take the agent down) as the prerequisite rather than a
   later improvement.
2. **UDP egress.** In the probe cgroup: `nc -u 203.0.113.9 53` (RFC 5737
   documentation space — nothing leaves the host, and the connect still reaches
   `security_socket_connect` because the hook runs at the entry, before any
   result). Expected: one `endpoint:network_connect` with `detail.protocol = "udp"`,
   `dest_ip = "203.0.113.9"`, `dest_port = 53`, `reason = "egress_not_allowlisted"`.
3. **TCP egress, same endpoint.** `nc 203.0.113.9 53`. Expected: the identical
   destination and port with `protocol = "tcp"` — the two records differ in exactly
   one field, which is the whole point of the stage. If 2 and 3 produce the same
   `protocol`, the read is not reaching the record: check that the object was
   rebuilt (`make bpf` prints `built bpf/warden.bpf.o`, not `bpf object is current`
   after a source edit) before suspecting the decoder.
4. **ICMP.** `ping -c1 203.0.113.9`. Expected on this host's tooling: `protocol =
   "icmp"` (an unprivileged ping socket is `IPPROTO_ICMP` either way, raw or
   `SOCK_DGRAM`). A `null` here is not a bug: if your `ping` resolves through
   `AF_NETLINK` or the sensor bailed on a non-INET family, no CONNECT record with a
   decoded destination exists at all — say which you got rather than assuming.
5. **A listener, from the kernel rather than from the contract.** In the probe
   cgroup: `nc -l 0.0.0.0 4444`, then connect to it from outside. Expected: one
   `endpoint:listen` with `bind_port = 4444` and `protocol = "tcp"`. The stage's
   honest claim is that the number is *read*, not that listeners are ever TCP:
   `listen(2)` implies `SOCK_STREAM`, and the program still asks the socket.
6. **An unusual transport, and how far the hook actually reaches.** A `SOCK_RAW`
   socket with a hand-picked protocol (`python3 -c 'import socket;
   socket.socket(socket.AF_INET, socket.SOCK_RAW, 99).connect(("203.0.113.9", 0))'`,
   needs `CAP_NET_RAW`). This step carries two questions, and only one of them is
   about this stage: if a record arrives, its `protocol` must be `"other"` — a named
   non-zero number the decoder could not place, which is exactly what separates it
   from the `null` of step 7. Whether a record arrives at all is a claim
   `SECURITY.md` has always made loosely ("raw sockets are not seen at all") and
   nobody has measured: the hook sits on `security_socket_connect`, so a *connected*
   raw socket plausibly does reach it. Both results are information — record which
   you got, and if it is the second one, the sentence in `SECURITY.md` needs the
   measurement attached to it rather than the assumption.
7. **The append-only half, as far as a live host can prove it.** You cannot make the
   current agent emit a pre-stage-13 record — the object is embedded in the binary,
   so the old and new shapes never coexist in one artifact. What you *can* check on a
   host that has just been upgraded is that nothing regressed: steps 2–5 all keep
   producing destinations, and the agent reports them with a transport. The old-shape
   record itself is pinned in `src/events.rs`
   (`a_record_from_before_the_field_existed_keeps_its_family_and_claims_nothing`) and
   in `tests/network_abi.rs`, and it stays **UNVERIFIED on a live host by design** —
   claiming otherwise would mean inventing a wire format to feed the decoder, and
   then the test would only prove the invention round-tripped.
8. **The posture line, before you trust any of it.** `warden --check` prints
   `network coverage: egress=judged|OFF, listeners=judged|OFF (app cgroup matchers: N)`
   plus the warning naming the flag when an axis is OFF. Run it on the *real* config:
   an empty `[app].cgroup_contains` with the default `app_egress_only = true` means
   every CONNECT read is discarded after the kernel emitted it, so a host whose
   coverage line says `OFF` has no egress evidence whether or not the transport byte
   is correct. That is N-11, and it is the check that makes steps 2–6 meaningful.
9. **What the backend sees.** The transport rides inside `detail` of the existing
   `endpoint:network_connect` / `endpoint:listen` finding — deliberately not a new
   `event_type`, for the §14 step 6 reason (`SUBMITTABLE_HOST_EVENT_TYPES` refuses an
   unknown label for the whole batch, and a `Permanent` batch is dropped, not
   spooled). Confirm with the §0 collector that `detail.protocol` arrives as the
   string, not as an integer or a name. Warden still pushes **no** NDR flows, so
   `/ndr/` is unchanged by this stage and a process identity still has nowhere to go
   there (N-07).

## 16. The dial's verdict: what the connect actually did

Status: **procedure only — the shipped pair has never been run through Warden's own
ring buffer.** Unlike §14 and §15, part of the ground truth here *has* been measured on
the deployment kernel, but not by Warden: a throwaway kprobe/kretprobe pair on
`__inet_stream_connect` (the full method and tables are §42 of
`EVALUATION-AND-FIXES.md`) recorded that both halves attach and fire, that a blocking
dial returns a terminal code (`0` ×500 and `-ECONNREFUSED` ×500 to a live and a dead
listener), that a non-blocking dial returns `-EINPROGRESS`, that entry and exit fired
exactly as often with zero stash misses, and that 116 of 128 stream connects in a
60-second production sample were the in-flight shape (90.6%). That is evidence about
the *kernel's* answer. None of it is evidence that Warden's programs stamp, submit,
decode or report it — which is what this section exists for. What the repo does cover:
the decode and the rejection of an unknown outcome number (`src/events.rs` unit and
property tests), the cross-file chain from the C enum to the decoder to the consumer
(`tests/connect_outcome_abi.rs`, six tests, plus `tests/network_abi.rs`, seven), and
the fact that `judge` deliberately produces **no finding** for kind 13.

That last point changes what "verified" looks like on a live host, so say it before the
steps: a verdict is not a finding. `grep journalctl for endpoint:…` will show nothing
new, ever. The surface is the debug line

```
egress verdict: pid 4123 (nc) dialed 127.0.0.1:4444 -> established (conn_state=S1)
```

and the ratio at the end of the periodic `ringbuf: clean` line. Both need `--debug` (or
`RUST_LOG=debug`).

Config: the same §12 throwaway container or unit as §15 (`[app] cgroup_contains =
["/warden-net-probe"]`, `mode = "observe"`, `allow_loopback = true`). The loopback
allowlist matters here only for findings — the verdict sensor is not policy-gated, so a
loopback dial still gets a verdict line while its CONNECT stays unjudged, and that
asymmetry is step 2's control.

1. **The symbol is attachable at all, before anything else.** `grep -c
   ' __inet_stream_connect$' /proc/kallsyms` must be 1. This is a larger N-14 exposure
   than §15 step 1: `sk_protocol` is a BTF member question, while `__inet_stream_connect`
   is an *internal* function — not an exported API, no stable-name guarantee, and a
   plausible inlining target. A kernel that does not have it under that name makes
   `Loaded::attach` return an error and Warden exits rather than run without the verdict
   sensor. Then load: `sudo env "PATH=$PATH" make test-privileged`
   (`tests/ring_size_override.rs` now loads all twenty programs) or run the agent briefly
   in observe mode. Pass: it reaches the event loop and the startup line names
   `connect_result` among the attached sensors. Fail: record the kernel version here and
   treat N-14 (per-sensor degradation) as the prerequisite for deploying this stage to
   that kernel, not as a later improvement.
2. **A verdict that exists.** In the probe cgroup, `nc -l 127.0.0.1 4444` in one shell
   and `nc 127.0.0.1 4444` in another. Expected: one `egress verdict: … -> established
   (conn_state=S1)` line, and — because of `allow_loopback` — **no**
   `endpoint:network_connect` finding for the same dial. That pairing is the check: if
   the verdict line appears with a finding for a loopback dial, the verdict has been made
   a judgement, which it deliberately is not. If no verdict line appears while §15's
   CONNECT record does, go to step 6 before suspecting the decoder.
3. **A refusal, from the transport rather than from a timeout.** `nc 127.0.0.1 4445`
   with nothing listening. Expected: `-> refused (conn_state=REJ)`. `REJ` is the state
   the platform's own vocabulary uses for this shape
   (`Backend/sentinel/ndr/records.py:102 FAILED_CONN_STATES`), and `refused` is the label
   an operator can act on; a `timeout` here instead would mean the retval is being read
   after the socket has already been retried, or the truncation in the return probe is
   wrong for this kernel's register shape.
4. **A locally-generated failure, and the mapping decision it tests.** `nc 192.0.2.1 53`
   to a network with no route. Expected: `-> unreachable` with **no** `(conn_state=…)`
   suffix. The missing suffix is the point, not a gap: `ENETUNREACH`/`EHOSTUNREACH` can
   be produced by the local routing decision without a single packet leaving the host, so
   it is not evidence of any Zeek flow state and mapping it would be a fabrication. If
   the line *does* print a conn_state, `ConnectOutcome::conn_state_hint` changed — move
   the assertion in `the_conn_state_mapping_names_only_states_this_hook_can_prove`
   together with the reason, never the number alone.
5. **A real timeout, if you can arrange one.** `-> timeout (conn_state=S0)` needs a dial
   whose SYNs are *dropped* (a filtered address on a path you control), and it takes the
   full connect timeout — roughly two minutes. This is the least-verified row of the
   mapping: the throwaway probe never produced `-ETIMEDOUT` either, so nothing in the
   repo has ever seen it arrive. If you cannot arrange a silent drop, write "not
   attempted" here. Do not substitute step 3 for it — a refusal and a timeout are the two
   shapes a responder would treat differently.
6. **The coverage gap, which is the step that makes the others readable.** In the probe
   cgroup: `python3 -c 'import socket; s=socket.socket(); s.setblocking(False);
   print(s.connect_ex(("203.0.113.9", 53)))'` — it prints `115` (`EINPROGRESS`).
   Expected: a CONNECT record (§15 step 3 shape) and **no** verdict line, because an
   in-flight dial has no outcome yet and recording "unknown" as a category is exactly
   what this ABI refuses. Now read the periodic debug line:
   `ringbuf: clean — …; N of M dial(s) had a terminal verdict`. `N < M` is the normal
   shape on any host whose clients use connect-with-a-timeout, and `warden --check`
   prints the rule before the service starts. What this step distinguishes is "expected"
   from "the kretprobe never fired": `N == 0` across a run that contains step 2 and step
   3 is the second one.
7. **Datagram dials, the structural half of the same ratio.** `nc -u 203.0.113.9 53`
   gives a CONNECT record with `protocol = "udp"` and no verdict, because
   `connect(2)` on a datagram socket only sets a tuple and the verdict probe sits on the
   *stream* path. This is why step 6's ratio is lower on a resolver-heavy host than the
   90.6% in-flight figure measured for stream connects, and why the `--check` line names
   both causes rather than one.
8. **Pairing and identity.** One dial, two records: the verdict's pid, comm, destination
   and port must agree with the CONNECT record for that same dial. The stash is keyed by
   the dialing thread's full `pid_tgid` and the actor fields are filled on the way out, so
   a mismatch means the return probe answered to a different task than the entry probe
   stashed for — a thread-reuse bug, and the only kind this keying can have.
9. **Draining on a mute — code-pinned, and here is the live version.** There is no
   config knob: `set_connect_result_emit` is called once, with `true`, and nothing ever
   sets it to false, so `the_stash_is_drained_even_when_the_sensor_has_been_muted` has
   never been exercised by a running agent. Against a *throwaway* Warden (never the
   production service — this writes into the live object's map) you can force the gate:
   `sudo bpftool map update name runtime_cfg key hex 0a 00 00 00 value hex 00 00 00 00`
   mutes slot 10, `value hex 01 00 00 00` re-enables it. Expected: dials during the mute
   still produce CONNECT records and no verdicts, and after re-enabling the *next* dial
   gets a verdict — no verdict from an earlier, muted dial appears. `sudo bpftool map
   list | grep runtime_cfg` first; if the name is not there, skip the step rather than
   guess at a map id.
10. **What the backend sees: nothing, on purpose.** The verdict is not a finding and not
    an NDR flow, so the §0 collector must show no new `event_type` and `/ndr/` must be
    unchanged. That is the same §14 step 6 hazard in reverse — an unannounced label would
    be rejected for the whole batch — and it is also why the consumer for this stage
    (F-38.1: the flow contract gaining a real state column, N-07: process identity in
    `/ndr/`) stays the owner-gated next step. A run that ends with the verdict in the
    journal and nowhere else is the expected result of stage 14, not an incomplete one.
11. **Cost, which this stage does not claim.** The one attempt to measure the pair's
    overhead on the deployment kernel was invalid — the box was sitting at load average
    5.03 during the sample, so the deltas were indistinguishable from the noise and no
    number was recorded. `README.md` and `DESIGN.md` state no cost figure for this sensor,
    and none should be added from this runbook unless it is measured on an idle host with
    a counted dial loop.

## 17. The pull path: what `/proc/net` knows that no hook ever told Warden

Status: **the userspace half has been run live, unprivileged, on the build host AND
as root on the deployment host; the periodic tick inside a running agent is
UNVERIFIED everywhere.** This is the first network stage whose core behaviour is
provable without `CAP_BPF`, without loading a kernel object, and without touching
the running service — because it reads two files any local user can open. That is
also the limit of the claim: what is verified here is `Snapshot::take`, the parser,
the diff, the attribution walk and the report wording, at one tick per process.
What is not verified is that a *deployed* Warden calls them on its refresh tick,
which is the thing §15–§16 could not close either, and §18 cannot close it either
for the same reason: the binary running on the deployment host predates this stage.

The reason it exists is in one sentence: every other sensor reports a
**transition**, so a listener that predates Warden, a socket opened while the
256 KiB ring was full, and a socket whose sensor is muted are invisible forever.
`/proc/net/{tcp,tcp6,udp,udp6}` is the kernel's **state**, and reconciling it
against the sensors' own account names those sockets. It is not a detection and
it makes no finding — see step 8.

### Run it

```
warden --socket-snapshot            # no config needed, no privilege needed
warden --config /tmp/snap-on.toml --socket-snapshot     # with the policy you mean
warden --check                      # the one-line coverage statement of the choice
```

`--socket-snapshot` takes exactly one tick and exits; it does not attach, does
not open the bridge, and does not require the agent to be running. To use the
real policy, write a throwaway config — **do not edit `/etc/warden/warden.toml`
for a test** — with

```toml
[network_snapshot]
enabled = true
interval_secs = 300
attribute = true
report_max_sockets = 32
attribute_max_pids = 4096
```

As an ordinary user this works; as root it works the same but attributes far more
(step 3). Nothing here needs the production service stopped, and nothing here
writes to it.

### What to look at

1. **Parse integrity first, on this kernel.** The first line ends with `across 4
   of 4 table(s)` and, if anything failed, `N row(s) NOT parsed (reason ×count)`.
   Expected on a normal host: **`4 of 4` and no `NOT parsed` at all** — measured
   on the build host (`7.0.0-15-generic`) and on the deployment kernel's own
   `6.12.107+deb13-amd64` shape the tables parse cleanly. Any non-zero count is
   this module mis-reading *that* kernel's column layout, not the host having bad
   sockets, and the reason is printed with it (`address width does not match the
   table`, `port is not hex`, …). A `2 of 4` instead means ipv6 is off or the
   file is unreadable, and `coverage INCOMPLETE` then says which — an empty host
   and an unreadable one are different answers and the line never conflates them.
2. **The baseline names the pre-existing listeners, once.** On the build host a
   run printed `17 listener(s), 19 connected, 36 udp-bound, 8 other (TIME_WAIT×8)`
   and then `17 listener(s) have no LISTEN record from this run — 0.0.0.0:139,
   127.0.0.1:5432, 192.168.1.101:22 …`. That sentence *is* the finding of this
   stage: all seventeen were bound before this process started, so the
   `security_socket_listen` sensor never saw any of them, and no amount of uptime
   will change that. Cross-check with `ss -ltnp | wc -l` — the count should agree
   modulo namespaces (step 7). On the *second* tick (`--socket-snapshot` runs one
   tick; a live agent repeats every `interval_secs`) the same listener is no
   longer itemised as unexplained-only: it appears as `NEW listener` or
   `listener gone` if it moved, and never as new because it has always been there.
   A line calling a week-old sshd "NEW listener" is the bug this test exists for.
3. **Attribution: root and unprivileged are different measurements, and both have
   now been taken.** The walk maps a socket inode to a pid through `/proc/<pid>/fd`.
   Measured on the build host as an ordinary user: `attribution: 1 of 11 socket(s),
   173 pid(s) had unreadable fds (this process is not root, hidepid=, or they exited
   mid-walk)`. That is the expected, correct, *honest* answer — another user's
   `/proc/<pid>/fd` is `0700`, so an unprivileged process cannot open it, and the
   line names the reason instead of implying those sockets have no owner. It
   cannot distinguish the three causes from one `errno`, so it says all three
   rather than the flattering one. **Measured on the deployment host as root:**
   `attribution: 17 of 17 socket(s) — exhaustive`. The expectation flipped exactly
   as written above, on a host running sshd, nginx, vault, forgejo, cupsd, socat and
   six docker-proxies, so the walk reaches every root-readable socket and the
   "— exhaustive" suffix is what distinguishes "the budget was not the limit" from a
   number that happens to look complete. If a root run on your host still resolves
   almost nothing, that means `/proc` is mounted `hidepid=2` (or the walk is broken),
   and the same line tells you which, because it counts denied pids separately from
   budget stops. If the walk hits `attribute_max_pids` the line says "stopped at its
   N-pid budget" — a bound and an absence are never collapsed into one sentence.
4. **The cross-check compares like with like.** The unexplained-dial line prints
   destinations through the *same* formatter the sensor records use
   (`crate::events::dest_of`), so `8.211.12.32:443` here is byte-comparable to a
   `CONNECT` record's `dest`. Verify with `ss -tn state established`(the sets
   should agree) and, in a run where the agent *did* report a dial, confirm the
   snapshot stops calling that destination unexplained. If the snapshot renders
   `[::ffff:127.0.0.1]:8080` where the sensor renders `127.0.0.1:8080` for one
   socket, that is a formatter split — the comparison is then permanently wrong
   and this is where it shows.
5. **Ring loss, which the push path cannot see in itself.** `ss` and the journal
   both go quiet when the ring is full; the snapshot does not care. Compare the
   `ringbuf: N dropped` line of the running agent with the snapshot's unexplained
   counts across a busy period: `dropped > 0` with unexplained dials appearing is
   the pull path doing its job, and after the drop counter goes quiet the
   reconciliation still names the sockets. This is not a test you have to force —
   but if you want to see it deliberately, do it on a *throwaway* Warden with a
   tiny `events.ring_size`, never by shrinking the production ring.
6. **Dial destinations are grouped by place, not by socket.** Measured line:
   `16 connected socket(s) already dial a destination no CONNECT record named (6
   distinct destination(s)) — 8.211.12.32:443×5, 8.211.15.87:443×3,
   8.211.19.0:443×3, 8.211.41.215:443×3 (+2 more destination(s))`. A browser's
   connection pool is five sockets to one address; listing them five times would
   spend the whole `report_max_sockets` bound on one fact. The socket count still
   leads, because "how many" and "where" are different statements, and the
   `×N` suffix only appears when a destination repeats.
7. **Container sockets are out of scope, and that is a stated boundary, not a
   miss.** `/proc/net/tcp` as Warden reads it is **Warden's own network
   namespace**. On the deployment host, compare against
   `sudo nsenter -t <container-pid> -n cat /proc/net/tcp | wc -l` for a container
   with its own netns: those listeners will *not* be in the snapshot, and the
   journal-only line says so in the same sentence (`it reads only Warden's own
   network namespace`). A run where the snapshot count matches `ss` on the host
   and matches nothing inside the containers is the expected run. Closing that
   needs a per-netns walk or a socket cookie — a separate stage, not this one.
   How much is being missed is now measured from the other side, by the accept
   kprobe of §18: **963 accepted flows over five distinct namespace inodes in one
   sampling run, of which 131 (13.6%) were in the host's own `init_net`** — so on
   that container host the pull path's view covers roughly one accepted flow in
   seven, and the other six are not "no flows", they are flows it cannot see. The
   deployment-host root run above shows the same boundary from this side: all 17
   attributed listeners are host processes (sshd, nginx, vault, forgejo, cupsd,
   socat, docker-proxy) — which is what "reads only Warden's own namespace" means
   in numbers, and is a property of the file being read, not of the host.
8. **No finding, no bridge, by construction.** The §0 collector must show **no
   new `event_type`** and `/ndr/` unchanged, for the §14-step-6 reason in reverse:
   the batch contract refuses an unknown label for the whole batch, and a coverage
   statement does not get to make that decision (F-38.1/N-06/N-07 remain
   owner-gated). If a snapshot tick produced a finding, that is the bug.
9. **Cost — measured on both hosts, not assumed on either.** Release build, build
   host (`7.0.0-15-generic`) at load average 3.33, seven samples each: **reading all
   four tables 0–2 ms** (attribute=false), and **21–71 ms with the attribution walk
   enabled** (attribute=true, 11 inodes wanted, ~170 pids denied). The walk, not the
   tables, is the cost — which is why `attribute_max_pids` bounds it and why
   `attribute = false` is a real option on a small VPS. Measured on the deployment
   host (`6.12.107+deb13-amd64`, root, 17 sockets, a cold first tick): **151 ms for
   the first tick** (page-cache and `/proc` walks cold), then **40, 43 and 52 ms**
   for three more attributed ticks, and **0 ms three times over with attribution
   off**. A root run attributes more inodes and pays for it: `report_max_sockets`
   and `attribute_max_pids` are the two knobs, and 40–52 ms every 300 s is a duty
   cycle of 0.013–0.017% of one core — arithmetic on the measured numbers, not a
   benchmark. On the 1-vCPU target measure and write the number down, and if you
   have not measured it, say UNMEASURED rather than reusing 0–2 ms.
10. **The cadence is policy.** `--check` prints the choice before anything runs:
    `OFF — a listener that predates Warden … is invisible to every sensor`, or
    `ON, every 300s, attribution enabled (≤32 socket(s), ≤4096 pid(s) per tick) —
    it reads only Warden's own network namespace … and it reports to the journal
    only`. A tick that is not due must not read `/proc` at all (pinned by
    `the_snapshot_is_due_once_per_interval_and_never_before`), and a SIGHUP that
    changes the policy logs only what changed —
    `a_reload_reports_only_what_actually_changed` — which is the part that has
    never been exercised by a live agent (step 11).
11. **The agent-side wiring, which nothing here proves.** The gated tick lives at
    the end of the PROTECT_REFRESH branch in `src/main.rs`, the sensor side is fed
    by `snap.note(&event)` in the drain loop, and `sync_policy` runs on SIGHUP. All
    three are code paths in a process that must be running with the object loaded.
    On a host where the deployed binary predates this stage, or where
    `[network_snapshot]` is absent from the live config, the reconciler never
    ticks and the journal shows no `socket snapshot:` lines at all — which looks
    exactly like a host with no sockets. Check `--check` on the *live* config
    first: if it says OFF, the periodic path is off, whatever the binary can do.
    Both halves of that sentence are true on the deployment host as it stands: its
    `/etc/warden/warden.toml` has **no `[network_snapshot]` section** (measured with
    a read-only `grep` of the live file), and its running binary predates stages
    14–16, so the journal there cannot contain a `socket snapshot:` line even though
    the root one-tick run above worked. Changing either of those is a deploy, and a
    deploy is the owner's call.

## 18. The accept side: who walked in, and in which namespace

Status: **the object this tree builds has been loaded on the deployment kernel —
all 22 programs, verified by the kernel itself, attached to nothing — and the
accept pair's shape was measured there with a counters-only copy of the same code.
No `FLOW` record has ever come out of a running Warden: the ring→decode→journal
half of this stage is UNVERIFIED, for the same reason §15–§17 say it — the binary
on the deployment host predates these stages and a deploy is the owner's call.**

Two things make this section different from §15–§17. First, it is the only network
stage whose failure mode is *the agent does not start*: the loader is fail-closed
(N-14), so one program the kernel rejects stops all twenty-one others. That is why
step 1 is a load and not a test — `make bpf`, `cargo test` and `cargo clippy` all
passed on the object that the deployment kernel then refused. Second, the sensor's
value is a measured ratio, not a hoped-for one: step 9 puts a number on how much of
the host's inbound traffic the `/proc/net` pull path cannot see at all.

### Run it

The load gate. Unattached, no kprobe, no LSM, no effect on any connection:

```
make bpf                                                        # compiles; proves nothing about loading
sudo bpftool prog show | grep -cE '^[0-9]+: '                   # baseline count
sudo mkdir -p /sys/fs/bpf/w18 && sudo bpftool prog loadall bpf/warden.bpf.o /sys/fs/bpf/w18; echo "rc=$?"
sudo ls /sys/fs/bpf/w18 | wc -l                                 # one pin per program: 22
sudo bpftool prog show | grep -cE '^[0-9]+: '                   # back to baseline once the pins go
sudo rm -rf /sys/fs/bpf/w18                                     # rollback IS the cleanup
```

Three mechanics that cost a false reading each on the way here. `bpftool prog | wc
-l` **over-counts**: `prog show` wraps fields onto continuation lines, so count with
`grep -cE '^[0-9]+: '`. `loadall` needs the pin directory to exist (`mkdir -p`
first) or it fails for a reason that has nothing to do with your programs. And
`autoattach pinmaps` — the form that also attaches — requires a *path*
(`autoattach pinmaps /sys/fs/bpf/w18pm`), not the bare keyword; the bare form exits
with "pinmaps needs at least 1 arguments" having attached nothing. And a
before/after program count only means something read **inside one boot**: this host
came back up at 08:38 during the stage-16 work, and the 51-program baseline had to be
re-taken on the new boot rather than carried over from the last line of the old one.

The counters-only behavioural probe, if you have the same authorization the dial
stages used (bounded, root, throwaway, containers untouched). It is a hand-written
object with the same two programs and the same field reads, and maps of counters
instead of a ring buffer, so it can be measured without shipping records anywhere:

```
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I<Warden>/bpf -Wall -Wno-unused-function \
      -c probe.bpf.c -o probe.bpf.o                             # vmlinux.h + bpf/warden.h are the only headers
scp probe.bpf.o host:/tmp/w18probe.o
sudo bpftool prog loadall /tmp/w18probe.o /sys/fs/bpf/w18p autoattach pinmaps /sys/fs/bpf/w18pm
sudo bpftool map dump pinned /sys/fs/bpf/w18pm/probe_counts     # every counter below came from here
sudo rm -rf /sys/fs/bpf/w18p /sys/fs/bpf/w18pm                  # detach: removing the pins releases the links
```

Before believing the hook is attachable at all on your kernel, check that it exists
as a function with the three arguments the pair assumes:

```
sudo bpftool btf dump file /sys/kernel/btf/vmlinux | grep -A4 "FUNC 'inet_accept'"   # vlen=3 on both kernels here
grep -w inet_accept /proc/kallsyms                                                   # 'T' means attachable
```

For the cost figures, `bpf_stats_enabled` is a global switch — set it, take two
samples, reset it, and never read it through a benchmark you meant to keep running:

```
sudo sh -c 'echo 1 > /proc/sys/kernel/bpf_stats_enabled'
sudo bpftool prog show id <ID> | grep -oE 'run_time_ns [0-9]+|run_cnt [0-9]+'        # T0, wait, T1
sudo sh -c 'echo 0 > /proc/sys/kernel/bpf_stats_enabled'
```

### What to look at

1. **The object must LOAD, before anything else in this file matters.** Measured
   here, on `6.12.107+deb13-amd64`, with the first shipped version of
   `warden_on_flow`: `bpftool prog loadall` exited non-zero with
   `libbpf (built with BPF_STAT_RAW support): failed to resolve CO-RE relocation
   for <byte_off> [2111] struct warden_accept_stash.newsock`, i.e. **-22**, and the
   agent would have refused to start on every host that ever got this object. The
   cause is a rule worth having in words: `BPF_CORE_READ(taken.newsock, sk)` emits a
   relocation for the *whole* chain, and the chain's first link is a struct defined
   inside this BPF object — which kernel BTF has never heard of. The fix reads the
   stash member as a plain load and relocates from `struct socket`, a kernel type:
   `bpf_core_read(&sk, sizeof(sk), &newsock->sk)`.
   Re-run the load after the fix: **rc=0, 22 pins, program count back to the
   baseline after `rm -rf`.** Measured again on the final bytes of this tree
   (sha256 `54f1270d…` — the object `make check` calls current): rc=0, 22 programs
   loaded and verified, no attach, no service restarted, host count back to the
   51-program baseline afterwards. The regression lock is
   `tests/accept_flow_abi.rs::no_co_re_relocation_is_resolved_against_a_type_this_object_invents`,
   which scans the whole object's comment-free source and forbids any CO-RE chain
   rooted on a variable of a `struct warden_*` type — checked by reintroducing the
   bad spelling and watching the test name it.
   What `loadall` does *not* prove: that a program is attached to the right function
   and reaches its record path. That is step 2 onward, and only an attach measures
   it.

   **The load gate is not a silent act on a host that is watching itself.** Warden's
   own `warden_on_bpf` fires once per `BPF_PROG_LOAD` syscall (`cmd !=
   BPF_PROG_LOAD` returns early), so every load of this object on this host is a
   critical finding, journalled and pushed to Sentinel through the bridge. Measured
   in the deployment host's journal for this stage's three 22-program runs: **24
   `endpoint:bpf_load` findings each** (bpftool pids 29020 at 09:16, 46019 at 09:39,
   54817 at 09:51 on 2026-11-02). The 24 against 22 is a **+2 this file does not
   explain**: `readelf -sW` on the object lists exactly 22 `FUNC` symbols, one per
   program section, so the extra two loads are not two more programs; libbpf's
   retry-on-verifier-log-overflow (`-EAGAIN`/`-ENOSPC`, log buffer doubled) is the
   leading candidate and is **UNVERIFIED** — settling it needs `strace -e bpf` on a
   throwaway load, not a guess. One earlier bpftool pid in the same morning (26865 at
   09:13) recorded 11 findings, which is the shape of a load that aborts part-way,
   but that pid was not tied to the -22 run and is not offered as evidence of it. The
   operational consequence is the part that matters: `rm -rf` of the pin dir rolls
   back the *kernel* state and rolls back nothing else — the findings are already in
   the journal and already delivered. Count them before describing a verification as
   invisible:

   ```
   sudo journalctl -u warden --no-pager | grep 'endpoint:bpf_load' | grep -c "pid <BPFTOOL_PID> ("
   ```

2. **The hook choice is a measurement, not a preference.** A kprobe/kretprobe pair
   on `security_socket_accept` — the stable LSM hook, the obvious place — was
   attached on the deployment host and counted the child socket. The child had no
   `struct sock` at all: **2184 of 2184 entry probes and 2021 of 2021 return probes
   saw `newsock->sk == NULL`**, in a production passive window and in a 2000-accept
   loopback burst respectively. The kernel calls `security_socket_accept()` before
   `sock->ops->accept()` installs the child, so a FLOW built there has no peer
   address, no port and no namespace — it would be a record that always says the
   same true-but-useless thing. If someone "simplifies" the pair back onto the LSM
   hook, this is the number to re-take.
3. **The pair must pair.** A kprobe and a kretprobe on the same function can drift,
   and drift here means a recycled `pid_tgid` inheriting another task's socket
   pointer. Measured, fixed-shape counters-only copy, ~90 s of production traffic:
   **798 entry calls, 798 exit calls, 0 lookup misses.** An earlier synthetic burst
   measured 2085 entries against 2084 exits at the instant of the dump — the
   difference is one accept still in flight while the map was read, not a lost
   return probe. Any run where `exit_calls > entry_calls`, or where lookup misses
   are non-zero, means the stash is not drained in the order this design assumes.
4. **A failed accept must produce nothing.** Same run: **59 of 798 returns (7.4%)
   carried a non-zero return and produced no record**; the earlier, longer
   production sample measured **157 of 4008 (3.9%)** and its per-return-code
   histogram showed **all of them `-EAGAIN`** — the non-blocking poll with nothing
   queued, which is how most real servers wait. The probe compares `(int)rc_in` to
   zero, and the `(int)` is load-bearing: the deployment kernel zero-extends the
   errno in the return register, so `-EAGAIN` arrives as `0xFFFFFF93`, which is not
   zero either way but *is* different from what a 64-bit compare would think it
   means. A FLOW record for a return of `-EAGAIN` would be a connection that never
   happened, and nothing downstream could tell.
5. **When the kernel says the accept succeeded, the child socket is there.** Same
   run: **0 CO-RE read failures, 0 NULL children, 739 records' worth of readable
   4-tuples, all of them in `TCP_ESTABLISHED`** (the probe's per-state histogram had
   exactly one bucket). That is the pair's whole existence argument: the pointer is
   valid at the return, and the state is already ESTABLISHED because the third
   handshake packet is what woke the listener. A `TCP_SYN_RECV` child in this
   position would mean a kernel where `inet_accept` can return 0 with a
   half-opened child — which would make "who walked in" the wrong claim, and step 5
   is where it would show.
6. **`inet_accept` really is the inet operation only — and that corrects a claim in
   this repo's own comments.** The entry probe filters on the *listener's* family.
   Measured: **0 of 798 entry calls were skipped by that filter.** Of course they
   were not: unix sockets are accepted by `unix_accept`, netlink by its own op, and
   those never reach this function, so the filter has nothing to filter. It stays as
   a correctness guard (do not stash a child whose address bytes this program
   cannot interpret), and the earlier justification — that it avoids "a map update
   per unix-socket handshake on a host where that traffic is heavy" — is false for
   this hook and was removed from the comment. If a future kernel calls `inet_accept`
   for something else, this counter is the first thing to look at.
7. **The stash does not grow.** Peak outstanding was **1** (an earlier LSM-hook run
   peaked at 2 under a synthetic generator plus one parked production accept) and
   the map drained to **0** at the end, against a `max_entries` of 4096. The bound
   is what makes a full map cost a record instead of a connection; nothing here
   forced it, and a run that shows the peak climbing toward 4096 is a run where the
   return probe is not draining, which is step 3 again.
8. **The tuple is the real one, in the byte order the kernel holds it.** Verified
   two ways. Against a known client, on loopback, both families: a client that
   reported its own `getsockname()` as `127.0.0.1:55704` produced a child socket
   whose peer the probe read as `127.0.0.1:55704`, and the IPv6 case matched the
   same way at `[::1]:34912` — byte for byte, which is what pins `bpf_ntohs(skc_dport)`
   (network order) and plain `skc_num` (already host order) as the only spelling that
   can agree. Against production traffic, the sampled tuples land on the listeners
   this host actually has:

   | sample | family | proto | peer port | local port | netns inode | acceptor tgid |
   |---|---|---|---|---|---|---|
   | 0 | 2 (AF_INET) | 6 (TCP) | 45670 | 6379 | 4026533043 | 1916 |
   | 1 | 2 | 6 | 44030 | 9099 | 4026531840 | 970 |
   | 2 | 2 | 6 | 44852 | 8000 | 4026531840 | 2152 |
   | 3 | 2 | 6 | 39844 | 8000 | 4026532979 | 3374 |
   | 4 | 2 | 6 | 58822 | 5432 | 4026533107 | 1920 |
   | 5 | 2 | 6 | 58836 | 5432 | 4026533107 | 1920 |

   `9099` is nginx's stub status, `8000`/`5432`/`6379` are the docker-proxy ports for
   the app, postgres and redis, and the successive postgres peer ports (58822, 58836)
   are a healthcheck pool reconnecting — a shape only real traffic produces. The
   acceptor tgids are host pids; what they mean inside a container is step 10's
   boundary.
9. **The extra reach, measured.** One run's per-namespace counters:

   | netns inode | accepted flows | share |
   |---|---|---|
   | 4026533107 | 753 | 78.2% |
   | 4026531840 (this host's `init_net`, confirmed by `/proc/self/ns/net`) | 131 | 13.6% |
   | 4026533043 | 56 | 5.8% |
   | 4026532979 | 15 | 1.6% |
   | 4026533171 | 8 | 0.8% |
   | **total** | **963 across 5 namespaces** | |

   **86.4% of the accepted flows on this host are in namespaces the pull path of §17
   cannot enumerate.** That sentence is the reason the sensor exists, and it is a
   measurement of one container host, not a general law: on a host with no containers
   it will be ~0% and the sensor's value becomes "who accepted, when", which the push
   path also has — the `security_socket_listen` record says a door exists and
   `security_socket_connect` says someone dialled out; neither says who walked in.
10. **The namespace number is an inode, not an owner.** Which container a given
    inode belongs to is a userspace mapping this sensor deliberately does not guess:
    `bpf_get_netns_cookie()` is verifier-rejected for kprobe programs ("program of
    this type cannot use helper bpf_get_netns_cookie"), `struct net` has no
    `proc_inum` on these kernels, and the only reachable identity is
    `skc_net.net->ns.inum`. `main.rs` renders it against `net_snap::self_netns_ino()`
    so a journal line says whether the socket's namespace is one this agent can
    enumerate, and a `netns` of 0 is rendered as "unreadable in-kernel", never as
    "namespace zero" — a real inode is never 0. Mapping inode→container by reading
    `/proc/<pid>/ns/net` for every docker-init pid is a userspace job and is not done
    here.
11. **Cost — the probe's, not the shipped program's.** Two-point `run_time_ns`
    window over 110 invocations on the deployment host: **≈3.25 µs for the entry
    program and ≈2.51 µs for the return program, ≈5.75 µs per accepted connection**
    for a counters-only copy that reads MORE than the shipped one (it also read TCP
    state, `pid_tgid` into a sample ring, and updated two extra maps). The earlier
    attach, a different over-reading shape, measured ≈2.4 + ≈1.4 ≈ **3.8 µs/accept**
    over 6301 invocations. Both are upper bounds on the shipped program, and neither
    is its cost: **`warden_on_flow`'s own runtime is UNMEASURED** — measuring it
    means deploying it. As a rate to think about, the passive production traffic
    here ran 8–9 accepts/s (798 in ~90 s), and a single-threaded Python accept loop
    sustained 1729–4048 accepts/s at 247–578 µs per accept *of the loop's own wall
    clock* — a generator's cost, not a sensor's, and the reason not to read the 5.75
    µs as a percentage of it. On the 1-vCPU target: UNMEASURED.
12. **What no part of this section proves.** No record has crossed a ring buffer:
    the counters-only probe had no ring, and the shipped object was loaded but never
    attached, so `FLOW`'s decode (`src/events.rs`), its journal line, its
    per-sensor drop counter and its `--check` coverage statement are all verified
    by unit and property tests on the build host and by nothing on a kernel. The
    emit gate (`CFG_FLOW_EMIT`) has never been flipped on a live agent, so the mute
    path is code-pinned by `the_stash_is_drained_before_anything_can_short_circuit_it`
    and not run. No close, no duration, no byte volume: an accepted flow is stamped
    at the moment of acceptance, and the sensor that would complete that story
    (socket cookie + byte counters, N-04/N-03) is not built. Datagram sockets
    produce nothing — there is no `accept()` on a UDP socket, and `recvmsg` on an
    unconnected UDP socket has no child to report. And a `udp` transport label on a
    CONNECT record still means only "the dial was made with a UDP socket", exactly
    as §16 says.

## 19. A loader that renames itself `warden` gets no pass

Status: **procedure only — not run in this round.** It verifies W2K-18: the BPF
loader rule authorizes with the loader's `/proc/<pid>/exe`, not its `comm`. Before
this change, one `prctl(PR_SET_NAME, "warden")` in an attacker's own process bought
a silent kprobe load, because the only check was a name comparison against
`allow_loaders = ["warden"]`. The unit tests prove the judgement
(`detect::tests::a_forged_comm_does_not_authorize_a_bpf_load` and its three
neighbours); what only a host can prove is that the *kernel* really carries the
spoofed name to userspace, and that the exe Warden reads is the exe the attacker
ran.

Premises this depends on, both cheap to re-measure: `[bpf_rules].allow_loader_exes`
is empty (the shipped default) on the host under test, and the loader needs
`CAP_BPF` — so this step runs as root on the privileged host and cannot run at all
on the unprivileged build box (`kernel.unprivileged_bpf_disabled = 2` there).

The spoof itself is one symlink, not a compiled implant. §12 measured the kernel
rule it relies on: `ln -s /bin/dash deploy-task` reports `comm=deploy-task` while
`/proc/self/exe` resolves to `/usr/bin/dash` — `comm` is the *invoked* file's name,
the exe is the *real* file. So `/tmp/warden -> /usr/sbin/bpftool` walks in wearing
an authorized name over an executable that is on nobody's list unless bpftool is
there for a reason. The `cp /usr/sbin/bpftool /tmp/warden` variant is the same
command with `/tmp/warden` as the resolved exe, and that is the row that convicts.

1. Baseline the journal so the count is yours and not the host's history:
   `sudo journalctl -u warden --no-pager | grep -c 'endpoint:bpf_load'`, and the
   program count inside this boot: `sudo bpftool prog show | grep -cE '^[0-9]+: '`
   (never `wc -l` — `prog show` wraps fields onto continuation lines).
2. Load the real object through a loader that calls itself `warden`, unattached and
   pinned in a throwaway directory, exactly the shape §18 uses for the load gate:
   ```
   sudo ln -s /usr/sbin/bpftool /tmp/warden
   sudo mkdir -p /sys/fs/bpf/w2k18 && sudo /tmp/warden prog loadall bpf/warden.bpf.o /sys/fs/bpf/w2k18; echo "rc=$?"
   sudo ls /sys/fs/bpf/w2k18 | wc -l                              # one pin per program: 22
   sudo journalctl -u warden --no-pager | grep 'endpoint:bpf_load' | grep "pid <THE_BPFTOOL_PID> (" | tail
   sudo rm -rf /sys/fs/bpf/w2k18 && sudo rm -f /tmp/warden        # rollback IS the cleanup
   ```
   Removing the pins releases the programs; verify with the step-1 count returning to
   baseline rather than by assuming it did.
3. Expected: one `endpoint:bpf_load` finding per **implant-capable** load (the
   kprobe/raw_tracepoint/lsm rows; the benign-typed programs in the object are
   silent by the type gate, which is why the count is not 22), each with
   `detail.reason = "bpf_loader_not_allowlisted"`, `detail.comm_allowlisted = true`,
   and `detail.loader_exe` naming the resolved executable. Those last two fields
   together are the whole stage: the record says both what the process *called*
   itself and what it *was*, and only the second one authorizes anything. Under the
   rule this replaced, the same command produced **nothing** — an authorized-sounding
   name was the entire check.
4. Control that the rule still *permits* something, so step 3 is not simply
   "everything fires". Pin the sanctioned loaders —
   `[bpf_rules].allow_loader_exes = ["/usr/local/sbin/warden", "/usr/sbin/bpftool"]`
   — and reload with SIGHUP (`[bpf_rules]` is rebuilt on reload, README "Reloading"),
   then re-run step 2's `loadall`. Expected: no finding, **including through the
   `/tmp/warden` symlink**, because `/proc/<pid>/exe` resolves to the pinned
   `/usr/sbin/bpftool`. That is the honest limit of path authorization: it proves
   *which binary ran*, not which name was typed to run it, and a pinned binary
   reachable through a link stays reachable. It is still a real gain, because the
   attacker's cheap move — rename anything to `warden` — now has to *be* bpftool.
   If a pinned path still fires, the exe read is not the path you think it is: check
   for a ` (deleted)` suffix (`exe_identity` strips it, so a loader upgraded under a
   running process still matches itself) and check `/proc` for `hidepid=`.
5. The fail-open residual, verified as *stated* rather than as fixed: put the config
   back to the shipped empty exe list, and use a loader that exits before userspace
   enriches the record (a short-lived `bpftool` usually does on a busy host; if it
   does not, this step needs a deliberate `kill` between load and drain). Confirm
   the record whose exe could not be read is decided by the comm list and *says so*:
   `detail.authorization = "name-only: the executable could not be read"` and a
   summary ending `(executable unreadable)`. That is the documented gap — closing it
   needs identity captured kernel-side at event time, which is Finding A's
   unfinished half, not this stage's claim.
6. `warden --check` on the config you actually ship must print the
   `bpf loader authorization: allow_loader_exes is empty` line whenever step 4's
   pinning is absent. A host whose operator believes a tracer is sanctioned by name
   is a host that will read a silent journal as health.

## 20. A cleartext uplink is judged by the address it really is

Status: **run on the deployment host on 2026-11-02** — `REALISTICALLY_TESTED`. W2K-19
turns the README's "keep that hop on loopback or a private network" from a sentence
into a config rule (`classify_uplink` + `validate()` in `src/config.rs`), and a rule
that fires on the wrong address class is worse than the sentence it replaces: it
breaks a running sensor's start-up. So this is not a "does the code refuse" check —
the unit table does that — it is "does the binary built from this source still accept
the config this host is actually running, and refuse only what it claims to refuse".

Premises: the binary under test is a release build of the working tree copied to
`/tmp` (the running `/usr/local/sbin/warden` is never replaced, and the service is
never reloaded or restarted), and every `--check` run uses a **throwaway copy** of
`/etc/warden/warden.toml` whose `bridge.spool_path` points under `/tmp`, so the
writability probe cannot touch the real spool. The copy holds the live `api_key`, so
it is `chmod 600`, its directory is `700`, and both are deleted at the end.

1. Copy the live config and repoint the spool:
   ```
   mkdir -m 700 /tmp/w2k19 && \
   sudo -n cp /etc/warden/warden.toml /tmp/w2k19/live-copy.toml && \
   sudo -n chown "$(id -u -n)": /tmp/w2k19/live-copy.toml && chmod 600 /tmp/w2k19/live-copy.toml
   ```
   Then insert `spool_path = '/tmp/w2k19/spool.jsonl'` **immediately after the
   `[bridge]` header** — see step 5 for why that placement matters.
2. Run the check with the shipped `url = "http://127.0.0.1:9099/…"`:
   `/tmp/warden-<build> --check --config /tmp/w2k19/live-copy.toml`
   Expected, and measured: `rc=0` and the line
   `warden: bridge transport: cleartext HTTP to a loopback address — no wire, no exposure (http://127.0.0.1:9099/api/v1/sentinel/host/)`.
   This is the case that must NOT refuse. A deploy that rewrites the `[bridge]`
   block between its markers appends a fresh `[bridge]` at the end of the file, so an
   operator who edits the commented sample block instead of that table has been
   editing a comment all along; step 5 measures what the loader then does with it.
3. Refusal path. Rewrite only the `url` line to a publicly routable literal
   (`http://203.0.113.10:9099/…`) and re-run. Expected, and measured: `rc=1` with
   `bridge.url (…) is cleartext HTTP to a PUBLICLY ROUTABLE address` naming both the
   key and the finding payloads, and pointing at `bridge.allow_public_plaintext`.
   Do the same for `[heartbeat]` (`http://203.0.113.10/beat`): the message is
   different and says why — a readable beat tells an attacker when the host went
   quiet, which is the takedown the dead-man's switch exists to notice.
4. Classification path, four addresses in one run:
   - `http://10.0.3.40:…` → allowed, `private-range … trusted only if THAT network is
     yours; a shared VPC is not a tunnel`.
   - `http://100.64.1.7:…` (CGNAT) → allowed and reported in the same private bucket;
     `Ipv4Addr::is_shared` is unstable, so the `/10` test is hand-coded
     (`octets[0] == 100 && (octets[1] & 0xC0) == 0x40`) and this is the step that
     proves the hand-coded mask behaves on a real parse, not only in the table test.
   - `http://collector.internal.example/…` → allowed, `a host NAME, which Warden
     cannot classify without DNS`. Measured: `rc=0` and that line, on a host with no
     chance of resolving that name — so the load path demonstrably does not depend on
     the answer. The stronger claim is structural rather than timed: `classify_host`
     is a text-only function (`url_host` → `IpAddr::parse` → address-class predicates)
     with no resolver call anywhere in it, and the table test
     `every_uplink_shape_is_classified_as_the_address_it_really_is` pins the zone-id
     form `[fe80::1%eth0]` into the same `Name` bucket because it will not parse. The
     rule is that the agent does not ask the network a security question.
   - `allow_public_plaintext = true` added to the public variant → allowed, and the
     `--check` line says it was allowed *because that flag attests the path*, with the
     key and the command lines named as unprotected on that hop. The attestation must
     be audible in the output; a silent acceptance would be the same hole with a
     checkbox.
5. The one thing this stage found rather than proved: the loader accepts a key that
   belongs to no section. Uncommenting `spool_path` inside the commented sample block
   (which physically sits under `[respond]`, because the deploy appends its own
   `[bridge]` at the end) left `--check` reporting the **default**
   `/var/lib/warden/bridge_spool.jsonl` — and, for a non-root user, failing on it:
   `Error: bridge.spool_path (/var/lib/warden/bridge_spool.jsonl) / Permission denied`.
   No `deny_unknown_fields` is set anywhere in `src/config.rs`, so a misplaced or
   misspelled key is silently ignored: the operator believes they moved the spool and
   the durable queue is still where the unit file expects it. Recorded as
   **W2K-23** and open; fixing it (unknown-key detection that names the section it
   landed in) is a stage of its own, not a footnote to this one.
6. Clean up — `rm -f /tmp/w2k19/*.toml /tmp/w2k19/spool.jsonl && rmdir /tmp/w2k19`,
   `rm -f /tmp/warden-<build>`, then confirm the host is the host you started from:
   `md5sum /usr/local/sbin/warden`, `systemctl is-active warden`, `NRestarts`,
   `sudo -n md5sum /etc/warden/warden.toml` and `sudo -n ls -l /var/lib/warden/`.
   Measured after this run: binary and config hashes unchanged, `active`,
   `NRestarts=0`, real spool still 0 bytes.

## 21. Every config key Warden cannot read is named out loud

Status: **run on the deployment host on 2026-11-02** — `REALISTICALLY_TESTED`. W2K-23
came out of §20 rather than out of the spec: while moving a spool path in a throwaway
copy of the live config, `--check` reported the *default* path for a file that named a
different one. serde drops an unmatched key without a word, and this deployment's own
layout makes that easy to hit — `wire-bridge.sh` appends `[bridge]` at the end of the
file, so the sample's commented bridge keys belong, as far as TOML is concerned, to
`[respond]`.

The point of a host run here is not the detection (six unit tests do that, including
the exact orphan shape). It is the **false-positive rate on the config a real agent
runs**: an audit that cries wolf on a 38 KB file full of marker blocks and guard
tables is an audit an operator will learn to ignore, and the shipped sample is the
same file for every host that copies it.

Same premises as §20: a release build copied to `/tmp` (`warden-w2k21`), a `chmod 600`
throwaway copy of `/etc/warden/warden.toml` with `spool_path` pointed under `/tmp`,
the service never restarted or reloaded, everything deleted at the end.

1. Baseline — the live file as it runs must produce **zero** unread keys:
   `/tmp/warden-w2k21 --check --config /tmp/w2k21/live-copy.toml | grep -c 'not read by Warden'`
   Measured: `0`, with `rc=0`. If this ever becomes non-zero on an unchanged live
   config, the audit — not the config — is wrong.
2. The orphan that started this. Insert `spool_path = "/tmp/nope.jsonl"` directly after
   the `[respond]` header and re-run. Measured: the warning names
   `respond.spool_path`, and `--check` still exits `0`. The second half is the design
   decision: a key nobody reads is a loud warning, never a reason the sensor refuses to
   start. (Confirm the value Warden *is* using in the same run — the `bridge OK …` line
   prints the effective spool, which is why the misplaced key does not appear there.)
3. A typo in a leaf key: `watch_prog_typess = [2, 5]` under `[bpf_rules]`. Measured:
   `bpf_rules.watch_prog_typess`. Same for `[bridge] timout_ms` if you want a second.
4. A typo in a section name: rename `[mount_rules]` to `[mount_rulezz]`. Measured: the
   whole table is reported as `mount_rulezz` — an unread *section* is named once rather
   than as a list of its keys, which is what makes a block moved to the wrong place
   readable in one line.
5. A typo inside one guard entry, to prove the index is the right one: add
   `allow_rooot = false` after the **third** `[[enforce.guarded_files]]` header.
   Measured: `enforce.guarded_files[2].allow_rooot` (0-based, so entry three). With
   eight guarded files in the live file this is the only way to tell the operator which
   block they edited.
6. Journal path (the part §21 cannot reach from `--check`): the startup and SIGHUP
   warnings come from the same `log_unread_keys` call, so a live confirmation needs a
   throwaway agent run on the policy copy, not the production service —
   `sudo -n -u root /tmp/warden-w2k21 --config /tmp/w2k21/orphan.toml` for a few seconds
   in a shell you control, then `journalctl -u warden` must NOT show it (it is the
   throwaway process's own stderr/log, not the unit's). **Not run in this round**: the
   production unit was deliberately left untouched, so the journal line is
   `UNVERIFIED` while the data behind it is measured.

## 22. The volume counters: does a byte counted in the kernel reach the journal

Status: **RUN on 2026-11-02 against `<lab-user>@<lab-vm-ip>` (`6.12.107+deb13-amd64`) —
the load, attach, bump, name, denominator and rollback halves are `REALISTICALLY_TESTED`;
the cost half is `UNVERIFIED` and the two claims the run falsified are recorded below.**
The procedure is kept intact and corrected so the next operator gets the same answer; the
measurements are in "What the run produced" after it.

Nothing in the paragraphs before this line is evidence on its own. Stage ۱۶b was verified
locally only as far as `cargo test`, `make check` and the object's own BTF go, and those
prove the *text and ELF*, not that three `fexit` programs load on this kernel, attach, and
bump the right cgroup. Aya's `FExit::load` resolves the function through the running
kernel's BTF, and `bpftool btf dump` on the host already showed all three signatures
(`tcp_sendmsg(struct sock *, struct msghdr *, size_t) -> int`, `udp_sendmsg(...) -> int`,
`tcp_cleanup_rbuf(struct sock *, int copied) -> void`), and all three names are in
`available_filter_functions` (54,675 entries) — that is the strongest *pre*-run signal
available and it is still not a load. The run made it one.

The design note in §۳۹ assumed `struct socket *` arguments. That is wrong for these three
and would have failed the verifier; the shipped hooks take `struct sock *`. This section is
where that correction gets paid for with real measurements.

Premises: a release build and object copied to `/tmp` under a throwaway name, a
`chmod 600` copy of `/etc/warden/warden.toml` with `[net_volume] enabled = true`,
`interval_secs = 5`, `report_min_bytes = 1024`, the **production unit never restarted,
reloaded or signalled**, and the whole thing removed at the end. The agent runs in the
foreground in a shell you control, so a failed experiment cannot take the sensor down.
Record a step 0 first: the live binary's and config's `md5sum`, `systemctl show warden
-ActiveState --property NRestarts`, `bpftool prog list | grep -c warden_vol`, and
`bpftool map list | grep -c net_volume` — the rollback claim in step 7 is only a
comparison if the pre-run values are measurements.

1. **Load and attach, before any traffic.**
   `sudo -n /tmp/warden-n05 --config /tmp/n05/vol.toml` and read the startup line. It must
   say `ON, 3 hook(s) attached (tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg)`. Anything
   less is the N-14 degradation path and must be recorded with the exact missing name and
   the loader's warning text, not rounded up to "attached". Confirm from outside that the
   programs are really in the kernel — and note the two ways the obvious probe lies:
   - `bpftool prog list | grep -c fexit` is **0 even with all three attached**. An fexit
     program is reported with type `tracing`, never `fexit`. Use
     `bpftool prog list | grep -E 'tracing.*warden_vol'` and expect three rows
     (`warden_vol_tcp_out`, `warden_vol_tcp_in`, `warden_vol_udp_out`).
   - `bpftool map list | grep net_volume_stats` **never matches**. Kernel map names are
     truncated to 15 characters: the row reads `percpu_array name net_volume_stat`. Grep
     `net_volume` and accept both truncations.
   The two rows wanted are `hash name net_volume` (max_entries 512) and `percpu_array name
   net_volume_stat` (2 entries). `pgrep -f warden-n05` is also unreliable over ssh: it
   matches the ssh command line that contains the string. The map list is the authoritative
   liveness probe.
2. **A known volume from a known cgroup.** From inside the app container (or a
   `systemd-run --scope` in a named scope, if you would rather not touch the container at
   all) transfer a file of exact size to a listener on the same host —
   `dd if=/dev/zero bs=1M count=64 | nc -q1 127.0.0.1 9999` and, for the ingress
   direction, the same in reverse. Record the cgroup you ran it in and its id:
   `stat -c %i /sys/fs/cgroup/<that/path>`. The journal tick must name that path — this is
   the end-to-end test of the cgroup-id → path walk, the part no unit test can reach,
   because in tests both sides of that mapping are made up. Read `/proc/self/cgroup` with
   `split("::", 1)` if you script it: the file is ` hierarchy:controller:list`, so a split
   on one colon produces `/sys/fs/cgroup:/system.slice/...` and a `FileNotFoundError` that
   looks like a missing cgroup and is not one.
3. **The number, and which of the two claims it supports.** `bytes_out` must land within
   one `report_min_bytes` of what you sent, *as measured at this boundary*. `bytes_out`
   being exactly the wire size would be the surprising result, since these are payload
   bytes at the send/recv call, not frames. Then check the invariant that does not depend
   on any assumption: `ops_out > 0` whenever `bytes_out > 0`.
   **Corrected after the run:** the caveat printed by `coverage_line` before this run said
   TLS record overhead was *outside* these totals. It is *inside* them: a userspace TLS
   library hands its finished records to `sendmsg()`, and nothing at this hook can
   subtract them. What is outside is the kernel's own IP/TCP framing and retransmits. See
   `bpf/warden.h` and §۵۰ of `EVALUATION-AND-FIXES.md`.
4. **UDP ingress is absent — prove the report says so rather than implying it.** Send
   datagrams *in* to a listener and confirm no row moves `bytes_in` for that traffic,
   while the `coverage_line` text still names `UDP INGRESS` as outside the hook set. A
   total that quietly omits a direction is the failure this stage is most exposed to.
5. **The denominator, not just the numerator.** Read `net_volume_stats` (both slots) at
   the end: `bumps` must be ≥ the number of rows the ticks reported, and `refused` must
   be 0 on a host with < 512 live cgroups. If `refused > 0` the run was on a busier host
   than the bound assumed and every "top N" line in this section is partial.
6. **Cost, on the host that will actually run this.** Compare `tcp_sendmsg` latency under
   a fixed-volume transfer with the gate at `enabled = false` and at `true`, from the
   same build, same cgroup, three runs each, and report the median and the spread. Report
   what you measure including the noise; a single-run percentage on a 1-vCPU VM is not a
   benchmark and must not be written as one. The per-CPU counter and the map lookup are
   the two costs being estimated, so `perf stat` on the transfer is worth keeping.
   The precise instrument — `kernel.bpf_stats_enabled`, which reports per-program run
   time in `bpftool prog list` — was **not** used: flipping a host sysctl on the
   deployment box is a configuration change nobody authorised, and a fake number is worse
   than none. This step is therefore `UNVERIFIED` as a benchmark and reported as noise.
7. **Roll back and re-verify.** Stop the throwaway process, then confirm the host is
   exactly as found: `bpftool prog list | grep -c warden_vol` back to its pre-run value,
   `bpftool map list | grep -c net_volume` to its pre-run value, no `/sys/fs/cgroup`
   writes, the production unit still `active` with its original `NRestarts`, the live
   binary and config `md5sum` unchanged, `systemctl reset-failed` for any transient unit
   the run created, and the throwaway files deleted.

### What the run produced (2026-11-02, 18:09–18:19 UTC)

Host: `<lab-user>@<lab-vm-ip>`, `6.12.107+deb13-amd64`, 172 BPF programs loaded before the
run, 0 of them `warden_vol`, 0 `net_volume` maps. Live agent: `active`, `NRestarts=0`,
binary md5 prefix `55642912a2c4`, config md5 prefix `6c119e30f546`. The throwaway ran as
`timeout 240 /tmp/n05/warden-n05 --config /tmp/n05/vol.toml` in observe mode with no
bridge, no heartbeat and no guarded files.

| step | result |
|------|--------|
| 1 load + attach | **PASSED.** Startup line: `ON, 3 hook(s) attached (tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg)`. Outside the process: prog ids 241/242/243, all type `tracing`, `xlated 792B jited 462B memlock 4096B btf_id 236`, `map_ids 77,82,83`. Maps 82 `hash net_volume` and 83 `percpu_array net_volume_stat`. `warden_vol_tcp_out` and `warden_vol_udp_out` carry the **same tag** (`1bbe6e48bddccb73`) because their argument shapes are identical; `warden_vol_tcp_in` differs (`f664c21ee44b7214`) — consistent with the verifier seeing three real, distinct programs. |
| 2–3 a known volume | **PASSED, exactly.** A 64 MiB loopback TCP transfer inside a `systemd-run` transient scope (id observed by the script as 74046) produced `out 67108864B/4096 ops, in 67108864B/1445 ops` — byte-for-byte the payload sent and received, 4096 send ops (16 KiB per write) and 1445 receive completions. `ops_out > 0` whenever `bytes_out > 0` held on every row. |
| 2 id → path | **PASSED for live cgroups.** Ticks named `/system.slice/docker-<64-hex>.scope` ×4, `/system.slice/vault.service`, `/system.slice/vault-bridge-forward.service`, `/system.slice/ssh.service`, `/system.slice/docker.service` and `/user.slice/user-1000.slice/session-177.scope`. The transient scope's own row printed `<cgroup gone or beyond the walk bound>` — systemd had removed the directory by the time of the walk, which is the designed label for that case and not a zero. **Not reached:** a row for a *live* transient scope; the run destroyed the scope before the next tick, so "the walk names a just-created scope" remains untested. |
| 4 UDP ingress | **PASSED as a declared gap.** After 200 × 1024-byte datagrams sent to a listener in the same cgroup (`udp: client sent 204800 bytes`, `server received 140288 bytes in 137 datagrams`), the map delta for that cgroup was `Δbytes_out 204976 / Δops_out 202` and **`Δbytes_in 0 / Δops_in 0`**. The receive side moved 137 KiB through the kernel and this hook set saw none of it. The coverage line says so. |
| 5 denominator | **PASSED.** Tracked rows went 17 → 24 with `0 refused for want of a map slot` throughout; lifetime `bumps` monotonically 19966 → 24937 → 69740 → 74697 across the run, always ≥ the rows each tick named. |
| 6 cost | **NOT A RESULT.** Baseline (gate off, no `warden_vol` attached): 915.5, 384.9, 684.5 MB/s. Attached and gate on: 799.6, 522.2, 801.9 MB/s. Medians 684.5 vs 799.6 MB/s — the "after" is *faster*, which is the tell that run-to-run spread (384.9–915.5) swamps any effect of three map bumps. No overhead figure is claimed; `kernel.bpf_stats_enabled` was not turned on (unauthorised host sysctl change). **UNVERIFIED.** |
| 7 rollback | **PASSED.** After the run: `grep -c warden_vol` = 0, `net_volume` maps = 0, `warden` still `active` with `NRestarts=0`, live binary and config md5 unchanged, `/tmp/n05` deleted, the `n05vol-run` unit reset, all six production containers `Up 5 hours` and untouched. |

Two defects in the shipped build came out of this run, and both are fixed:

1. **The cadence the report promised was not the cadence the agent delivers.** With
   `interval_secs = 5` the ticks landed at 18:12:11.678, 21.695, 31.728, 41.981, 51.993,
   18:13:02.032, 12.079, 22.148 — 10.0 s apart, with ~0.3 s of accumulated drift by the
   eighth tick. The volume tick is carried by the `PROTECT_REFRESH` loop, so anything finer
   than 10 s is silently rounded to 10 s. `coverage_line` now prints the delivered cadence
   and names the requested value beside it (`effective_interval_secs` /
   `cadence_phrase` in `src/net_vol.rs`), and `src/main.rs` pins
   `NET_VOLUME_TICK_GRANULARITY_SECS` against `PROTECT_REFRESH` with a `const` assertion so
   the two cannot drift apart again without failing the build.
2. **The TLS half of the byte caveat was backwards,** as step 3 records. Corrected in
   `bpf/warden.h`, `bpf/warden.bpf.c`, `config/warden.toml`, `README.md`, `SECURITY.md`,
   `DESIGN.md` §3b and `src/net_vol.rs`'s own line. Kernel TLS (kTLS) is explicitly *not*
   characterised — this host does not enable it and nothing in this run showed which path
   its records take.

**Expectation changed after this run, in one place.** Step 4 measured a gap that stage
۱۶f then closed in code: the shipped object now carries a fourth fexit program,
`fexit/udp_recvmsg`, and the startup line this run printed as `ON, 3 hook(s) attached
(tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg)` is now expected to read
`ON, 4 hook(s) attached (tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg+udp_recvmsg)`. Step 4's
result stands as the measurement of the hook set that was loaded on 2026-11-02 — it is why
۱۶f exists — and §23 is the run that replaces it. **It did: §23 ran the same day, all four
attached, and a v4 datagram test that read `in 0B/0 ops` here read
`in 95232B/93 ops` there.**

## 23. The datagram-ingress hook: does `udp_recvmsg` attach, and does a received datagram reach the counter

Status: **RUN on 2026-11-02, 19:42–20:00 UTC**, on the deployment host after it came back up
(`uptime` said 19 minutes — the earlier "no route" was the host being down, not a revoked
grant). Kernel `6.12.107+deb13-amd64`, the same host, same throwaway shape as §22:
`/tmp/n23/warden-n23` (sha256 of the local build `146b25b0…`, md5 on the host
`bd03cd4e835a…`), `[net_volume] enabled = true, interval_secs = 5, report_min_bytes = 1024`,
observe mode, no bridge, no heartbeat, no guarded files, every run wrapped in `timeout`, the
production unit never restarted or signalled, nothing written under `/sys/fs/cgroup`, and
`/tmp/n23` deleted at the end.

**The headline: the hook works, and the section's own premise was too small.** §22 measured
that a *received datagram* was invisible. §23 found that the whole IPv6 datagram family is
invisible — in both directions — and says so below in step 5's numbers.

What the local work proved before the run, and what the run added:

- `make bpf` compiled the `fexit/udp_recvmsg` section and `readelf -SW` showed it as real
  `PROGBITS`. clang accepting the C said nothing about the verifier; step 3 is what settled
  that, and it settled it in the affirmative.
- `tests/net_volume_abi.rs` pinned the section name, the program count (26) and the
  parameter list against `struct proto::recvmsg` as *this tree's* generated `bpf/vmlinux.h`
  declares it, with `struct proto_ops::recvmsg` pinned beside it. Step 2 checked the same
  shape against the **host's** BTF and it matched — which is the check §39's design note
  failed, so it is the row that mattered most.
- `src/net_vol.rs`'s `VolumeHook::ALL` has four entries and the loader iterates that array,
  so a fourth program attaches or fails on its own (N-14). Step 3 took the real kernel's
  side of that branch: it attached.

Premises, unchanged from §22 and not negotiable: a release binary and object copied to
`/tmp` under a throwaway name, a minimal `[net_volume]` config (this run wrote its own
88-byte file rather than copying `/etc/warden/warden.toml`, so no secret ever left the
production path — the copy was made, then deleted before it was used), the production unit
never restarted, reloaded or signalled, no host sysctl changed, everything removed at the
end, and step 0 recording the live binary's and config's `md5sum`, `systemctl is-active
warden`, `systemctl show -p NRestarts warden` and `bpftool map list | grep -c net_volume`
**before** anything ran.

| step | command | expected | result |
|------|---------|----------|--------|
| 1 | `grep -c 'udp_recvmsg' /proc/kallsyms` and `grep -xc udp_recvmsg /sys/kernel/tracing/available_filter_functions` | both non-zero, and the filter-functions line is exactly `udp_recvmsg` (a `udpv6_recvmsg` hit is a different function and does not satisfy this) | **PASS.** kallsyms 1, filter 1. `udpv6_recvmsg` is separately present (1) and separately named — which step 5 turned from a footnote into the finding. The `filter_functions` file is root-only on this host, so the check ran under `sudo -n`; a non-root `grep` returns Permission denied, not zero, and reading it as zero would have looked like "not attachable" |
| 2 | `bpftool btf dump file /sys/kernel/btf/vmlinux format c \| grep 'int (\*recvmsg)(struct sock'` | `int (*recvmsg)(struct sock *, struct msghdr *, size_t, int, int *);` — five arguments, `struct sock *` first. If the host's BTF differs, `warden_vol_udp_in` is wrong for this kernel and step 3 must fail; **fix the hook, do not adjust this row** | **PASS, byte-for-byte.** The host's `struct proto` line 96706 reads exactly `int (*recvmsg)(struct sock *, struct msghdr *, size_t, int, int *);` and the sibling `proto_ops` line 96787 reads `int (*recvmsg)(struct socket *, struct msghdr *, size_t, int)` — four arguments and a `struct socket *`. Both texts exist on the host, they differ, and the shipped hook matches the first. This is the row §39 got backwards for `tcp_sendmsg` |
| 3 | `timeout … /tmp/n23/warden-n23 --config vol.toml` and, from a second shell, `bpftool prog list \| grep warden_vol` | the startup line reads `ON, 4 hook(s) attached (tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg+udp_recvmsg)` and `bpftool` shows four `warden_vol_*` programs. Do **not** `grep -c fexit`: fexit programs are listed with type `tracing` (§22 step 1), so an fexit grep prints 0 even when all four attached | **PASS — the verifier accepted it.** Startup line matched exactly, and `bpftool prog list` showed four `tracing` programs: `104 warden_vol_tcp_out`, `105 warden_vol_tcp_in`, `106 warden_vol_udp_out`, `107 warden_vol_udp_in`, with maps `31 hash net_volume` and `32 percpu_array net_volume_stat`. `warden_vol_udp_in` carries its own tag (`aaba3a5a0d2f5906`), i.e. a distinct program body, not a duplicate of the egress one. **Stage ۱۶f is REALISTICALLY_TESTED from here.** Say it precisely: the *hook list* matched, but the binary that ran still carried the pre-§23 caveat sentence ("…whether an IPv6 datagram reaches `udp_recvmsg` at all is UNVERIFIED…") — step 5 is what retired that sentence. It was rewritten from these measurements and then re-verified on the host by a second bounded throwaway run (~20:22 UTC, same kernel, same config), which printed the new wording: `An IPv6 datagram reaches NEITHER datagram hook: it is sent and read through udpv6_sendmsg and udpv6_recvmsg, which this build does not attach, so IPv6 datagram volume is missing in both directions rather than one-sided.` A line is only as live as the binary that prints it |
| 4 | a v4 datagram test: `systemd-run --scope` a listener with a fixed buffer, send N datagrams of known size inside that scope, read the tick's `in …B/… ops` for the scope's cgroup | `bytes_in` = what the reader actually received and `ops_in` = the number of `recvmsg` calls that returned a positive count. Compare with the listener's own printed byte count; a mismatch is the finding, either way | **PASS, and it closed §22's gap.** The test printed `client sent 102400 bytes in 100 datagrams, server received 95232 bytes in 93 datagrams` (7 datagrams lost to the receive buffer — real UDP, not a defect). The tick for `/system.slice/n23-a.scope` read **`out 102400B/100 ops, in 95232B/93 ops`**. Every send counted, and `bytes_in`/`ops_in` equal to the *received* figure, not the sent one — the hook counts what a reader got, which is the only honest ingress definition. §22's same-shape measurement was `Δbytes_in 0 / Δops_in 0` for 137 KiB. **Bonus: this is also the row that names a LIVE transient scope** — §22 only ever saw a destroyed one printed as `<cgroup gone…>`, because the scope died before the next tick; the probe held its scope open past a tick boundary and the path appeared. That §22 UNVERIFIED item is closed by the same run |
| 5 | the same test over IPv6 | **This is the question the coverage line refused to answer.** If `bytes_in` moves, delete the IPv6 sentence and record the measurement. If it does not, keep the sentence and add the measured reason | **THE FINDING — and it is larger than the caveat.** An IPv6 datagram is counted in **neither** direction. `n23-b.scope` (run 1) and `n23-h.scope` (run 2) each moved 102400 B sent / 95232 B received over `udp://[::1]` and **appeared in no tick at all**, twice, while the byte-for-byte IPv4 twin appeared in the same windows with both halves. Cause: this kernel routes an AF_INET6 datagram socket's `sendmsg`/`recvmsg` to `udpv6_sendmsg`/`udpv6_recvmsg` (both present in `available_filter_functions`, both *not* attached). So "datagram ingress may still be one-sided" was wrong in the benign direction: it is not one-sided, it is absent, and it was absent on the **egress** side too — which stage ۱۶b's own bullet had implicitly claimed. Control rows: **stream v6 is fine** (`n23-i.scope out 1048576B/64 ops, in 1048576B/20 ops`) and v4 (`n23-j.scope out 1048576B/64 ops, in 1048576B/19 ops`), because `tcp_sendmsg`/`tcp_cleanup_rbuf` are address-family agnostic. Closing it means **two more programs** (`fexit/udpv6_sendmsg`, `fexit/udpv6_recvmsg`) — an owner decision, not a tidy-up, so it is recorded and not shipped |
| 6 | peek-then-read: `recv(MSG_PEEK)` 1 KiB, then `recv` the same 1 KiB, and read the delta | ~2 KiB of `bytes_in` for 1 KiB of delivered data, because the hook has no flags argument and the peek really did copy | **PASS at exactly the predicted figure.** `n23-c.scope` printed `out 1024B/1 ops, in 2048B/2 ops` for one 1024-byte datagram. The caveat in `coverage_line` is now a measured number instead of an inference, and the inflation is 2× for a peek-then-read, N+1 copies for a poller that peeks N times |
| 7 | `[net_volume] enabled = false` while traffic moves | 4 programs still attached, `bumps` flat, `bytes_*` unchanged: the gate mutes accounting without un-attaching | **PASS.** Coverage line printed `OFF`, and `bpftool prog list` still showed all four `warden_vol_*` (ids `171`–`174`) — attach is at load, the gate is in-program. A 100×1024-byte v4 datagram test then ran inside `n23-k.scope` and produced **zero** `net_volume:` lines in the whole window, with `bpftool map dump name net_volume` returning `[]`. Proves the knob, not the hook |
| 8 | rollback, same checks as §22 step 7 | `bpftool prog list \| grep -c warden_vol` = 0, `net_volume*` maps = 0, warden `active` with `NRestarts=0`, both md5s unchanged, `/tmp/n23` gone, the transient units reset, production containers untouched | **PASS.** `warden_vol` progs 0, `net_volume` maps 0, no `n23` process anywhere in `ps`, unit `active` with `NRestarts=0`, live binary md5 `55642912a2c4` and live config md5 `6c119e30f546` identical to step 0, `/tmp/n23` removed, transient units cleaned, and all six containers still `Up 34 minutes` — never restarted, never touched |

Deliberately **not** part of this run, for the same reason §22 step 6 produced no number:
no overhead or throughput claim. Three iperf runs on a host that also runs the database
have a spread wider than anything a fourth map bump could do, and per-program run time
would need `kernel.bpf_stats_enabled = 1`, which is a host sysctl change nobody has
authorised. If cost is ever measured, it is measured with repetitions and a stated
variance, and the number goes in this table — not in a README sentence.

Updated alongside this run, in the same change: `bpf/warden.bpf.c`'s comment above
`warden_vol_udp_in`, the coverage sentence in `src/net_vol.rs`, `README.md`, `SECURITY.md`,
`DESIGN.md` §۳b, `config/warden.toml`, `tests/net_volume_abi.rs`'s header, and the roadmap
row for stage ۱۶f. The label for ۱۶f is now **REALISTICALLY_TESTED on the deployment
kernel**, with two things it does **not** claim: cost (the paragraph above) and any coverage
of IPv6 datagrams, which step 5 found to be absent in both directions and which needs two
new programs — an owner decision — to fix.

## 24. `--doctor`: the host preflight that loads nothing

W2K-20's first half. `--check` deliberately answers only from the config file, which is
why its volume line ends "the hooks and their totals are unknown here"; `--doctor` is the
command that answers the kernel half without becoming a probe — it reads `/proc` and
`/sys`, calls no `bpf()` syscall, loads nothing, attaches nothing and starts nothing. That
makes this section different in kind from §22/§23: there is no risk to the host here, and
nothing to roll back, because no kernel object ever touches it.

Throwaway build only (`target/release/warden`, sha256 `63b37f7d…`, object inside it
`a7f617a3…` / 1 211 600 bytes = the object §23 shipped), copied to `/tmp/warden-doc` with a
16-byte synthetic config; both deleted at the end. The production binary
(`/usr/local/sbin/warden`, md5 `55642912a2c4…`) and config (md5 `6c119e30f546…`) were not
touched, and the running service was not restarted.

| step | command | expected | result |
|------|---------|----------|--------|
| 1 | `/tmp/warden-doc --version` | one line: version, object length **and an object digest** | **PASS.** `warden 0.1.0 — eBPF object 1211600 bytes (fnv-1a da2c8aefd34f673f)`. The digest is the point: length alone cannot separate a current build from a stale one, and on this tree a comment-only edit moves the bytes while the length holds at 1 211 600 |
| 2 | `--doctor` **as the unprivileged user** | the `--check` lines, then host lines, with the symbol source named as `/proc/kallsyms` and labelled as the weaker one | **PASS.** `kernel 6.12.107+deb13-amd64`, BTF `present`, cgroup v2 `present`, and all four attach targets `present` + the two `udpv6_*` names `present`, source `"/proc/kallsyms, which lists names but not whether ftrace can take a probe on them"` — the sentence tells the operator which claim was *not* made |
| 3 | `sudo -n /tmp/warden-doc --config /tmp/doc2.toml --doctor` | the same lines, but the source must switch to `available_filter_functions`, the list ftrace itself accepts | **PASS.** `Source: /sys/kernel/tracing/available_filter_functions (the list ftrace itself accepts, so a name here is an attachable one)`. Same six names, all `present` — so on the deployment kernel the IPv6 gap is now stated from the authoritative list: `udpv6_sendmsg`/`udpv6_recvmsg` **are** attachable, which is what makes the fix an owner decision about two programs rather than a question about the kernel |
| 4 | `diff <(--check output) <(--doctor output minus its own lines)` | `--doctor` must be a strict superset — one account of the config, printed by both commands | **PASS.** `SUPERSET-OK`, 13 lines from `--check`, 20 from `--doctor`, and every extra line begins `warden: doctor:`. Nothing in the policy half changed wording between the two, which is what makes the shared code path safe to document |
| 5 | the net_volume `ON` line next to the host lines | the coverage sentence must still say the hooks are unknown in this path | **PASS.** `ON by policy, but the kernel object is not loaded in this path — the hooks and their totals are unknown here; nothing is being counted until the agent runs`. `--doctor` reports attachability of the targets; it does not report a running agent, and the two lines say so in different voices |
| 6 | cleanup | temp binary and configs gone, no `warden-doc` process, `warden_vol` progs 0, `net_volume` maps 0, unit `active` with `NRestarts=0`, both live md5s unchanged, containers untouched | **PASS.** `tempfiles=0`, `warden_vol_progs=0`, `net_volume_maps=0`, `unit=active restarts=0`, live binary `55642912a2c4…` and config `6c119e30f546…`, all six containers `Up 2 hours`. **`pgrep -fc warden-doc` printed 2 and that number was the ssh command matching its own pattern** — the §22 lesson a second time, on a different string: the authoritative check that nothing is running is `ps -eo pid,comm,args` with the grep excluded, which returned `NONE` |

Deliberately **not** part of this section: any claim that a `present` target will load.
Three levels decide whether a sensor exists on a host — clang accepts the C, the verifier
accepts the bytecode and its BTF relocations, and attach plus a bump in the right map row —
and `--doctor` speaks only to the first. §22/§23 remain the record for the second and third,
and the `CANNOT TELL` state exists precisely so that this command can never be the source of
a §23-step-1-style false negative: on this host `available_filter_functions` is mode `0440
root:root`, and reading its `Permission denied` as `ABSENT` would have published four working
hooks as missing.

## What this runbook does not prove



- **§23 ran, and answered both of its open questions — one of them badly.** The hook met
  the verifier, attached as one of four `tracing` programs, and counted a known IPv4
  datagram transfer byte-for-byte (`out 102400B/100 ops, in 95232B/93 ops`), so stage ۱۶f
  is no longer a local-only claim. The `MSG_PEEK` question resolved exactly as the caveat
  predicted (1024 bytes delivered, `in 2048B/2 ops`). The IPv6 question resolved the other
  way: a v6 datagram reaches **neither** datagram hook, so its volume is missing in both
  directions, and the shipped coverage line now says that in those words instead of
  calling it unresolved. What §23 still does not prove: the **price** of the fourth hook
  (no benchmark, same reason as §22 step 6), any behaviour at the map's 512-cgroup bound
  (`refused` was 0 throughout), or anything about kTLS — and it measured `udp://[::1]`,
  not the `fe80::` link-local the plan named, which is a different route through the same
  `udpv6_*` functions but was not itself observed.
- **§22 step 6 (cost) has no result.** The load, the attach, the bump, the cgroup-id → path
  naming, the UDP-ingress gap and the rollback all produced measurements on the deployment
  kernel (see "What the run produced" above), and stage ۱۶b is `REALISTICALLY_TESTED` for
  those. What is still unproven is the *price*: three runs with the gate off and three with
  it on gave medians of 684.5 and 799.6 MB/s on a loopback transfer whose own spread was
  384.9–915.5 MB/s, so the only honest reading is "not measurable at this resolution", not
  "cheap". Per-program run time would need `kernel.bpf_stats_enabled = 1` on the host —
  a sysctl change nobody authorised — so the cost stays UNVERIFIED. Two things this run
  did not prove, of which §23 has since closed one: that the walk names a *live*
  transient scope (it only ever saw a destroyed one, printed as
  `<cgroup gone or beyond the walk bound>` — §23 step 4 then held a scope open past a tick
  and got `/system.slice/n23-a.scope` named with both halves counted), and any behaviour at
  the map's 512-cgroup bound (`refused` stayed 0 in both runs, so the refusal counter has
  been read but never exercised).
- §20 proves what `--check` decides at load, on the config the host really runs. It
  does not prove anything about a byte on the wire: no POST was sent through the
  bridge, no beat was delivered, and `allow_public_plaintext = true` was never
  exercised by a *running* agent (the service was not restarted for this stage, and
  the flag changes only whether a config loads). The transport itself is unchanged —
  still cleartext HTTP, still `https://`-refusing — so this stage narrows what an
  operator can *misconfigure*; it does not harden a single request.
- §19 has never been run. The forgeable-`comm` path is closed by unit tests plus a
  deliberate mutation check (the old comm-only rule, restored for one run, makes the
  forged-comm test fail) — that proves the *judgement*, not that a spoofed load
  reaches userspace with the name still forged on a given kernel. It also needs
  `CAP_BPF` and a root throwaway load on the privileged host, so it is UNVERIFIED
  until someone with that access runs it and records the finding's `detail` here.
- Nothing in §17 has been observed *as a running agent's tick*. The userspace
  path itself has — parse, diff, attribution and cost, on the build host AND as root
  on the deployment host, with `--socket-snapshot`, unprivileged and then privileged,
  and the numbers in steps 3 and 9 are from those two hosts — but the periodic call
  inside `main.rs`, the SIGHUP reconfiguration of a live reconciler, and the
  sensor-side `note()` feeding are exercised only by unit tests and a one-tick CLI.
  The root-side attribution expectation (step 3's "most inodes attributed") is no
  longer a blank: it measured `17 of 17 socket(s) — exhaustive` on the deployment
  host. Two things are still blank, and they are the same two: the *periodic* path
  on a running agent, and every socket in another network namespace (step 7), which
  this stage deliberately does not reach and which §18 now sizes from the other side
  (86.4% of one run's accepted flows were in namespaces the pull path cannot read).
- Nothing in §18 has been observed *as a record*. The load gate has — the object in
  this tree returned 0 from `bpftool prog loadall`, all 22 programs, on
  `6.12.107+deb13-amd64`, unattached, after the CO-RE relocation defect (step 1) was
  found and fixed — and the pair's *shape* has, by a counters-only copy of the same
  reads on the same kernel. What has never happened anywhere is a `WARDEN_FLOW`
  crossing a ring buffer into `RawEvent::decode`, out through the journal line, and
  into the per-sensor drop counter. The shipped program's own runtime is UNMEASURED
  (step 11's numbers are an over-reading probe's), the third kernel is covered by
  nothing, the netns-inode→workload mapping is not built (step 10), and none of this
  is deployed: the binary running on the deployment host predates stages 14–16 and
  its `/etc/warden/warden.toml` has no `[network_snapshot]` section at all.
- Nothing in §15 has been observed *as a record* on a kernel — but its step 1 is no
  longer a blank: `bpftool prog loadall` of the stage-13 object returned 0 on
  `6.12.107+deb13-amd64`, which is the CO-RE verification that section asks for and the
  reason N-14 is closed for that kernel. A third kernel is still covered by nothing. The
  accessor spelling (`sk->sk_protocol`, **not** `__sk_common.skc_protocol`, which the
  kernels here do not have — `make bpf` is what found that) is confirmed on
  `7.0.0-15-generic` and `6.12.107+deb13-amd64` only, and the failure mode on a kernel
  that lacks the member is the agent refusing to start, not a missing field, because the
  loader propagates the first program-load error. §15 step 1 exists to catch that before
  a deploy, not after.
- §15 proves nothing about *which* socket a record belonged to once the process is gone:
  the transport is stamped at the hook, but a flow still has no socket cookie and no
  per-flow byte counter (N-03, N-04). Stage ۱۶b's N-05 counters are per **cgroup**, so
  they cannot be joined to a flow record either — "which connection moved the bytes" is
  still unanswered even with `net_volume` populated. The connect *outcome* — N-02 — is
  what stage 14 added and §16
  covers, and it is deliberately not a finding, so nothing downstream can join a verdict
  to a flow yet (N-07, F-38.1). A `udp` label on a CONNECT record still means only that
  the dial was made with a UDP socket — not that a datagram arrived anywhere.
- Nothing in §16 has been observed *through Warden* either, and the distinction is the
  whole caveat: the kernel's answer was measured with a throwaway kprobe/kretprobe pair
  (§42), which proves the retval shape and the 90.6% in-flight share and says nothing
  about Warden's own reserve/stamp/submit path. Three rows are UNVERIFIED everywhere,
  including in tests that only invent the bytes: `-ETIMEDOUT` has never been produced by
  anything, and neither have `blocked`, `interrupted`, `already_connected` or
  `failed_other` — those four are mappings from codes the throwaway probe never returned,
  so a live host is the first place they can be seen at all. The pair's cost is
  unmeasured (step 11), and the mute path is code-pinned rather than run (step 9). On a
  kernel where `__inet_stream_connect` is not attachable the stage is not merely
  unverified — the agent will not start, because the loader is fail-closed (step 1, N-14).
- A writable **mapping** created before the guard is armed can still write:
  page faults do not pass through `file_permission`. Documented in
  `DESIGN.md`; not addressed here.
- The privileged test loads and attaches only `file_permission` and
  `inode_setattr`. The other eighteen programs are attached by the loader at
  startup but have no test that loads and attaches them individually.
  `tests/ring_size_override.rs` loads the whole object — every program is
  verified by the kernel on the way in — but it attaches none of them, and on a
  host without `CAP_BPF` it prints SKIPPED instead of passing.
- Concurrency beyond the in-process burst test: the deposit cursor and audit
  hash chain are separate backend checks.
- The enrichment cache (§13 step 5) is invisible from outside the process: the
  fetch/hit counters are asserted in `src/detect.rs` tests and never reach the
  journal or a finding, so a live host can only see the saving through strace.
  A `/proc` mounted `hidepid=` behaves as it always did — the reads fail, the
  fields stay empty, and nothing is cached for a pid whose start time cannot be
  read — but that fail-open path has only ever been exercised in tests, not on a
  host that mounts `/proc` that way.
- Nothing in §14 has been observed on a kernel. The delivery class is read at the
  hook, and the reach of that hook — which `si_code` values can arrive at all — is
  established from kernel *source* plus `strace` of throwaway probes, not from a
  Warden run: this host refuses the load (`kernel.unprivileged_bpf_disabled = 2`), so
  steps 1–6 are UNVERIFIED until someone with `CAP_BPF` runs them. Two of them
  (§14 step 4's silent crash and silent timer expiry) are claims about the kernel
  that Warden's own silence would be easy to misread as success — the control inside
  that step is what makes the observation mean anything.
- The `aio_or_usb` exclusion from the self-termination pass is reasoned from
  `kill_pid_usb_asyncio()` calling the hook on a completion path. No usbfs URB was
  ever made to signal a protected pid here, so the shape (actor == target with a -4
  record) has never been produced outside a unit test.
- This stage changes no tier on the host as it runs today. The live journal it was
  measured against (read-only, `journalctl -u warden`, the whole retained journal at
  2026-11-01) held 4001 signal findings — SIGTERM 3773, SIGKILL 185, an unnamed
  signal 42, SIGHUP 1 — and **none** of them had `actor_pid == target_pid`; so §14
  verifies a correctness and forensics fix, not a noise reduction, and a run that
  finds *no* self-termination line is the expected result rather than a failure.

## §55 — current-source delta: IPv6 datagram volume hooks (NOT EXECUTED)

The §23 measurements above remain the authoritative live record for the **four**
volume programs that existed then. They are history, not proof of the current
object. This revision adds `fexit/udpv6_sendmsg` (`warden_vol_udp6_out`) and
`fexit/udpv6_recvmsg` (`warden_vol_udp6_in`) and the loader now attempts all six
hooks independently.

**Historical revision record (§55/M16 IPv6 addition).** The program count below
belongs to that revision and is not the current tree. At that revision the object
shipped 38 programs: 16 observational sensors, 6 volume counters, 6 LSM
guarded-file hooks, 4 optional cgroup egress hooks and 6 optional set*id probes.
Do not reuse this section as live evidence for the credential/sensitive-file delta
or as a program count for the current tree (see `README_TECHNICAL_REFERENCE.md`).

**Status: IMPLEMENTED_NOT_VALIDATED_LIVE.** What was actually done here:

- `make bpf` rebuilt the object with 32 programs at that revision; the embedded object matches the
  on-disk object byte-for-byte, and the unprivileged ABI/coverage tests pass.
- The argument lists mirror the host's `struct proto::sendmsg` (3 args + `ret`)
  and `struct proto::recvmsg` (5 args + `ret`) prototypes already pinned by
  `tests/net_volume_abi.rs`; §24 recorded the two `udpv6_*` names as attachable
  on the deployment kernel.
- No `bpf()` call, verifier run, attach, map read or datagram was produced in
  this pass. The host is unprivileged (`EUID=1000`, `CapEff=0x0`).

What §24/§55 still require on an isolated privileged host before this claim can
be called live-verified: the verifier accepts both programs; `bpftool prog list`
shows six `warden_vol_*` programs; the startup line reads `ON, 6 hook(s)
attached (...+udpv6_sendmsg+udpv6_recvmsg)` or names the specific ones that
failed; and a known `udp://[::1]` transfer lands as a `net_volume` row with both
`bytes_out/ops_out` and `bytes_in/ops_in` moving. Until then, a zero IPv6
datagram total is `UNKNOWN`, not evidence of quiet traffic.

## §56 — current-source delta: clock lineage and cadence guard (NOT EXECUTED)

This revision also closes two unprivileged correctness gaps in the existing
pipeline. Neither is a kernel-behaviour claim; both are source/A BI facts
checked by focused tests.

- `src/c2.rs` refuses a zero (`ts_ns == 0`, meaning "no kernel event") or a
  re-delivered sample whose timestamp is older than that actor's last sample.
  The ring is per-CPU, so record order is not timestamp order; appending a late
  record would underflow the interval subtraction and could turn a clock
  anomaly into a negative interval. The deterministic tests
  `zero_and_rewound_kernel_timestamps_are_never_counted` and the existing
  cadence cases pass; they do **not** prove anything about live ring ordering.
- `Backend/sentinel/api.py` now validates and stores the full clock lineage:
  `observed_at_unix_ms`, `kernel_event_ts_ns`, `kernel_event_unix_ms`,
  `kernel_event_clock` and `event_time_clock`. A `kernel_monotonic` label with
  no raw/converted pair, an `agent_observed_at` label carrying a kernel stamp,
  and a kernel Unix time disagreeing with `occurred_at` are refused whole-batch.
  Focused pytest cases pass; they do **not** prove end-to-end transport,
  backend availability, or that a running agent's kernel clock is correct.

Status of this section: `VALIDATED` for deterministic Rust/backend behaviour;
`UNKNOWN` for live kernel ordering, clock correctness and delivery under load.

## §57 — M15: six-hook accounting, target BTF, clock lineage and stored events (EXECUTED)

§55 and §56 above are kept verbatim as historical `NOT EXECUTED` sections. This
section supersedes their open questions for the current object; it does not
retroactively make those sections live evidence.

**Environment and isolation.** Everything privileged happened in libvirt VM
`debian13` (`6.12.107+deb13-amd64`, target BTF SHA-256
`ccdf5d7ea5d5c3f28501456d0f4bec1cad4cc6d036cd700b9a25c40452acbdb4`, 4,964,214
bytes). The host workstation stayed unprivileged (`EUID=1000`, `CapEff=0x0`).
The installed four-hook `warden` service was stopped before the run; one
throwaway agent used `<lab-home>/m15/vol.toml` with `enabled = true`,
`interval_secs = 10`, `report_min_bytes = 0`, and traffic confined to cgroup
`/sys/fs/cgroup/m15traffic` (id `10481`). No host enforcement or network
experiment was performed.

**1. Target BTF compatibility is preflight, not a bump.** `src/btf_compat.rs`
reads raw vmlinux BTF with pinned skip sizes (`INT` extra 4, `DATASEC` 12×vlen,
`TYPE_TAG` 0, `VAR`/`DECL_TAG` 4, `ENUM64` 12×vlen, `STRUCT`/`UNION` 12×vlen,
`ENUM`/`FUNC_PROTO` 8×vlen, `ARRAY` 12) and rejects unknown kinds instead of
guessing. The magic is `0xeb9f` (disk bytes `9f eb`); the earlier `0xebf9` typo
was found by live doctor output. Real kernel BTF exposed four desynchronising
size errors that synthetic fixtures missed; after the fixes the regression
passes on both kernels with `WARDEN_M15_REQUIRE_COMPATIBLE=1`:

| Kernel | Result | Evidence |
|---|---|---|
| Ubuntu 26.04 `7.0.0-15-generic` | 4 `btf_compat::` tests pass, all six prototypes `COMPATIBLE` | final report (Ubuntu 26.04 host) |
| VM `6.12.107+deb13-amd64` | 4 tests pass, all six `COMPATIBLE`, doctor prints six `COMPATIBLE` lines | `M15_09_vm_btf_parser_fixed.txt` |

The VM release binary was rebuilt after the parser fixes from the same object:
SHA-256 `5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a`,
1,243,776 bytes, FNV-1a `0x12b9ea8166db40df`. `--doctor` remains **preflight
only**: it proves the prototypes match this build and the six names exist in
`/proc/kallsyms`; it does not prove verifier acceptance, attach, or a landed
bump. The stale `UNKNOWN` doctor output in `M15_07_vm_doctor_health_raw.txt` is
retained unchanged as the before-picture.

**2. Verifier, attach and controlled deltas.** The clean run
(`M15_11_vm_fixed_parser_clean_traffic.txt`) recorded six `warden_vol_*` programs
attached (IDs `156`–`161`), maps `45 net_volume` and `55 net_volume_stat`, and
the startup line `ON, 6 hook(s) attached
(tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg+udp_recvmsg+udpv6_sendmsg+udpv6_recvmsg)`.
Deltas for the isolated cgroup, from `M15_11_traffic_deltas_v2.md`:

| Phase | bytes_out / ops_out | bytes_in / ops_in | `udp6_out/in` invocation deltas | Meaning |
|---|---|---|---|---|
| v4 UDP | 5000 / 5 | 5000 / 5 | 0 / 0 | existing v4 path still counts |
| v6 UDP | 2800 / 4 | 2800 / 4 | +4 / +4 | `udpv6_*` hooks attached and charged |
| IPv4-mapped on v6 socket | 3000 / 6 | 1500 / 3 | +3 / +3 | v6-socket path, mixed wire family |
| `MSG_TRUNC` | 1000 / 1 | **64 / 1** | 0 / 0 | `min(ret, len)` cap, not `ulen` |
| `MSG_PEEK` | 600 / 2 | 900 / 3 | 0 / 0 | copy counted, as documented |
| zero-length | 0 / 1 | 0 / 1 | 0 / 0 | call counted with no bytes |
| TCP | 999 / 1 | 999 / 1 | 0 / 0 | unchanged stream path |
| concurrent | 8000 / 40 | 8000 / 40 | 0 / 0 | last-write-wins totals stay additive |

Six per-hook invocation slots increment before the emit gate and the map-full
check; a large invocation count with small byte deltas therefore describes other
cgroups on the host, not a miscount in the isolated one. `ops` is a completed,
charged call (errors and zero-byte calls included) while the gate is on and the
row exists. `M15_10_vm_fixed_parser_live_run_no_cgroup_INVALID.txt` is retained
but invalid: its traffic ran before the isolated cgroup existed.

**3. Clock lineage, C2 and observability.** `src/bridge.rs` brackets the kernel
sample with userspace observations, detects time-namespace/monotonic failures and
emits an explicit `kernel_event_conversion` status. A failed conversion drops
`kernel_event_ts_ns`, `kernel_event_unix_ms` and `kernel_event_clock`, labels the
event `agent_observed_at`, and ships a reason. `src/c2.rs` computes jitter,
median and MAD over one named population, with both full-window and current-run
statistics; a long gap does not get split into two unnamed populations.
`src/doctor.rs`/`src/health.rs` report the six-hook preflight, invocation totals
and object canary without turning any of those into a coverage claim.

**4. SENTINEL stored-event evidence.** `M15_13_backend_clock_stored_events.txt`
records six focused Django/pytest cases: 6 passed, 62 deselected. Each accepted
envelope is POSTed through the API client, read back with
`SecurityEvent.objects.get()`, and checked for stored metadata plus
`digest_matches()`; contradictory lineages are refused whole-batch with no
partial row. This is `FUNCTIONALLY_VALIDATED` for ingest/persistence. It is not
proof that a running agent produced such an envelope, that the bridge delivered
it, or that the kernel clock conversion was correct on a live host.

**5. Restoration and boundaries.** `M15_12_vm_cleanup_restore.txt` records the
throwaway agent stopped, the isolated cgroup removed, zero throwaway
progs/maps, and the installed `warden` service active again with only its
original four `warden_vol_*` programs. No overhead or soak claim is made here:
see `M15_13_performance_no_claim.md`. Historical §22's six-run loopback spread
(384.9–915.5 MB/s) is still the reason an unbenchmarked "cheap" claim would be
unfounded, and no `kernel.bpf_stats_enabled` change was authorised.

## 24. Mission 16 — current-source VM revalidation without stopping the service

Do not repeat this on a host you need. Use the disposable libvirt VM with a
known recovery snapshot and keep the installed service untouched. The M16 run
used `debian13`, kernel `6.12.107+deb13-amd64`, snapshot `m15_baseline`
(recovery: `virsh snapshot-revert debian13 m15_baseline`). Baseline evidence is
`Warden/evidence/m16/M16_06_vm_baseline.txt`.

1. Build only the changed userspace source in the existing VM tree; never
   regenerate the BPF object:

   ```sh
   scp Warden/src/config_engine.rs <lab-user>@<lab-vm-ip>:<lab-home>/m15/build/src/
   ssh <lab-user>@<lab-vm-ip> \
     'cd <lab-home>/m15/build && PATH="$HOME/.cargo/bin:$PATH" \
      CARGO_TARGET_DIR=<lab-home>/m15/target cargo build --release --offline'
   ```

2. Validate the throwaway config as the same privilege that will run the agent.
   An unprivileged planner correctly refuses `net_volume.enabled = true` when
   `perf_event_paranoid` blocks it (`M16_09`); root sees `perf_gate=VERIFIED`
   and passes (`M16_10`). Do not convert that `FAIL` into a pass.

   ```sh
   # schema_version = 1, mode = "observe", [net_volume] enabled = true
   sudo <lab-home>/m15/target/release/warden \
     --config-validate --strict --config <lab-home>/m16/live/warden.toml
   ```

3. Start one throwaway agent with an exact config path, run traffic only inside
   an isolated cgroup, and identify its BPF maps by ID because the installed
   service already owns maps with the same names. The M16 run recorded ten
   `warden_vol_*` programs and four volume maps while the installed service,
   `MainPID=19319`, stayed active with `NRestarts=0`.

   ```sh
   sudo -n mkdir -p /sys/fs/cgroup/m16traffic
   CGID=$(stat -c %i /sys/fs/cgroup/m16traffic)
   sudo -n nohup <lab-home>/m15/target/release/warden \
     --config <lab-home>/m16/live/warden.toml --debug > <lab-home>/m16/live/agent.log 2>&1 &
   sudo -n sh -c "echo \$\$ > /sys/fs/cgroup/m16traffic/cgroup.procs; \
                  exec python3 <lab-home>/m15/traffic.py v6"
   sudo -n bpftool map dump id <new-net-volume-map-id>
   ```

4. Clean up by exact PID, remove the cgroup, and assert that the installed
   service and its four volume programs/maps are unchanged (`M16_10`). A normal
   user cannot kill the root child of `sudo`; use `sudo -n kill` with the exact
   throwaway PID only.

   ```sh
   pgrep -f '^<lab-home>/m15/target/release/warden --config <lab-home>/m16/live/warden.toml'
   sudo -n kill <throwaway-pid>
   sudo -n rmdir /sys/fs/cgroup/m16traffic
   systemctl show warden -p MainPID -p NRestarts --no-pager
   sudo -n bpftool prog show | grep 'name warden_vol_'
   ```

The performance variant (`M16_11`, `M16_12`) used the generated `essential`
profile, a 60 s loopback UDP/TCP/exec workload in `/sys/fs/cgroup/m16perf`, and
the same exact-PID cleanup. It measured 32,797 ring submissions, 0 drops for
that workload, 3.400 s agent CPU and +732 KiB RSS. These are one-VM observations
with a co-resident installed agent; they are not universal thresholds or a
long-duration soak.
