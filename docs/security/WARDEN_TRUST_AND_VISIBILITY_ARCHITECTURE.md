# WARDEN Trust and Visibility Architecture

Status: campaign supporting document. It describes source-level behavior only and
does not grant kernel, live, production, or enforcement qualification.

## 1. Trust zones

| Zone | Boundary | What WARDEN can assert |
|---|---|---|
| Policy/configuration | WARDEN-owned file, held parent descriptor, opened-inode checks | The bytes read came from the same inode that was validated; its owner/type/mode were acceptable at open time |
| Kernel sensors | BPF programs and maps loaded by the agent | Per-hook load/attach state and per-sensor counters when the kernel reports them |
| Decode/enrichment | Ring record → `Event` → `/proc`-derived metadata | Which record was decoded, which fields were present, and where enrichment could not resolve identity |
| Detection | One `Detector::judge_and_drain` seam | A verdict, a finding stream, and an observation ledger; no second detector or correlation engine |
| Delivery | Findings → journal → spool → WardenCloud | Produced/delivered/replayed/isolated/quarantined/durable counts and explicit loss |
| Diagnostics | `--check`, `--doctor`, `--health`, telemetry lines | What this process could observe; UNVERIFIED where privilege was not available |

## 2. State vocabulary

The architecture deliberately separates:

- **loaded** — an object/program was loaded into the kernel.
- **attached** — a specific hook link was confirmed.
- **collected** — a ring record or map value was actually read.
- **detected** — the single judge emitted a finding.
- **durable** — the finding was written to the spool.
- **verified** — an external receiver or authoritative source confirmed it.

A quiet ring is not evidence of a quiet host. A `None` identity is not pid 0.
An unread counter is not zero loss. `UNKNOWN` is never reduced to `HEALTHY`.

## 3. Trusted file path

`secure_fs.rs` resolves the parent directory once, holds its descriptor, and
opens the final component with `O_NOFOLLOW` through `openat2()` when available,
falling back to descriptor-relative `openat()` otherwise. Metadata is taken from
the opened file, not from a second path lookup. Publication uses an exclusive
temporary inode, descriptor `fchmod`, `renameat` against the held directory, and
file/directory `fsync`.

`TrustPolicy`:

- `config()` — strict owner/mode checks; refuses unsafe policy files.
- `spool()` — strict checks with descriptor repair to `0600`.
- `audit()` — same inode validation, but reports a loose mode as a diagnostic.
- `evidence()` — test-only strict policy.

## 4. Hook lifecycle

LSM programs use a per-hook state machine. Confirmed links are rolled back if
the complete set cannot be attached; a partial LSM policy is never presented as
enforced. Network enrichment uses four optional halves:

- `connect_start` / `connect_result` on `__inet_stream_connect`
- `accept_start` / `accept_flow` on `inet_accept`

Each half has its own state. A missing half degrades only its pair and keeps
core sensors running. `main.rs` publishes these facts as DEBUG lines and as
telemetry claims. Continuous re-attachment checking is not performed and is
declared `UNKNOWN`.

## 5. Anti-tamper visibility

`Detector::VisibilityLedger` counts tamper-shaped kernel events at the single
`judge` dispatch point before exemptions are applied. It separately counts
findings emitted from those events. This distinguishes:

- no event observed;
- event observed but judged benign;
- event observed and a finding emitted.

The periodic telemetry line reports both counts. The ledger is a counter at the
existing seam, not a new detector, correlation engine, or rule set.

## 6. Consolidated detector output

`judge_and_drain` is the only event-to-finding seam. Its fixed order is:

1. primary judge;
2. persistence lifecycle drain;
3. network-intelligence drain.

This removes early-continue and duplicate-response paths while preserving all
existing rules and severity decisions.

## 7. Cross-domain identity

Persistence records bind an actor to `(pid, starttime)` when the kernel supplied
a start time. A recycled pid cannot inherit a previous actor's lifecycle
evidence. Missing start time remains `None` and is reported as unresolved
identity rather than invented.

## 8. Deployment boundary

Service sandbox/capability declarations are reviewed context, not re-qualified.
No license, enforcement default, kill policy, kernel object, or release artifact
was changed. See `WARDEN_RUNTIME_HARDENING_ASSESSMENT.md` for the runtime review
and `WARDEN_SENSOR_CAPABILITY_MATRIX.md` for per-sensor status.
