# RC.3 short-soak environment observations

Recorded `2026-12-13T23:27:12Z`, **during** the run and **before** any
per-criterion result was computed. This file adds observations only. It does not
change the duration, workload, schedule, thresholds or criteria pre-registered in
`RC3_SHORT_SOAK_DEVIATION.md` (`1273ea67…`, recorded `2026-12-13T23:03:34Z`).
The pre-registration file and its hash are unchanged.

## 1. Host is not dedicated

The soak guest `w-soak24` is an Incus VM on the same physical host used for the
matrix. The host has **2 logical CPUs** and **7.4 GiB RAM**. At the start of the
soak, seven other instances were running (`w-build-rc3`, `w-deb12`, `w-deb13`,
`w-rocky9`, `w-ubu22`, `w-ubu24`, `w-hostrun`), all idle after their matrix
rows. This is unlike the rc.2 24 h soak, which ran on a rented AVX2 host.

Consequence: the guest's two vCPUs share two physical cores with the host
desktop session and the other guests. The agent's `cpu_pct` is measured inside
the guest as process CPU time over wall time, so host scheduling pressure can
only make the observed value noisier; it is not a dedicated-host measurement.
The CPU result is reported as observed, with this boundary stated.

## 2. A crashed VM was removed mid-run

During the earlier Rocky Linux 10 attempt, the guest entered a UEFI exception
loop (`X64 Exception Type - 06`) and its QEMU process kept spinning at about
**76 % of one host core**. The first `incus delete` attempt failed because the
instance was still completing a restart operation, and the stuck VM remained.
It was stopped and deleted at approximately `2026-12-13T23:25:30Z`, about
15 minutes after the soak started. Host load average fell from ~6.3 to ~3.7.

Samples taken before the removal ran with that extra load. They are retained
unchanged. The full-run mean (the pre-registered criterion) includes them; no
sample is removed or reweighted, and no threshold is changed.

## 3. The driver runs the agent at debug log level

`scripts/soak/run-soak.sh` starts the agent with `--debug`, so per-event
`DEBUG` lines (one per completed dial and one per accepted connection, plus the
periodic ring line) are written to the journal. The shipped
`systemd/warden.service` runs without `--debug`, which selects `info`.

The rc.2 24 h soak used the same driver and therefore the same log level, so
the two runs are comparable to each other. The measured `soak.cpu` value
nevertheless includes journal-logging work that a shipped-profile deployment
would not perform. The pre-registered 15 % bound is applied to the measured
value as-is; the log-level observation does **not** convert a `FAIL` into a
`PASS`. A separate shipped-profile measurement, if performed, is supplementary
and will be labelled as such.

## 4. Analyzer header string

`analyze.py` (`2cc11d32…`, byte-identical to the rc.2 analyzer) prints a legacy
`=== RC.2 SOAK RESULT ===` header. The file content, the pinned artifact hash
`579f4436…`, the `run.log` artifact hash and every sample in this run belong to
`0.1.0-rc.3`. The header is a static string in the shared analyzer, not a claim
about the artifact. It is called out here so the evidence bundle is not
misread.
