#!/usr/bin/env python3
"""Evaluate a completed soak run against the pre-registered criteria.

Reads only raw artefacts (samples.csv, the unit journal, events.log, dmesg) and
prints one CLASSIFICATION line per criterion. Missing data is UNKNOWN, never a
pass. The criteria are those fixed in docs/release/RC2_SOAK_PLAN.md §4 and
re-registered unchanged for this artifact in docs/release/RC6_SOAK_PLAN.md.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import math
import re
import sys
from pathlib import Path


def num(value: str | None) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def fmt(value: float | None, unit: str = "") -> str:
    if value is None:
        return "unknown"
    if abs(value - round(value)) < 1e-9:
        return f"{int(round(value))}{unit}"
    return f"{value:.2f}{unit}"


def p95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[idx]


def slope_per_hour(points: list[tuple[float, float]]) -> float | None:
    """Least-squares slope of y vs elapsed seconds, in y-units per hour."""
    if len(points) < 30:
        return None
    n = len(points)
    mean_x = sum(x for x, _ in points) / n
    mean_y = sum(y for _, y in points) / n
    sxx = sum((x - mean_x) ** 2 for x, _ in points)
    if sxx == 0:
        return None
    sxy = sum((x - mean_x) * (y - mean_y) for x, y in points)
    return (sxy / sxx) * 3600.0


def parse_events(path: Path) -> dict[str, list[dict[str, str]]]:
    events: dict[str, list[dict[str, str]]] = {}
    if not path.is_file():
        return events
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        epoch, name = parts[0], parts[1]
        detail = parts[2] if len(parts) > 2 else ""
        fields = {"epoch": epoch}
        for token in detail.split():
            if "=" in token:
                key, _, value = token.partition("=")
                fields[key] = value
        events.setdefault(name, []).append(fields)
    return events


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", required=True, type=Path)
    parser.add_argument("--journal", required=True, type=Path)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--dmesg", type=Path)
    parser.add_argument("--duration", required=True, type=int)
    parser.add_argument("--interval", required=True, type=int)
    parser.add_argument("--warmup", type=int, default=600)
    parser.add_argument("--actual", required=True, type=int)
    parser.add_argument("--disk-free-kb", required=True, type=int)
    parser.add_argument("--spool-max", type=int, default=67108864)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    rows: list[dict[str, str]] = []
    with args.samples.open(encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            rows.append(row)

    out_lines: list[str] = []

    def say(text: str = "") -> None:
        out_lines.append(text)

    results: list[tuple[str, str, str]] = []

    def classify(cid: str, status: str, detail: str) -> None:
        results.append((cid, status, detail))
        say(f"CLASSIFICATION: {status} | {cid} | {detail}")

    events = parse_events(args.events)
    journal_text = ""
    if args.journal.is_file():
        journal_text = args.journal.read_text(encoding="utf-8", errors="replace")
    journal_lines = journal_text.splitlines()

    def event_elapsed(name: str) -> int | None:
        if name not in events:
            return None
        try:
            epoch = int(events[name][0]["epoch"])
        except (KeyError, ValueError):
            return None
        if not rows:
            return None
        try:
            first_ts = dt.datetime.fromisoformat(rows[0]["ts"].replace("Z", "+00:00")).timestamp()
            first_elapsed = int(float(rows[0]["elapsed_s"]))
        except (KeyError, ValueError):
            return None
        return int(epoch - (first_ts - first_elapsed))

    expected = max(1, args.duration // args.interval)
    elapsed_values = [int(r["elapsed_s"]) for r in rows if r.get("elapsed_s")]
    max_gap = 0
    for a, b in zip(elapsed_values, elapsed_values[1:]):
        max_gap = max(max_gap, b - a)
    if len(rows) >= 0.99 * expected and max_gap <= args.interval * 3:
        classify("soak.samples", "PASS", f"{len(rows)} samples of ~{expected}; max gap {max_gap}s")
    else:
        classify("soak.samples", "FAIL", f"{len(rows)} samples of ~{expected}; max gap {max_gap}s")

    # Planned restart window, used by availability/hup checks.
    stop_elapsed = event_elapsed("restart_stop")
    start_elapsed = event_elapsed("restart_start")
    restart_window = None
    if stop_elapsed is not None:
        restart_window = (stop_elapsed - 10, (start_elapsed if start_elapsed else stop_elapsed) + 180)

    def in_planned_window(elapsed: int) -> bool:
        return restart_window is not None and restart_window[0] <= elapsed <= restart_window[1]

    down = [int(r["elapsed_s"]) for r in rows if r.get("up") == "0" and not in_planned_window(int(r["elapsed_s"]))]
    if not rows:
        classify("soak.availability", "UNKNOWN", "no samples")
    elif down:
        classify("soak.availability", "FAIL", f"{len(down)} down sample(s) outside the planned restart, first at {down[0]}s")
    else:
        classify("soak.availability", "PASS", "no unplanned downtime samples")

    def first_after(seconds: int) -> dict[str, str] | None:
        for row in rows:
            if int(row["elapsed_s"]) >= seconds:
                return row
        return None

    baseline = None
    for row in rows:
        if int(row["elapsed_s"]) >= args.warmup and row.get("rss_kb"):
            baseline = row
            break
    if baseline is None:
        baseline = next((r for r in rows if r.get("rss_kb")), None)
    final = rows[-1] if rows else None

    base_rss = num(baseline["rss_kb"]) if baseline else None
    final_rss = num(final["rss_kb"]) if final else None
    rss_values = [num(r["rss_kb"]) for r in rows if r.get("rss_kb")]
    max_rss = max((v for v in rss_values if v is not None), default=None)
    if base_rss is None or final_rss is None:
        classify("soak.memory", "UNKNOWN", "no RSS samples")
    else:
        growth = (final_rss - base_rss) / base_rss
        tail = [
            (float(r["elapsed_s"]), float(r["rss_kb"]))
            for r in rows
            if r.get("rss_kb") and float(r["elapsed_s"]) >= args.duration - 12 * 3600
        ]
        tail_slope = slope_per_hour(tail)
        ok = growth <= 0.25 and final_rss <= 256 * 1024
        if tail_slope is not None:
            ok = ok and tail_slope <= 2048
        detail = (
            f"baseline {fmt(base_rss)} KB -> final {fmt(final_rss)} KB "
            f"({growth * 100:+.1f}%), max {fmt(max_rss)} KB, "
            f"tail slope {fmt(tail_slope)} KB/h"
        )
        if tail_slope is None:
            classify("soak.memory", "UNKNOWN", detail + " (tail too short for a slope)")
        else:
            classify("soak.memory", "PASS" if ok else "FAIL", detail)

    base_fds = num(baseline["fds"]) if baseline else None
    final_fds = num(final["fds"]) if final else None
    fds_values = [num(r["fds"]) for r in rows if r.get("fds")]
    max_fds = max((v for v in fds_values if v is not None), default=None)
    if base_fds is None or final_fds is None or max_fds is None:
        classify("soak.fds", "UNKNOWN", "no FD samples")
    else:
        ok = max_fds <= base_fds + 16 and final_fds <= base_fds + 8
        classify("soak.fds", "PASS" if ok else "FAIL",
                 f"baseline {fmt(base_fds)}, max {fmt(max_fds)}, final {fmt(final_fds)}")

    base_threads = num(baseline["threads"]) if baseline else None
    threads_values = [num(r["threads"]) for r in rows if r.get("threads")]
    max_threads = max((v for v in threads_values if v is not None), default=None)
    if base_threads is None or max_threads is None:
        classify("soak.threads", "UNKNOWN", "no thread samples")
    else:
        ok = max_threads <= base_threads + 2
        classify("soak.threads", "PASS" if ok else "FAIL",
                 f"baseline {fmt(base_threads)}, max {fmt(max_threads)}")

    cpu_values: list[float] = []
    cpu_ignored: list[tuple[str, float]] = []
    for row in rows:
        value = num(row.get("cpu_pct"))
        if value is None:
            continue
        threads_at = num(row.get("threads"))
        # A process cannot burn more CPU than its live threads allow
        # (100% per thread), and a negative utilisation is impossible. Both
        # cases are sampler corruption, not measurements: drop them and say
        # so instead of letting one bad sample move the mean.
        upper = 100.0 * max(1.0, threads_at) if threads_at is not None else 400.0
        if not math.isfinite(value) or value < 0.0 or value > upper:
            cpu_ignored.append((row.get("ts", "?"), value))
            continue
        cpu_values.append(value)
    if not cpu_values:
        classify("soak.cpu", "UNKNOWN", "no valid CPU samples")
    else:
        mean_cpu = sum(cpu_values) / len(cpu_values)
        p95_cpu = p95(cpu_values)
        ok = mean_cpu <= 15.0 and (p95_cpu is not None and p95_cpu <= 40.0)
        detail = f"mean {mean_cpu:.2f}% of one vCPU, p95 {p95_cpu:.2f}%"
        if cpu_ignored:
            first_ts, first_value = cpu_ignored[0]
            detail += (
                f"; ignored {len(cpu_ignored)} impossible sample(s) "
                f"(first ts={first_ts}, value={first_value})"
            )
        classify("soak.cpu", "PASS" if ok else "FAIL", detail)

    ring_values = [num(r["ring_total_dropped"]) for r in rows if r.get("ring_total_dropped")]
    ring_values = [v for v in ring_values if v is not None]
    dropped_line = any("DROPPED" in line and "ringbuf" in line for line in journal_lines)
    if not ring_values:
        classify("soak.ring_drops", "UNKNOWN", "no ring counter samples")
    else:
        worst = max(ring_values)
        ok = worst == 0 and not dropped_line
        classify("soak.ring_drops", "PASS" if ok else "FAIL",
                 f"max dropped since start {fmt(worst)}; DROPPED line={dropped_line}")

    loss_events = [int(re.search(r"(\d+) finding\(s\) LOST", line).group(1))
                   for line in journal_lines if re.search(r"(\d+) finding\(s\) LOST", line)]
    loss_events = [n for n in loss_events if n > 0]
    summary = re.compile(
        r"bridge: (\d+) produced, (\d+) delivered .*? (\d+) LOST, (\d+) in memory, "
        r"(\d+) waiting on disk")
    shutdown_totals = {"produced": 0, "delivered": 0, "lost": 0, "pending": 0, "count": 0}
    for idx, line in enumerate(journal_lines):
        if "shutting down:" not in line:
            continue
        # The shutdown bridge line is logged immediately after the shutdown
        # header, but other threads keep logging during the stop. Scan a short
        # window; the anchor requires a digit right after "bridge: ", which the
        # periodic line ("bridge: uplink healthy — N produced") cannot match.
        for follow in journal_lines[idx: idx + 40]:
            match = summary.search(follow)
            if match:
                produced, delivered, lost, _memory, pending = map(int, match.groups())
                shutdown_totals["produced"] += produced
                shutdown_totals["delivered"] += delivered
                shutdown_totals["lost"] += lost
                shutdown_totals["pending"] += pending
                shutdown_totals["count"] += 1
                break

    if loss_events:
        classify("soak.bridge_lost", "FAIL", f"{len(loss_events)} loss line(s), worst {max(loss_events)} finding(s)")
    elif shutdown_totals["count"] == 0:
        classify("soak.bridge_lost", "UNKNOWN", "no shutdown delivery summary")
    elif shutdown_totals["lost"] != 0:
        classify("soak.bridge_lost", "FAIL", f"shutdown summaries report {shutdown_totals['lost']} LOST")
    else:
        classify("soak.bridge_lost", "PASS", "no loss line and 0 LOST in every shutdown summary")

    last_spool = num(final["spool_bytes"]) if final else None
    end_status = events.get("end_stop", [{}])[0].get("status")
    if shutdown_totals["count"] == 0:
        classify("soak.delivery", "UNKNOWN", "no shutdown summary")
    elif shutdown_totals["produced"] == 0:
        classify("soak.delivery", "UNKNOWN", "0 findings produced")
    else:
        ratio = shutdown_totals["delivered"] / shutdown_totals["produced"]
        ok = (
            ratio >= 0.99
            and shutdown_totals["pending"] == 0
            and (last_spool in (None, 0))
            and end_status == "0"
        )
        classify("soak.delivery", "PASS" if ok else "FAIL",
                 f"{shutdown_totals['delivered']} delivered of {shutdown_totals['produced']} "
                 f"({ratio * 100:.2f}%), pending_on_disk {shutdown_totals['pending']}, "
                 f"final spool {fmt(last_spool)} B, exit status {end_status}")

    outage_start = event_elapsed("outage_start")
    outage_end = event_elapsed("outage_end")
    if outage_start is None or outage_end is None:
        classify("soak.outage_recovery", "UNKNOWN", "no outage events")
    else:
        before = first_after(max(0, outage_start - args.interval))
        after = first_after(outage_end)
        spool_peak = max((num(r["spool_bytes"]) or 0 for r in rows
                          if outage_start <= int(r["elapsed_s"]) <= outage_end + args.interval),
                         default=0)
        recovered = None
        if before is not None and after is not None:
            accepted_before = num(before["sink_accepted"]) or 0
            for row in rows:
                if int(row["elapsed_s"]) < outage_end:
                    continue
                accepted = num(row["sink_accepted"]) or 0
                if accepted > accepted_before and (num(row["spool_bytes"]) or 0) == 0:
                    recovered = int(row["elapsed_s"]) - outage_end
                    break
        if spool_peak == 0:
            classify("soak.outage_recovery", "UNKNOWN",
                     "the outage produced no spool growth; recovery not exercised")
        elif recovered is None:
            classify("soak.outage_recovery", "FAIL",
                     f"spool peak {fmt(spool_peak)} B; no drain within the observed window")
        elif recovered <= 900:
            classify("soak.outage_recovery", "PASS",
                     f"spool peak {fmt(spool_peak)} B; drained and delivery resumed {recovered}s after the sink returned")
        else:
            classify("soak.outage_recovery", "FAIL",
                     f"spool peak {fmt(spool_peak)} B; recovery took {recovered}s (>900s)")

    if stop_elapsed is None or start_elapsed is None:
        classify("soak.restart", "UNKNOWN", "planned restart did not run")
    else:
        stop_seconds = num(events["restart_stop"][0].get("seconds")) if "restart_stop" in events else None
        start_seconds = num(events["restart_start"][0].get("seconds")) if "restart_start" in events else None
        old_pid = None
        new_pid = num(events["restart_start"][0].get("pid")) if "restart_start" in events else None
        for row in rows:
            if int(row["elapsed_s"]) < stop_elapsed and row.get("pid") not in (None, "", "0"):
                old_pid = num(row["pid"])
        drained = any(
            int(r["elapsed_s"]) > start_elapsed and int(r["elapsed_s"]) <= start_elapsed + 900
            and r.get("up") == "1" and (num(r["spool_bytes"]) or 0) == 0
            for r in rows
        )
        ok = (
            stop_seconds is not None and stop_seconds <= 30
            and start_seconds is not None and start_seconds <= 60
            and old_pid is not None and new_pid is not None and old_pid != new_pid
            and drained
        )
        classify("soak.restart", "PASS" if ok else "FAIL",
                 f"stop {fmt(stop_seconds)}s, startup {fmt(start_seconds)}s, "
                 f"pid {fmt(old_pid)} -> {fmt(new_pid)}, spool drained={drained}")

    hup_elapsed = event_elapsed("sighup")
    if hup_elapsed is None:
        classify("soak.sighup", "UNKNOWN", "SIGHUP did not run")
    else:
        snooze = events["sighup"][0]
        before_pid = snooze.get("pid_before")
        after_pid = snooze.get("pid_after")
        # The plan schedules the planned restart at SIGHUP + 120 s. The SIGHUP
        # check is "the process stays up" and must therefore end when the
        # separately-evaluated restart begins; otherwise it would mark the
        # restart's own downtime as a SIGHUP failure.
        hup_end = hup_elapsed + 300
        if stop_elapsed is not None:
            stop_started = stop_elapsed
            if "restart_stop" in events:
                stop_seconds = num(events["restart_stop"][0].get("seconds"))
                if stop_seconds is not None:
                    stop_started = stop_elapsed - math.ceil(stop_seconds)
            if stop_started > hup_elapsed:
                hup_end = min(hup_end, stop_started - 1)
        window = [r for r in rows if hup_elapsed <= int(r["elapsed_s"]) <= hup_end]
        up_after = bool(window) and all(r.get("up") == "1" for r in window)
        ok = before_pid not in (None, "", "0") and before_pid == after_pid and up_after
        classify("soak.sighup", "PASS" if ok else "FAIL",
                 f"pid {before_pid} -> {after_pid}, up for {hup_end - hup_elapsed}s "
                 f"after ({len(window)} sample(s))={up_after}")

    journal_size = args.journal.stat().st_size if args.journal.is_file() else 0
    spool_peak = max((num(r["spool_bytes"]) or 0 for r in rows), default=0)
    disk_ok = args.disk_free_kb >= 2 * 1024 * 1024 and (journal_size + spool_peak) <= 1536 * 1024 * 1024
    classify("soak.disk", "PASS" if disk_ok else "FAIL",
             f"free {args.disk_free_kb // 1024} MiB, journal {journal_size // 1024} KiB, "
             f"peak spool {int(spool_peak) // 1024} KiB")

    kernel_bad = []
    kernel_text = ""
    if args.dmesg and args.dmesg.is_file():
        kernel_text = args.dmesg.read_text(encoding="utf-8", errors="replace")
        patterns = ("Out of memory", "oom-kill", "BPF verifier", "invalid bpf",
                    "soft lockup", "hung task", "BUG: unable")
        for line in kernel_text.splitlines():
            if any(p in line for p in patterns):
                kernel_bad.append(line.strip())
    if args.dmesg is None or not args.dmesg.is_file():
        classify("soak.kernel", "UNKNOWN", "no dmesg captured")
    elif not kernel_text.strip():
        # An empty capture is missing evidence, not a clean scan. The rc.2
        # driver produced a 0-byte dmesg.log on Rocky Linux 10.3; treating
        # that as PASS would hide a potentially unread kernel log.
        classify("soak.kernel", "UNKNOWN",
                 "dmesg capture is empty; the kernel log was not verified")
    elif kernel_bad:
        classify("soak.kernel", "FAIL", f"{len(kernel_bad)} kernel warning(s), first: {kernel_bad[0][:120]}")
    else:
        classify("soak.kernel", "PASS",
                 f"no OOM/verifier/lockup line in {len(kernel_text.splitlines())} captured line(s)")

    accepted_values = [(int(r["elapsed_s"]), num(r["sink_accepted"])) for r in rows if r.get("sink_accepted")]
    if not accepted_values or args.actual < 3700:
        classify("soak.liveness", "UNKNOWN", "run shorter than one hour")
    else:
        cutoff = args.actual - 3600
        earlier = [(e, v) for e, v in accepted_values if e <= cutoff]
        last = accepted_values[-1]
        if not earlier or earlier[-1][1] is None or last[1] is None:
            classify("soak.liveness", "UNKNOWN", "no delivery counter in the final hour")
        else:
            ok = last[1] > earlier[-1][1]
            classify("soak.liveness", "PASS" if ok else "FAIL",
                     f"accepted {int(earlier[-1][1])} -> {int(last[1])} in the final hour")

    statuses = [status for _cid, status, _detail in results]
    if "FAIL" in statuses:
        overall = "FAIL"
    elif any(s != "PASS" for s in statuses):
        overall = "PARTIAL"
    else:
        overall = "PASS"

    header = [
        "=== RC.2 SOAK RESULT ===",
        f"planned_duration_s={args.duration} actual_duration_s={args.actual} interval_s={args.interval}",
        f"samples={len(rows)} warmup_s={args.warmup} disk_free_kb={args.disk_free_kb}",
        "",
    ]
    footer = [
        "",
        "=== LIMITS ===",
        "One kernel, one virtual host, one synthetic local sink. The sink accepted",
        "every request and never validated a finding. This is not a WardenCloud",
        "deployment, not a multi-kernel soak, and not production qualification.",
        "",
        f"OVERALL: {overall}",
    ]
    text = "\n".join(header + out_lines + footer) + "\n"
    args.out.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if overall in ("PASS", "PARTIAL") else 1


if __name__ == "__main__":
    raise SystemExit(main())
