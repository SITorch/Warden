#!/usr/bin/env python3
"""Black-box regression tests for scripts/soak/analyze.py.

The rc.2 24 h soak exposed two analyzer defects:

* a physically impossible CPU sample (-13814.08%) entered the mean and made a
  run that exceeded the pre-registered bound print ``OVERALL: PASS``;
* an empty dmesg capture was treated as a clean kernel scan and printed
  ``soak.kernel | PASS``.

These tests run the analyzer as a subprocess over synthetic raw artefacts. They
assert the reporting rules, never the numbers of a real run.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ANALYZER = Path(__file__).resolve().parents[1] / "soak" / "analyze.py"
HEADER = (
    "ts,elapsed_s,pid,up,rss_kb,fds,threads,cpu_pct,spool_bytes,"
    "sink_requests,sink_accepted,sink_errors,bridge_produced,bridge_delivered,"
    "bridge_lost,bridge_pending_disk,ring_total_dropped,loss_events"
)


def sample_row(ts: str, elapsed: int, cpu: str = "", pid: int = 100) -> str:
    return f"{ts},{elapsed},{pid},1,50000,120,4,{cpu},0,10,10,0,10,10,0,0,0,0"


class AnalyzerCase(unittest.TestCase):
    def run_analyzer(self, rows: list[str], dmesg: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            samples = root / "samples.csv"
            samples.write_text("\n".join([HEADER, *rows]) + "\n", encoding="utf-8")
            journal = root / "warden-journal.log"
            journal.write_text("", encoding="utf-8")
            events = root / "events.log"
            events.write_text("", encoding="utf-8")
            dmesg_path = root / "dmesg.log"
            dmesg_path.write_text(dmesg, encoding="utf-8")
            out = root / "RESULT.txt"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ANALYZER),
                    "--samples", str(samples),
                    "--journal", str(journal),
                    "--events", str(events),
                    "--dmesg", str(dmesg_path),
                    "--duration", "3600",
                    "--interval", "60",
                    "--warmup", "60",
                    "--actual", "3600",
                    "--disk-free-kb", str(8 * 1024 * 1024),
                    "--out", str(out),
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(result.returncode in (0, 1), True, result.stderr)
            return result.stdout

    def test_negative_cpu_sample_is_ignored_and_fails(self) -> None:
        text = self.run_analyzer(
            [
                sample_row("2026-12-13T00:35:51Z", 60, "18.60"),
                sample_row("2026-12-13T00:38:51Z", 180, "-13814.08", pid=200),
                sample_row("2026-12-13T00:39:52Z", 240, "18.30", pid=200),
            ],
            "clean kernel log\n",
        )
        self.assertIn("FAIL | soak.cpu", text)
        self.assertIn("ignored 1 impossible sample(s)", text)
        self.assertIn("mean 18.45%", text)
        self.assertIn("OVERALL: FAIL", text)

    def test_impossible_positive_cpu_sample_is_ignored(self) -> None:
        text = self.run_analyzer(
            [
                sample_row("2026-12-13T00:35:51Z", 60, "10.00"),
                sample_row("2026-12-13T00:36:51Z", 120, "9000.00"),
            ],
            "clean kernel log\n",
        )
        self.assertIn("PASS | soak.cpu", text)
        self.assertIn("ignored 1 impossible sample(s)", text)

    def test_empty_dmesg_is_unknown_not_pass(self) -> None:
        text = self.run_analyzer(
            [sample_row("2026-12-13T00:35:51Z", 60, "10.00")],
            "",
        )
        self.assertIn("UNKNOWN | soak.kernel", text)
        self.assertNotIn("PASS | soak.kernel", text)

    def test_clean_dmesg_passes(self) -> None:
        text = self.run_analyzer(
            [sample_row("2026-12-13T00:35:51Z", 60, "10.00")],
            "[Sat Dec 12 12:35:19 2026] benign line\n",
        )
        self.assertIn("PASS | soak.kernel", text)

    def test_oom_dmesg_fails(self) -> None:
        text = self.run_analyzer(
            [sample_row("2026-12-13T00:35:51Z", 60, "10.00")],
            "[Sun Dec 13 00:43:53 2026] Out of memory: Killed process 42\n",
        )
        self.assertIn("FAIL | soak.kernel", text)


if __name__ == "__main__":
    unittest.main()
