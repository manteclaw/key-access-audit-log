#!/usr/bin/env python3
"""Offline tests for audit-key-access.py (stdlib unittest).

The central property under test: NO mode ever prints or stores a
credential value or any fragment of one. A distinctive sentinel value is
placed in the environment, read through the tool, and then hunted for —
in full and in part — in the audit log file and in every mode's stdout.

Also verified: log/report round-trip, and the anomaly detector firing
(exit 1) on a burst of accesses from one caller.

Run: python3 test_audit.py
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "audit-key-access.py"
SENTINEL = "SENTINELVALUE-abcdef-1234567890"
KEY_NAME = "FIXTURE_API_KEY"


class AuditTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.log = Path(self._td.name) / "audit.jsonl"
        self.env = dict(os.environ)
        self.env[KEY_NAME] = SENTINEL

    def tearDown(self):
        self._td.cleanup()

    def run_tool(self, *args, env=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--log", str(self.log), *args],
            capture_output=True, text=True, env=env or self.env)

    def test_read_never_leaks_value_anywhere(self):
        r = self.run_tool("read", KEY_NAME, "fixture test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(SENTINEL, r.stdout)
        self.assertNotIn("SENTINEL", r.stdout)  # not even a fragment

        log_text = self.log.read_text()
        self.assertIn(KEY_NAME, log_text)       # the access WAS recorded
        self.assertNotIn(SENTINEL, log_text)
        self.assertNotIn("SENTINEL", log_text)

        for mode in ("report", "anomalies"):
            r = self.run_tool(mode)
            self.assertNotIn("SENTINEL", r.stdout, mode)
            self.assertNotIn(SENTINEL, r.stdout, mode)

    def test_missing_key_logged_as_not_found(self):
        env = dict(self.env)
        env.pop(KEY_NAME)
        r = self.run_tool("read", KEY_NAME, "fixture test", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not_found", self.log.read_text())

    def test_log_and_report_round_trip(self):
        r = self.run_tool("log", "SOME_OTHER_KEY", "manual entry", "success")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_tool("report")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SOME_OTHER_KEY", r.stdout)

    def test_anomalies_fire_on_burst(self):
        for _ in range(12):
            r = self.run_tool("log", "BURST_KEY", "burst", "success")
            self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_tool("anomalies")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ANOMALY", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
