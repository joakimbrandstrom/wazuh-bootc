#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for the disposable guest's cloud-init status gate."""

import json
import subprocess
import unittest
from pathlib import Path


VALIDATOR = Path(__file__).with_name("candidate-guest-smoke.sh")


class CloudInitStatusTests(unittest.TestCase):
    def check_status(self, wait_rc=0, report_rc=0, raw=None, **changes):
        status = {
            "status": "done",
            "extended_status": "done",
            "detail": "DataSourceNoCloud [seed=/dev/vdb][dsmode=net]",
            "errors": [],
            "recoverable_errors": {},
        }
        status.update(changes)
        result = subprocess.run(
            ["bash", str(VALIDATOR), "--validate-cloud-init-status",
             str(wait_rc), str(report_rc)],
            input=json.dumps(status) if raw is None else raw,
            text=True,
            capture_output=True,
            check=False,
        )
        return result.returncode == 0

    def test_clean_nocloud(self):
        self.assertTrue(self.check_status())
        self.assertTrue(self.check_status(recoverable_errors={"WARNING": []}))

    def test_nonzero_codes_rejected(self):
        for wait_rc, report_rc in [(1, 1), (2, 2), (0, 2), (2, 0), (124, 0)]:
            with self.subTest(wait_rc=wait_rc, report_rc=report_rc):
                self.assertFalse(self.check_status(wait_rc, report_rc))

    def test_degraded_status_rejected(self):
        self.assertFalse(self.check_status(extended_status="degraded done"))
        self.assertFalse(self.check_status(status="running"))
        self.assertFalse(self.check_status(errors=["failure"]))
        self.assertFalse(self.check_status(recoverable_errors={"WARNING": ["warning"]}))
        self.assertFalse(self.check_status(recoverable_errors={"ERROR": ["failure"]}))

    def test_wrong_datasource_rejected(self):
        self.assertFalse(self.check_status(detail="DataSourceNone"))
        self.assertFalse(self.check_status(detail=None))

    def test_malformed_report_rejected(self):
        for raw in ["", "not JSON", "{}", "{} {}", "null"]:
            with self.subTest(raw=raw):
                self.assertFalse(self.check_status(raw=raw))
        self.assertFalse(self.check_status(recoverable_errors=None))
        self.assertFalse(self.check_status(recoverable_errors=[]))


if __name__ == "__main__":
    unittest.main()
