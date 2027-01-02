#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for the disposable VM initialization evidence gate."""

import copy
import json
from pathlib import Path
import subprocess
import unittest


GATE = Path(__file__).with_name("candidate-initialization-report.jq")


def fingerprint(octet):
    return "sha256 Fingerprint=" + ":".join([octet] * 32)


def evidence(phase, ca):
    return {
        "phase": phase,
        "initialized": True,
        "certificate_chain_valid": True,
        "key_pairs_match": True,
        "address_bound": True,
        "explicit_activation_required": True,
        "idempotent": True,
        "ca_fingerprint": ca,
    }


class CandidateInitializationReportTests(unittest.TestCase):
    def setUp(self):
        self.reports = [
            evidence("initialize", fingerprint("AB")),
            evidence("initialize", fingerprint("CD")),
            evidence("verify", fingerprint("AB")),
        ]

    def gate(self, reports):
        return subprocess.run(
            ["jq", "-es", "-f", str(GATE)],
            input="\n".join(json.dumps(report) for report in reports),
            text=True,
            capture_output=True,
            check=False,
        )

    def test_complete_report_is_redacted_and_does_not_claim_ingestion(self):
        result = self.gate(self.reports)
        self.assertEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertTrue(report["distinct_cas"])
        self.assertTrue(report["reboot_persistence"])
        self.assertFalse(report["wazuh_services_tested"])
        self.assertNotIn("ca_fingerprint", report)
        self.assertNotIn(fingerprint("AB"), result.stdout)

    def test_missing_or_extra_report_rejected(self):
        for reports in [self.reports[:2], self.reports + self.reports[:1], []]:
            self.assertNotEqual(self.gate(reports).returncode, 0)

    def test_duplicate_ca_or_changed_ca_on_reboot_rejected(self):
        for index, value in [(1, fingerprint("AB")), (2, fingerprint("CD"))]:
            reports = copy.deepcopy(self.reports)
            reports[index]["ca_fingerprint"] = value
            self.assertNotEqual(self.gate(reports).returncode, 0)

    def test_wrong_phase_or_incomplete_validation_rejected(self):
        for field, value in [
            ("phase", "initialize"),
            ("certificate_chain_valid", False),
            ("key_pairs_match", False),
            ("explicit_activation_required", False),
            ("address_bound", False),
            ("idempotent", False),
            ("initialized", False),
            ("ca_fingerprint", "malformed"),
        ]:
            with self.subTest(field=field):
                reports = copy.deepcopy(self.reports)
                reports[2][field] = value
                self.assertNotEqual(self.gate(reports).returncode, 0)


if __name__ == "__main__":
    unittest.main()
