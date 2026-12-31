from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lab.target import Lab  # noqa: E402
from secguard.core import run_audit  # noqa: E402

SKIP = {"secrets", "code", "deps", "config", "posture", "network"}


class LabTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(hardened=False).start(with_services=False)
        self.url = f"http://127.0.0.1:{self.lab.web_port}/?id=1&q=1&file=1&next=1&cmd=1&url=1&name=1"

    def tearDown(self):
        self.lab.stop()

    def audit(self):
        return run_audit(ROOT, options={"url": self.url, "pentest": True, "authorized": True}, skip=SKIP)

    def test_vulnerable_lab_is_flagged(self):
        ids = {f.rule_id for f in self.audit().findings}
        for expected in (
            "SG-PENTEST-001",
            "SG-PENTEST-002",
            "SG-PENTEST-003",
            "SG-PENTEST-004",
            "SG-PENTEST-005",
            "SG-WEB-001",
            "SG-WEB-004",
            "SG-WEB-006",
            "SG-WEB-008",
            "SG-PENTEST-007",
            "SG-PENTEST-008",
            "SG-PENTEST-009",
            "SG-PENTEST-010",
        ):
            self.assertIn(expected, ids)

    def test_hardened_lab_blocks_all_probes(self):
        self.lab.set_hardened(True)
        report = self.audit()
        remaining = [f.rule_id for f in report.findings if f.severity.rank >= 2]
        # 加固后只剩“HTTP 未强制跳转 HTTPS”（靶场只跑 HTTP，属于环境相关残留）
        self.assertTrue(all(rule_id == "SG-WEB-005" for rule_id in remaining), remaining)
        self.assertNotIn("SG-PENTEST-001", {f.rule_id for f in report.findings})

    def test_state_switch_takes_effect_immediately(self):
        before = {f.rule_id for f in self.audit().findings}
        self.lab.set_hardened(True)
        after = {f.rule_id for f in self.audit().findings}
        self.assertIn("SG-WEB-006", before)
        self.assertNotIn("SG-WEB-006", after)


if __name__ == "__main__":
    unittest.main()
