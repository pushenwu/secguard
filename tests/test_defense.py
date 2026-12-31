from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lab.target import Lab  # noqa: E402
from secguard.core import run_audit  # noqa: E402
from secguard.logscan import analyze_path  # noqa: E402


class IacTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def ids(self) -> set[str]:
        return {f.rule_id for f in run_audit(self.root).findings}

    def test_kubernetes_manifest(self):
        self.write(
            "k8s/deploy.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n"
            "        - name: app\n          image: nginx:latest\n          securityContext:\n"
            "            privileged: true\n            runAsUser: 0\n            allowPrivilegeEscalation: true\n"
            "            capabilities:\n              add:\n                - ALL\n"
            "      hostNetwork: true\n      hostPID: true\n      volumes:\n        - hostPath:\n            path: /\n",
        )
        ids = self.ids()
        for rid in ("SG-IAC-001", "SG-IAC-002", "SG-IAC-003", "SG-IAC-004", "SG-IAC-005", "SG-IAC-006", "SG-IAC-008", "SG-IAC-009"):
            self.assertIn(rid, ids)

    def test_kubernetes_rbac_wildcard(self):
        self.write(
            "k8s/rbac.yaml",
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n  - resources: ['*']\n    verbs: ['*']\n",
        )
        self.assertIn("SG-IAC-011", self.ids())

    def test_terraform_open_management_port(self):
        self.write(
            "infra/main.tf",
            'resource "aws_security_group_rule" "ssh" {\n  from_port        = 22\n  to_port          = 22\n'
            '  cidr_blocks      = ["0.0.0.0/0"]\n}\n'
            'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n  storage_encrypted   = false\n}\n'
            'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
        )
        ids = self.ids()
        for rid in ("SG-IAC-020", "SG-IAC-021", "SG-IAC-022", "SG-IAC-023", "SG-IAC-026"):
            self.assertIn(rid, ids)

    def test_nginx_config(self):
        self.write(
            "nginx/site.conf",
            "server {\n  listen 443 ssl;\n  autoindex on;\n  server_tokens on;\n  ssl_protocols TLSv1 TLSv1.2;\n"
            "  location / { proxy_pass http://backend; }\n}\n",
        )
        ids = self.ids()
        for rid in ("SG-IAC-030", "SG-IAC-031", "SG-IAC-032", "SG-IAC-033"):
            self.assertIn(rid, ids)

    def test_safe_config_not_flagged(self):
        self.write("k8s/safe.yaml", "apiVersion: v1\nkind: ConfigMap\ndata:\n  debug: 'false'\n")
        ids = self.ids()
        self.assertFalse(any(rid.startswith("SG-IAC") for rid in ids))


class ProtectionTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(hardened=False).start(with_services=False)
        self.url = f"http://127.0.0.1:{self.lab.web_port}/"

    def tearDown(self):
        self.lab.stop()

    def audit(self):
        return run_audit(ROOT, options={"url": self.url, "insecure": True}, skip={"secrets", "code", "deps", "config", "iac", "posture", "network"})

    def test_unprotected_target_reports_missing_protections(self):
        ids = {f.rule_id for f in self.audit().findings}
        self.assertIn("SG-PROT-002", ids)  # 无 WAF 指纹
        self.assertIn("SG-PROT-004", ids)  # 注入特征未被拦截
        self.assertIn("SG-PROT-006", ids)  # 无速率限制

    def test_hardened_target_reports_detected_protections(self):
        self.lab.set_hardened(True)
        ids = {f.rule_id for f in self.audit().findings}
        self.assertIn("SG-PROT-001", ids)  # 命中 X-WAF 指纹
        self.assertIn("SG-PROT-003", ids)  # 注入探测被拦截
        self.assertIn("SG-PROT-005", ids)  # 触发限流
        self.assertNotIn("SG-PROT-004", ids)
        self.assertNotIn("SG-PROT-006", ids)


class LogScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.log = self.dir / "access.log"
        lines = [
            '203.0.113.10 - - [31/Dec/2026:10:00:01 +0800] "GET /search?q=1%27%20OR%201%3D1-- HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
            '203.0.113.11 - - [31/Dec/2026:10:00:02 +0800] "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
            '203.0.113.12 - - [31/Dec/2026:10:00:03 +0800] "GET /download?file=../../etc/passwd HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
            '203.0.113.13 - - [31/Dec/2026:10:00:04 +0800] "GET /ping?host=127.0.0.1;id HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
            '203.0.113.14 - - [31/Dec/2026:10:00:05 +0800] "GET /.env HTTP/1.1" 404 512 "-" "Mozilla/5.0"',
            '203.0.113.15 - - [31/Dec/2026:10:00:06 +0800] "GET /?x=eval(base64_decode(1)) HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
            '203.0.113.16 - - [31/Dec/2026:10:00:07 +0800] "GET /items HTTP/1.1" 200 512 "-" "sqlmap/1.7#stable"',
        ]
        lines += [
            f'198.51.100.7 - - [31/Dec/2026:10:01:{i:02d} +0800] "POST /login HTTP/1.1" 401 128 "-" "Mozilla/5.0"'
            for i in range(12)
        ]
        lines += [
            f'198.51.100.8 - - [31/Dec/2026:10:02:{i:02d} +0800] "GET /wp-content/{i} HTTP/1.1" 404 128 "-" "Mozilla/5.0"'
            for i in range(21)
        ]
        self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def test_detects_all_attack_categories(self):
        report = analyze_path(self.log)
        ids = {f.rule_id for f in report.findings}
        for rid in ("SG-LOG-001", "SG-LOG-002", "SG-LOG-003", "SG-LOG-004", "SG-LOG-005", "SG-LOG-006", "SG-LOG-007", "SG-LOG-008", "SG-LOG-009", "SG-LOG-010"):
            self.assertIn(rid, ids)

    def test_brute_force_counts_sources(self):
        report = analyze_path(self.log)
        finding = next(f for f in report.findings if f.rule_id == "SG-LOG-008")
        self.assertIn("198.51.100.7", finding.message)
        self.assertIn("12", finding.message)

    def test_clean_log_only_has_summary(self):
        clean = self.dir / "clean.log"
        clean.write_text(
            '203.0.113.50 - - [31/Dec/2026:10:00:01 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n',
            encoding="utf-8",
        )
        report = analyze_path(clean)
        self.assertEqual([f.rule_id for f in report.findings], ["SG-LOG-010"])

    def test_cli_logs_command(self):
        result = subprocess.run(
            [sys.executable, "-m", "secguard", "logs", str(self.log), "--fail-on", "high", "--quiet"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("日志分析发现", result.stdout)


if __name__ == "__main__":
    unittest.main()
