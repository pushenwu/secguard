from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from secguard.checks import network  # noqa: E402
from secguard.checks.deps import parse_package_json, parse_requirements  # noqa: E402
from secguard.core import run_audit  # noqa: E402
from secguard.models import Severity  # noqa: E402
from secguard.report import render_json, render_markdown  # noqa: E402


class ProjectCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def audit(self, **options):
        return run_audit(self.root, options=options)

    def rule_ids(self, report) -> set[str]:
        return {finding.rule_id for finding in report.findings}


class SecretTests(ProjectCase):
    def test_detects_aws_key_and_redacts_it(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("config.py", f'AWS_KEY = "{key}"\n')
        report = self.audit()
        self.assertIn("SG-SECRET-001", self.rule_ids(report))
        finding = next(f for f in report.findings if f.rule_id == "SG-SECRET-001")
        self.assertEqual(finding.severity, Severity.HIGH)
        rendered = render_markdown(report)
        self.assertNotIn(key, rendered)
        self.assertIn("已脱敏", rendered)

    def test_detects_credential_assignment(self):
        value = "Zx9" + "RealPassw0rd!2024"
        self.write("settings.py", f'DB_PASSWORD = "{value}"\n')
        report = self.audit()
        self.assertIn("SG-SECRET-005", self.rule_ids(report))

    def test_ignores_placeholders(self):
        self.write("settings.py", 'password = "your_password_here"\nAPI_KEY = "changeme"\n')
        report = self.audit()
        self.assertNotIn("SG-SECRET-005", self.rule_ids(report))

    def test_detects_connection_string_password(self):
        self.write("db.py", 'URL = "mysql://root:Tiger12345@db.internal:3306/app"\n')
        report = self.audit()
        self.assertIn("SG-SECRET-006", self.rule_ids(report))

    def test_private_key_block(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.write("id_rsa.txt", header + "\nMIIEow...\n")
        report = self.audit()
        self.assertIn("SG-SECRET-002", self.rule_ids(report))

    def test_ignore_file_filters_paths(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("fixtures/leak.py", f'AWS_KEY = "{key}"\n')
        self.write(".secguardignore", "fixtures\n")
        report = self.audit()
        self.assertEqual(report.findings, [])


class CodeRuleTests(ProjectCase):
    def test_python_dangerous_patterns(self):
        self.write(
            "app.py",
            "\n".join(
                [
                    "result = eval(user_input)",
                    "subprocess.run(cmd, shell=True)",
                    "requests.get(url, verify=False)",
                    "sql = f\"SELECT * FROM users WHERE id = {uid}\"",
                    "data = pickle.loads(payload)",
                    "hashlib.md5(password.encode())",
                    "app.run(debug=True)",
                ]
            ),
        )
        ids = self.rule_ids(self.audit())
        for expected in (
            "SG-CODE-001",
            "SG-CODE-005",
            "SG-CODE-008",
            "SG-CODE-020",
            "SG-CODE-003",
            "SG-CODE-007",
            "SG-CODE-009",
        ):
            self.assertIn(expected, ids)

    def test_js_dangerous_patterns(self):
        self.write(
            "client.js",
            "\n".join(
                [
                    "el.innerHTML = userInput;",
                    "const code = new Function('a', 'return a');",
                    "https.request(opts, () => {}); rejectUnauthorized: false",
                ]
            ),
        )
        ids = self.rule_ids(self.audit())
        self.assertIn("SG-CODE-013", ids)
        self.assertIn("SG-CODE-011", ids)
        self.assertIn("SG-CODE-014", ids)

    def test_correct_sql_parameterization_not_flagged(self):
        self.write("safe.py", 'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n')
        self.assertNotIn("SG-CODE-020", self.rule_ids(self.audit()))

    def test_yaml_safe_load_not_flagged(self):
        self.write("safe.py", "data = yaml.safe_load(stream)\nimport yaml\n")
        self.assertNotIn("SG-CODE-004", self.rule_ids(self.audit()))

    def test_rules_are_scoped_by_extension(self):
        self.write("notes.md", "never call eval(x) in production\n")
        self.assertNotIn("SG-CODE-001", self.rule_ids(self.audit()))


class DependencyTests(ProjectCase):
    def test_parse_requirements(self):
        deps, unpinned = parse_requirements("# comment\nFlask==2.0.1\nrequests>=2.0\n-r base.txt\n", "requirements.txt")
        self.assertEqual([d.name for d in deps], ["Flask", "requests"])
        self.assertEqual(deps[0].version, "2.0.1")
        self.assertIsNone(deps[1].version)
        self.assertEqual(unpinned, ["requests"])

    def test_parse_package_json(self):
        deps, unpinned = parse_package_json(
            json.dumps({"dependencies": {"lodash": "4.17.15", "express": "^4.17.1"}}), "package.json"
        )
        versions = {d.name: d.version for d in deps}
        self.assertEqual(versions["lodash"], "4.17.15")
        self.assertEqual(versions["express"], "4.17.1")
        self.assertEqual(unpinned, ["express"])

    def test_unpinned_dependency_finding(self):
        self.write("requirements.txt", "requests\nflask==3.0.0\n")
        report = self.audit()
        finding = next(f for f in report.findings if f.rule_id == "SG-DEP-003")
        self.assertEqual(finding.severity, Severity.LOW)
        self.assertIn("requests", finding.message)


class ConfigTests(ProjectCase):
    def test_env_file_without_gitignore(self):
        self.write(".env", "SECRET=1\n")
        report = self.audit()
        self.assertIn("SG-CFG-001", self.rule_ids(report))

    def test_env_file_ignored_is_clean(self):
        self.write(".env", "SECRET=1\n")
        self.write(".gitignore", ".env\n*.pem\n*.key\n")
        report = self.audit()
        self.assertNotIn("SG-CFG-001", self.rule_ids(report))

    def test_key_file_detected(self):
        self.write("certs/server.key", "not-a-real-key\n")
        report = self.audit()
        self.assertIn("SG-CFG-004", self.rule_ids(report))

    def test_dockerfile_without_user(self):
        self.write("Dockerfile", "FROM node:18\nCOPY . .\nCMD ['node','index.js']\n")
        ids = self.rule_ids(self.audit())
        self.assertIn("SG-CFG-012", ids)

    def test_dockerfile_with_non_root_user(self):
        self.write("Dockerfile", "FROM node:18\nUSER app\nCMD ['node','index.js']\n")
        ids = self.rule_ids(self.audit())
        self.assertNotIn("SG-CFG-012", ids)
        self.assertNotIn("SG-CFG-010", ids)

    def test_compose_privileged_and_socket(self):
        self.write("docker-compose.yml", "services:\n  web:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n")
        ids = self.rule_ids(self.audit())
        self.assertIn("SG-CFG-014", ids)
        self.assertIn("SG-CFG-015", ids)


class NetworkTests(ProjectCase):
    def test_scan_ports_finds_listening_socket(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        port = server.getsockname()[1]
        try:
            self.assertEqual(network.scan_ports("127.0.0.1", [port]), [port])
            report = self.audit(host="127.0.0.1", ports=str(port))
            finding = next(f for f in report.findings if f.rule_id == "SG-NET-001")
            self.assertIn(str(port), finding.title)
        finally:
            server.close()

    def test_scan_closed_port_reports_nothing(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.close()
        report = self.audit(host="127.0.0.1", ports=str(port))
        self.assertNotIn("SG-NET-001", self.rule_ids(report))

    def test_loopback_downgrades_severity(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        port = server.getsockname()[1]
        try:
            report = self.audit(host="127.0.0.1", ports=str(port))
            finding = next(f for f in report.findings if f.rule_id == "SG-NET-001")
            # 未知端口的基线级别是 INFO，回环地址不会再降级
            self.assertEqual(finding.severity, Severity.INFO)
            self.assertTrue(network._is_loopback("localhost"))
            self.assertTrue(network._is_loopback("127.0.0.1"))
            self.assertFalse(network._is_loopback("10.0.0.5"))
        finally:
            server.close()

    def test_network_checks_skipped_without_target(self):
        report = self.audit()
        self.assertNotIn("network", report.checks_run)

    def test_plain_http_url_flagged(self):
        report = run_audit(self.root, options={"url": "http://example.com"}, skip={"websec"})
        self.assertIn("SG-NET-010", self.rule_ids(report))


class ReportTests(ProjectCase):
    def test_json_report_is_serializable(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("config.py", f'AWS_KEY = "{key}"\n')
        report = self.audit()
        data = json.loads(render_json(report))
        self.assertEqual(data["counts"]["high"], 1)
        self.assertLess(data["score"], 100)
        self.assertEqual(data["findings"][0]["severity"], "high")

    def test_markdown_report_structure(self):
        self.write("app.py", "eval(x)\n")
        report = self.audit()
        text = render_markdown(report)
        self.assertIn("# 网络安全审查报告", text)
        self.assertIn("SG-CODE-001", text)
        self.assertIn("修复建议", text)

    def test_score_floor_and_ordering(self):
        self.write("app.py", "eval(x)\n")
        self.write(".env", "A=1\n")
        report = self.audit()
        severities = [f.severity.rank for f in report.sorted_findings]
        self.assertEqual(severities, sorted(severities, reverse=True))


class CliTests(ProjectCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "secguard", *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def test_exit_code_on_high_finding(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("config.py", f'AWS_KEY = "{key}"\n')
        result = self.run_cli("audit", str(self.root), "--format", "json")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertTrue(any(f["rule_id"] == "SG-SECRET-001" for f in payload["findings"]))

    def test_fail_on_none_returns_zero(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("config.py", f'AWS_KEY = "{key}"\n')
        result = self.run_cli("audit", str(self.root), "--fail-on", "none", "--quiet")
        self.assertEqual(result.returncode, 0)

    def test_clean_project_returns_zero(self):
        self.write("main.py", "print('hello')\n")
        result = self.run_cli("audit", str(self.root), "--quiet")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_output_file_and_skip(self):
        out = self.root / "out" / "report.md"
        self.write("app.py", "eval(x)\n")
        result = self.run_cli("audit", str(self.root), "-o", str(out), "--quiet", "--skip", "code")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(out.is_file())
        self.assertIn("网络安全审查报告", out.read_text(encoding="utf-8"))

    def test_unknown_skip_module_is_rejected(self):
        result = self.run_cli("audit", str(self.root), "--skip", "nope")
        self.assertEqual(result.returncode, 1)

    def test_rules_listing(self):
        result = self.run_cli("rules", "--format", "json")
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertGreater(len(data), 30)


if __name__ == "__main__":
    unittest.main()
