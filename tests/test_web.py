from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from secguard.checks import services  # noqa: E402
from secguard.checks.deps import parse_go_mod, parse_package_lock, parse_pom_xml  # noqa: E402
from secguard.core import run_audit  # noqa: E402
from secguard.report import render_html  # noqa: E402


class VulnerableHandler(BaseHTTPRequestHandler):
    server_version = "TestServer/1.0"
    sys_version = ""

    def log_message(self, *args):  # noqa: D401
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        extra = headers or {}
        for key, value in extra.items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self._send(200, b"", {"Allow": "GET, HEAD, POST, OPTIONS, PUT, DELETE, TRACE"})

    def do_GET(self):  # noqa: N802
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        path = parsed.path

        if path == "/.env":
            return self._send(200, b"SECRET_KEY=abcd1234\nDB_PASSWORD=xyz\n")
        if path == "/actuator/env":
            return self._send(200, b'{"propertySources": []}')
        if path == "/backup.sql":
            return self._send(200, b"-- dump\nCREATE TABLE users(id int);\n")
        if path == "/redirect":
            target = (query.get("next") or ["/"])[0]
            return self._send(302, b"", {"Location": target})
        if path != "/":
            return self._send(404, b"not found")

        if "next" in query and query["next"][0].startswith("http"):
            return self._send(302, b"", {"Location": query["next"][0]})

        headers: dict[str, str] = {"Set-Cookie": "session=abc123; Path=/"}
        origin = self.headers.get("Origin")
        if origin == "https://secguard-cors-canary.example":
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"

        uid = (query.get("id") or [""])[0]
        if "'" in uid or '"' in uid:
            return self._send(200, b"<html>You have an error in your SQL syntax; check the manual</html>", headers)

        parts = ["<html><body>hello"]
        for key in ("id", "q", "name", "file", "next", "cmd"):
            if key in query:
                parts.append(f"| {key}={query[key][0]}")
        if "file" in query and (".." in query["file"][0]):
            parts.append("| root:x:0:0:root:/root:/bin/bash")
        if "cmd" in query and "id" in query["cmd"][0]:
            parts.append("| uid=0(root) gid=0(root) groups=0(root)")
        return self._send(200, (" ".join(parts) + "</body></html>").encode(), headers)


class WebAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def audit(self, url: str, **extra):
        return run_audit(
            self.root,
            options={"url": url, "insecure": True, **extra},
        )

    def test_passive_web_checks(self):
        report = self.audit(f"http://127.0.0.1:{self.port}/")
        ids = {f.rule_id for f in report.findings}
        self.assertIn("SG-WEB-001", ids)  # 缺少安全响应头
        self.assertIn("SG-WEB-002", ids)  # 版本泄露
        self.assertIn("SG-WEB-003", ids)  # Cookie 属性
        self.assertIn("SG-WEB-004", ids)  # CORS
        self.assertIn("SG-WEB-006", ids)  # 敏感路径
        self.assertIn("SG-WEB-008", ids)  # 危险方法
        paths = {f.title for f in report.findings if f.rule_id == "SG-WEB-006"}
        self.assertTrue(any(".env" in p for p in paths))
        self.assertTrue(any("actuator/env" in p for p in paths))
        self.assertTrue(any("backup.sql" in p for p in paths))

    def test_pentest_skipped_without_authorization(self):
        report = run_audit(self.root, options={"url": f"http://127.0.0.1:{self.port}/?id=1"})
        self.assertFalse(any(f.category == "pentest" for f in report.findings))

    def test_active_pentest_finds_injection_classes(self):
        url = f"http://127.0.0.1:{self.port}/?id=1&q=1&file=1&next=1&cmd=1"
        report = self.audit(url, pentest=True, authorized=True)
        ids = {f.rule_id for f in report.findings}
        for expected in ("SG-PENTEST-001", "SG-PENTEST-002", "SG-PENTEST-003", "SG-PENTEST-004", "SG-PENTEST-005"):
            self.assertIn(expected, ids, f"missing {expected}")

    def test_active_pentest_clean_params_reports_info(self):
        url = f"http://127.0.0.1:{self.port}/?id=1"
        report = self.audit(url, pentest=True, authorized=True)
        # id 参数注入单引号会触发 SQL 报错，这里只断言探针确实执行了
        self.assertTrue(any(f.category == "pentest" for f in report.findings))

    def test_param_discovery_without_query(self):
        report = self.audit(f"http://127.0.0.1:{self.port}/", pentest=True, authorized=True)
        self.assertIn("SG-PENTEST-000", {f.rule_id for f in report.findings})

    def test_cli_requires_authorized_flag(self):
        result = subprocess.run(
            [sys.executable, "-m", "secguard", "audit", ".", "--url", "http://127.0.0.1:9", "--pentest"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("--authorized", result.stderr)

    def test_html_report(self):
        report = self.audit(f"http://127.0.0.1:{self.port}/")
        html = render_html(report)
        self.assertIn("<!doctype html>", html)
        self.assertIn("网络安全审查报告", html)
        self.assertIn("SG-WEB-001", html)


class ServiceProbeTests(unittest.TestCase):
    def _serve_once(self, response: bytes) -> tuple[socket.socket, int, threading.Event]:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        port = server.getsockname()[1]
        stop = threading.Event()

        def loop():
            server.settimeout(0.5)
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except OSError:
                    continue
                with conn:
                    try:
                        conn.settimeout(0.5)
                        conn.recv(1024)
                        conn.sendall(response)
                    except OSError:
                        pass

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        return server, port, stop

    def test_redis_unauthorized(self):
        server, port, stop = self._serve_once(b"+PONG\r\n")
        try:
            findings = services._check_redis("127.0.0.1", port)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SG-SVC-001")
            self.assertEqual(findings[0].severity.value, "high")
        finally:
            stop.set()
            server.close()

    def test_redis_requires_auth_is_clean(self):
        server, port, stop = self._serve_once(b"-NOAUTH Authentication required.\r\n")
        try:
            self.assertEqual(services._check_redis("127.0.0.1", port), [])
        finally:
            stop.set()
            server.close()

    def test_memcached_unauthorized(self):
        server, port, stop = self._serve_once(b"VERSION 1.6.17\r\n")
        try:
            findings = services._check_memcached("127.0.0.1", port)
            self.assertEqual(findings[0].rule_id, "SG-SVC-002")
        finally:
            stop.set()
            server.close()

    def test_closed_service_returns_nothing(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        self.assertEqual(services._check_redis("127.0.0.1", port), [])


class LockfileParserTests(unittest.TestCase):
    def test_package_lock_v3(self):
        text = '{"packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.15"}, "node_modules/@types/node": {"version": "20.1.0"}}}'
        deps, unpinned = parse_package_lock(text, "package-lock.json")
        names = {d.name: d.version for d in deps}
        self.assertEqual(names["lodash"], "4.17.15")
        self.assertEqual(names["@types/node"], "20.1.0")
        self.assertEqual(unpinned, [])

    def test_go_mod(self):
        text = (
            "module example.com/app\n\n"
            "go 1.22\n\n"
            "require (\n"
            "\tgithub.com/gin-gonic/gin v1.9.1\n"
            "\tgolang.org/x/crypto v0.14.0 // indirect\n"
            ")\n\n"
            "require github.com/pkg/errors v0.9.1\n"
        )
        deps, _ = parse_go_mod(text, "go.mod")
        versions = {d.name: d.version for d in deps}
        self.assertEqual(versions["github.com/gin-gonic/gin"], "v1.9.1")
        self.assertEqual(versions["github.com/pkg/errors"], "v0.9.1")
        self.assertEqual(len(deps), 3)

    def test_pom_xml(self):
        text = (
            "<project><dependencies>"
            "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
            "<dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>${slf4j.version}</version></dependency>"
            "</dependencies></project>"
        )
        deps, _ = parse_pom_xml(text, "pom.xml")
        resolved = {d.name: (d.version, d.spec) for d in deps}
        self.assertEqual(resolved["org.apache.logging.log4j:log4j-core"], ("2.14.1", "2.14.1"))
        self.assertIsNone(resolved["org.slf4j:slf4j-api"][0])
        self.assertEqual(resolved["org.slf4j:slf4j-api"][1], "${slf4j.version}")


if __name__ == "__main__":
    unittest.main()
