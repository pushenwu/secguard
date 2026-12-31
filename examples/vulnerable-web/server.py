"""故意留有漏洞的演示 Web 服务（仅用标准库），用于演示 websec / pentest 模块。

运行：
    python examples/vulnerable-web/server.py 8080
然后：
    python -m secguard audit . --url "http://127.0.0.1:8080/?id=1&q=1&file=1&next=1&cmd=1" --pentest --authorized
"""

from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnerableDemo/1.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS, PUT, DELETE, TRACE"})

    def do_GET(self):  # noqa: N802
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)

        if parsed.path == "/.env":
            return self._send(200, b"SECRET_KEY=demo-not-a-real-key\nDB_PASSWORD=demo\n")
        if parsed.path == "/actuator/env":
            return self._send(200, b'{"propertySources": []}')
        if parsed.path == "/backup.sql":
            return self._send(200, b"-- demo dump\nCREATE TABLE users(id int);\n")
        if parsed.path != "/":
            return self._send(404, b"not found")

        headers = {"Set-Cookie": "session=demo123; Path=/"}
        origin = self.headers.get("Origin")
        if origin:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"

        if "next" in query and query["next"][0].startswith("http"):
            return self._send(302, b"", {"Location": query["next"][0]})

        uid = (query.get("id") or [""])[0]
        if "'" in uid or '"' in uid:
            return self._send(200, b"<html>You have an error in your SQL syntax; check the manual</html>", headers)

        parts = ["<html><body>hello"]
        for key in ("id", "q", "name", "file", "next", "cmd"):
            if key in query:
                parts.append(f"| {key}={query[key][0]}")
        if "file" in query and ".." in query["file"][0]:
            parts.append("| root:x:0:0:root:/root:/bin/bash")
        if "cmd" in query and "id" in query["cmd"][0]:
            parts.append("| uid=0(root) gid=0(root)")
        return self._send(200, (" ".join(parts) + "</body></html>").encode(), headers)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print(f"vulnerable demo server on http://127.0.0.1:{port}/")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
