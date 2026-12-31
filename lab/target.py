"""secguard 虚拟靶场：一个可实时切换“未加固 / 已加固”状态的本地目标环境。

- 一个故意留洞的 Web 服务（SQL 注入报错、反射型 XSS、路径穿越、命令注入、开放重定向、
  敏感文件暴露、CORS 通配、Cookie 缺属性、HTTP 方法过宽、缺安全响应头）
- 一组模拟的未授权服务：Redis、Memcached、FTP 匿名登录、Elasticsearch、Docker Remote API、
  etcd、Consul

所有服务只监听 127.0.0.1，仅供 secguard 渗透验证与攻防演练使用。
"""

from __future__ import annotations

import html
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

LAB_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
    "X-WAF": "secguard-lab-waf",
}

RATE_LIMIT_WINDOW = 1.5
RATE_LIMIT_MAX = 5

SENSITIVE_FILES = {
    "/.env": b"SECRET_KEY=lab-secret-not-real\nDB_PASSWORD=lab-pass\n",
    "/actuator/env": b'{"propertySources": []}',
    "/backup.sql": b"-- lab dump\nCREATE TABLE users(id int);\n",
}

SQL_ERROR_BODY = b"<html><body>You have an error in your SQL syntax; check the manual</body></html>"

SERVICE_BODIES = {
    9200: b'{"cluster_name":"secguard-lab","status":"yellow"}',
    2375: b'{"ApiVersion":"1.43","Version":"24.0.0"}',
    2379: b'{"etcdserver":"3.5.0","etcdcluster":"3.5.0"}',
    8500: b'{"Config":{"Datacenter":"dc1","NodeName":"lab"}}',
}

SERVICE_PORTS = (9200, 2375, 2379, 8500)


def make_web_handler(state: dict):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SecguardLab/1.0"
        sys_version = ""

        def log_message(self, *args):  # noqa: D401
            pass

        def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
            hardened = state["hardened"]
            merged: dict[str, str] = {"Content-Type": "text/html; charset=utf-8"}
            if hardened:
                merged.update(LAB_SECURITY_HEADERS)
                merged["Set-Cookie"] = "session=lab-session; Path=/; HttpOnly; SameSite=Lax"
            else:
                merged["Set-Cookie"] = "session=lab-session; Path=/"
            merged.update(headers or {})
            self.send_response(status)
            for key, value in merged.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):  # noqa: N802
            allow = "GET, HEAD, POST, OPTIONS" if state["hardened"] else "GET, HEAD, POST, OPTIONS, PUT, DELETE, TRACE"
            self._send(200, b"", {"Allow": allow})

        def do_GET(self):  # noqa: N802
            hardened = state["hardened"]
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query, keep_blank_values=True)
            path = parsed.path or "/"

            if hardened:
                if "secguard_probe" in query:
                    return self._send(403, b"<html><body>Request blocked by secguard lab WAF</body></html>")
                now = time.monotonic()
                recent = state.setdefault("recent", {})
                bucket = [t for t in recent.get(self.path, []) if now - t < RATE_LIMIT_WINDOW]
                bucket.append(now)
                recent[self.path] = bucket
                if len(bucket) > RATE_LIMIT_MAX:
                    return self._send(429, b"<html><body>Too Many Requests</body></html>", {"Retry-After": "1"})

            if not hardened and path in SENSITIVE_FILES:
                return self._send(200, SENSITIVE_FILES[path])
            if path != "/":
                return self._send(404, b"not found")

            headers: dict[str, str] = {}
            origin = self.headers.get("Origin")
            if origin and not hardened:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"

            redirect_target = (query.get("next") or [""])[0]
            if "\r" in redirect_target or "\n" in redirect_target:
                location = "/" if hardened else redirect_target
                return self._send(302, b"", {"Location": location, **headers})
            if redirect_target.startswith(("http://", "https://", "//")):
                location = "/" if hardened else redirect_target
                return self._send(302, b"", {"Location": location, **headers})

            # 模拟 SSRF：vulnerable 模式会替用户请求内网地址
            fetched_note = ""
            url_value = (query.get("url") or [""])[0]
            if url_value.startswith(("http://127.0.0.1", "http://localhost")) and not hardened:
                try:
                    with urllib.request.urlopen(url_value, timeout=2) as remote:
                        fetched_note = "| fetched=" + remote.read(120).decode("utf-8", "replace")
                except OSError:
                    fetched_note = "| fetch_failed"

            # 模拟 SSTI：vulnerable 模式会把模板表达式求值
            template_note = ""
            name_value = (query.get("name") or [""])[0]
            if not hardened and "7*7" in name_value:
                template_note = "| 49"

            uid = (query.get("id") or [""])[0]
            if "'" in uid or '"' in uid:
                if hardened:
                    return self._send(200, b"<html><body>invalid id</body></html>", headers)
                return self._send(200, SQL_ERROR_BODY, headers)

            parts = ["<html><body>hello"]
            for key in ("id", "q", "name", "file", "next", "cmd"):
                if key in query:
                    value = query[key][0]
                    parts.append(f"| {key}={html.escape(value, quote=True) if hardened else value}")

            if "file" in query and ".." in query["file"][0]:
                if hardened:
                    return self._send(400, b"<html><body>invalid path</body></html>", headers)
                parts.append("| root:x:0:0:root:/root:/bin/bash")

            if "cmd" in query and "id" in query["cmd"][0] and not hardened:
                parts.append("| uid=0(lab) gid=0(lab)")
            if fetched_note:
                parts.append(fetched_note)
            if template_note:
                parts.append(template_note)

            return self._send(200, (" ".join(parts) + "</body></html>").encode(), headers)

        def do_POST(self):  # noqa: N802
            hardened = state["hardened"]
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            if b"<!ENTITY" in body:
                if hardened:
                    return self._send(400, b"<error>DTD not allowed</error>")
                # 模拟存在 XXE 漏洞的 XML 解析器：解析 SYSTEM 外部实体
                match = re.search(rb"SYSTEM\s+[\"']([^\"']+)[\"']", body)
                url = match.group(1).decode("utf-8", "replace") if match else ""
                fetched = ""
                if url.startswith("http://"):
                    try:
                        with urllib.request.urlopen(url, timeout=2) as remote:
                            fetched = remote.read(120).decode("utf-8", "replace")
                    except OSError:
                        fetched = ""
                elif url.startswith("file://"):
                    try:
                        file_path = urllib.parse.urlsplit(url).path
                        fetched = Path(file_path).read_text(encoding="utf-8", errors="ignore")[:160]
                    except OSError:
                        fetched = ""
                return self._send(200, f"<r>{fetched}</r>".encode())
            return self._send(200, b"<r>ok</r>")

    return Handler


def make_service_handler(state: dict):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SecguardLabSvc/1.0"
        sys_version = ""

        def log_message(self, *args):  # noqa: D401
            pass

        def do_GET(self):  # noqa: N802
            port = self.server.server_address[1]
            if state["hardened"]:
                body = b'{"error":"unauthorized"}'
                status = 401
            else:
                body = SERVICE_BODIES.get(port, b"{}")
                status = 200
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


class Lab:
    """靶场实例。state["hardened"] 为 True 时所有服务表现为“已加固”。"""

    def __init__(self, hardened: bool = False):
        self.state = {"hardened": bool(hardened)}
        self.web_port: int | None = None
        self.service_ports: list[int] = []
        self._http_servers: list[ThreadingHTTPServer] = []
        self._sockets: list[socket.socket] = []
        self._stopping = False

    @property
    def hardened(self) -> bool:
        return self.state["hardened"]

    def set_hardened(self, value: bool) -> None:
        self.state["hardened"] = bool(value)

    # ---------- 启动 ----------
    def start(self, with_services: bool = True) -> "Lab":
        self._start_web()
        if with_services:
            for port in SERVICE_PORTS:
                self._start_http_service(port)
            self._start_line_service(6379, self._redis_responder)
            self._start_line_service(11211, self._memcached_responder)
            self._start_ftp(21)
        return self

    def _start_web(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_web_handler(self.state))
        self.web_port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self._http_servers.append(server)

    def _start_http_service(self, port: int) -> bool:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), make_service_handler(self.state))
        except OSError:
            return False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self._http_servers.append(server)
        self.service_ports.append(port)
        return True

    def _bind(self, port: int) -> socket.socket | None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            sock.listen(16)
        except OSError:
            sock.close()
            return None
        sock.settimeout(0.3)
        self._sockets.append(sock)
        self.service_ports.append(port)
        return sock

    def _start_line_service(self, port: int, responder) -> bool:
        sock = self._bind(port)
        if sock is None:
            return False

        def loop() -> None:
            while not self._stopping:
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._line_session, args=(conn, responder), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return True

    def _line_session(self, conn: socket.socket, responder) -> None:
        with conn:
            conn.settimeout(1.0)
            buf = b""
            try:
                while True:
                    data = conn.recv(1024)
                    if not data:
                        break
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        reply = responder(self.state, line.decode("utf-8", "replace"))
                        if reply:
                            conn.sendall(reply)
            except OSError:
                pass

    def _start_ftp(self, port: int) -> bool:
        sock = self._bind(port)
        if sock is None:
            return False

        def loop() -> None:
            while not self._stopping:
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._ftp_session, args=(conn,), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return True

    def _ftp_session(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(1.0)
            try:
                conn.sendall(b"220 secguard lab ftp ready\r\n")
                buf = b""
                while True:
                    data = conn.recv(1024)
                    if not data:
                        break
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        cmd = line.strip().upper()
                        if cmd.startswith(b"USER"):
                            conn.sendall(b"331 password required\r\n")
                        elif cmd.startswith(b"PASS"):
                            if self.state["hardened"]:
                                conn.sendall(b"530 login incorrect\r\n")
                            else:
                                conn.sendall(b"230 logged in\r\n")
                        elif cmd.startswith(b"SYST"):
                            conn.sendall(b"215 UNIX type: L8\r\n")
                        else:
                            conn.sendall(b"500 unknown command\r\n")
            except OSError:
                pass

    # ---------- 模拟服务响应 ----------
    @staticmethod
    def _redis_responder(state: dict, line: str) -> bytes:
        if line.strip().upper() == "PING":
            return b"-NOAUTH Authentication required.\r\n" if state["hardened"] else b"+PONG\r\n"
        return b"-ERR unknown command\r\n"

    @staticmethod
    def _memcached_responder(state: dict, line: str) -> bytes:
        if line.strip().lower().startswith("version"):
            return b"ERROR\r\n" if state["hardened"] else b"VERSION 1.6.17\r\n"
        return b"ERROR\r\n"

    # ---------- 关闭 ----------
    def stop(self) -> None:
        self._stopping = True
        for server in self._http_servers:
            try:
                server.shutdown()
                server.server_close()
            except OSError:
                pass
        self._http_servers.clear()
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()
