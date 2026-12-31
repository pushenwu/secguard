"""未授权/弱配置服务探测（主动探测，仅在 --pentest --authorized --host 时运行）。

只做“是否无需认证即可读取基础信息”的判断，不进行任何写入或口令破解。
"""

from __future__ import annotations

import socket
import urllib.error
import urllib.parse

from ..core import AuditContext
from ..http import fetch
from ..models import Finding, Severity

SERVICE_PORTS = (21, 2375, 2379, 6379, 8500, 9200, 11211)


def _tcp_exchange(host: str, port: int, payloads: list[bytes], timeout: float = 4.0) -> str:
    chunks: list[bytes] = []
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            for payload in payloads:
                try:
                    sock.sendall(payload)
                    chunks.append(sock.recv(4096))
                except OSError:
                    break
    except OSError:
        return ""
    return b"\n".join(chunks).decode("utf-8", errors="replace")


def _check_redis(host: str, port: int = 6379) -> list[Finding]:
    banner = _tcp_exchange(host, port, [b"PING\r\n"])
    if "+PONG" in banner:
        return [
            Finding(
                rule_id="SG-SVC-001",
                title="Redis 未授权访问（无认证）",
                severity=Severity.HIGH,
                category="pentest",
                message=f"{host}:{port} 无需密码即可执行命令（PING 返回 +PONG），攻击者可直接读写数据甚至写入计划任务。",
                remediation="在 redis.conf 中设置 requirepass/ACL，绑定内网地址并开启 protected-mode，再用防火墙限制来源。",
                evidence="PING → +PONG",
            )
        ]
    return []


def _check_memcached(host: str, port: int = 11211) -> list[Finding]:
    banner = _tcp_exchange(host, port, [b"version\r\n"])
    if "VERSION" in banner:
        return [
            Finding(
                rule_id="SG-SVC-002",
                title="Memcached 未授权访问",
                severity=Severity.MEDIUM,
                category="pentest",
                message=f"{host}:{port} 无需认证即可读取版本信息，可被读取缓存数据或用于放大攻击。",
                remediation="仅监听内网地址，使用防火墙限制来源，并启用 SASL 认证。",
                evidence=banner.strip()[:120],
            )
        ]
    return []


def _check_ftp_anonymous(host: str, port: int = 21) -> list[Finding]:
    banner = _tcp_exchange(
        host,
        port,
        [b"USER anonymous\r\n", b"PASS anonymous@example.com\r\n", b"SYST\r\n"],
        timeout=5.0,
    )
    if "230" in banner:
        return [
            Finding(
                rule_id="SG-SVC-003",
                title="FTP 允许匿名登录",
                severity=Severity.HIGH,
                category="pentest",
                message=f"{host}:{port} 支持 anonymous 匿名登录（且协议为明文，凭据可被嗅探）。",
                remediation="关闭匿名访问，改用 SFTP/FTPS，并限制来源 IP。",
                evidence=banner.replace("\n", " | ")[:160],
            )
        ]
    return []


def _check_http_service(host: str, port: int, path: str, marker: str, rule_id: str, title: str, severity: Severity, message: str, remediation: str) -> list[Finding]:
    for scheme in ("http", "https"):
        target = f"{scheme}://{host}:{port}{path}"
        try:
            resp = fetch(target, follow=False, insecure=True, timeout=4.0)
        except (OSError, urllib.error.URLError):
            continue
        if resp.status == 200 and marker in resp.body:
            return [
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category="pentest",
                    message=message,
                    remediation=remediation,
                    evidence=f"{target} → HTTP 200，响应包含 {marker!r}；片段：{resp.body[:100]!r}",
                )
            ]
    return []


def enabled(ctx: AuditContext) -> bool:
    return bool(ctx.option("pentest")) and bool(ctx.option("authorized")) and bool(ctx.option("host"))


def run(ctx: AuditContext) -> list[Finding]:
    host = ctx.option("host")
    findings: list[Finding] = []
    findings.extend(_check_redis(host))
    findings.extend(_check_memcached(host))
    findings.extend(_check_ftp_anonymous(host))
    findings.extend(
        _check_http_service(
            host, 9200, "/", "cluster_name",
            "SG-SVC-004", "Elasticsearch 未授权访问", Severity.HIGH,
            f"{host}:9200 返回了集群信息（cluster_name），说明 Elasticsearch 未开启认证。",
            "启用 Elasticsearch 安全功能（xpack.security）并设置强口令，限制监听地址。",
        )
    )
    findings.extend(
        _check_http_service(
            host, 2375, "/version", "ApiVersion",
            "SG-SVC-005", "Docker Remote API 未授权访问", Severity.CRITICAL,
            f"{host}:2375 的 Docker Remote API 未授权可访问，等同于宿主机 root 权限。",
            "关闭 tcp:// 监听，改用 SSH 或 TLS + 客户端证书认证，并限制来源。",
        )
    )
    findings.extend(
        _check_http_service(
            host, 2379, "/version", "etcd",
            "SG-SVC-006", "etcd 未授权访问", Severity.HIGH,
            f"{host}:2379 的 etcd API 未启用认证，可读写集群配置与密钥。",
            "开启 etcd 的客户端证书认证（peer/client TLS），并限制访问来源。",
        )
    )
    findings.extend(
        _check_http_service(
            host, 8500, "/v1/agent/self", "Config",
            "SG-SVC-007", "Consul 未授权访问", Severity.HIGH,
            f"{host}:8500 的 Consul API 未启用 ACL，可读取或修改服务注册信息。",
            "启用 Consul ACL 并设置默认拒绝策略。",
        )
    )
    return findings
