"""网络暴露面检查：开放端口扫描与 HTTPS/TLS 证书检查。只在显式传入 --host / --url 时运行。"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone

from ..core import AuditContext
from ..models import Finding, Severity


@dataclass(frozen=True)
class PortInfo:
    port: int
    service: str
    severity: Severity
    note: str


# 常见服务端口及暴露风险
PORT_RISKS: dict[int, PortInfo] = {
    21: PortInfo(21, "FTP", Severity.HIGH, "明文文件传输协议，凭据可被嗅探。"),
    23: PortInfo(23, "Telnet", Severity.CRITICAL, "明文远程登录协议，应彻底停用。"),
    25: PortInfo(25, "SMTP", Severity.INFO, "邮件服务端口，确认是否需要对外暴露。"),
    135: PortInfo(135, "MSRPC", Severity.MEDIUM, "Windows RPC 端点映射，建议仅内网可达。"),
    139: PortInfo(139, "NetBIOS", Severity.MEDIUM, "NetBIOS 会话服务，建议关闭。"),
    445: PortInfo(445, "SMB", Severity.HIGH, "SMB 文件共享，历史上高危漏洞（如永恒之蓝）集中于此。"),
    1433: PortInfo(1433, "MSSQL", Severity.HIGH, "数据库端口对外暴露，建议限制来源 IP。"),
    1521: PortInfo(1521, "Oracle", Severity.HIGH, "数据库端口对外暴露。"),
    2049: PortInfo(2049, "NFS", Severity.HIGH, "NFS 文件系统共享，易被未授权挂载。"),
    3000: PortInfo(3000, "常见的开发/Web 端口", Severity.LOW, "确认是否为开发服务对外暴露。"),
    3306: PortInfo(3306, "MySQL", Severity.HIGH, "数据库端口对外暴露。"),
    3389: PortInfo(3389, "RDP", Severity.MEDIUM, "远程桌面暴露在网络上，易被暴力破解。"),
    5432: PortInfo(5432, "PostgreSQL", Severity.HIGH, "数据库端口对外暴露。"),
    5900: PortInfo(5900, "VNC", Severity.HIGH, "VNC 远程桌面，常缺少强认证。"),
    6379: PortInfo(6379, "Redis", Severity.HIGH, "Redis 默认无认证，暴露即等于可被写入。"),
    8080: PortInfo(8080, "HTTP 备用端口", Severity.LOW, "常见管理后台/代理端口，确认是否需要开放。"),
    8443: PortInfo(8443, "HTTPS 备用端口", Severity.LOW, "确认服务是否需要对外开放。"),
    9200: PortInfo(9200, "Elasticsearch", Severity.HIGH, "Elasticsearch 默认缺少认证。"),
    11211: PortInfo(11211, "Memcached", Severity.HIGH, "Memcached 无认证，可被利用放大 DDoS。"),
    2375: PortInfo(2375, "Docker Remote API", Severity.CRITICAL, "Docker 守护进程明文 API，未授权即等同宿主机 root。"),
    2379: PortInfo(2379, "etcd", Severity.HIGH, "Kubernetes 元数据存储，未启用认证时可直接读写。"),
    2181: PortInfo(2181, "ZooKeeper", Severity.MEDIUM, "ZooKeeper 默认无认证，可读取集群元数据。"),
    5000: PortInfo(5000, "Docker Registry 或开发服务", Severity.MEDIUM, "未认证的 Registry 可被推送恶意镜像。"),
    5984: PortInfo(5984, "CouchDB", Severity.HIGH, "CouchDB 管理接口暴露，默认配置可能无需认证。"),
    6379: PortInfo(6379, "Redis", Severity.HIGH, "Redis 默认无认证，暴露即等于可被写入。"),
    7001: PortInfo(7001, "WebLogic", Severity.MEDIUM, "WebLogic 控制台暴露，历史上多次出现反序列化高危漏洞。"),
    8161: PortInfo(8161, "ActiveMQ 管理台", Severity.HIGH, "ActiveMQ 默认口令 admin/admin 常见于暴露实例。"),
    8500: PortInfo(8500, "Consul", Severity.HIGH, "Consul API 未启用 ACL 时可被滥用。"),
    9042: PortInfo(9042, "Cassandra", Severity.HIGH, "Cassandra 端口暴露，建议限制来源。"),
    9092: PortInfo(9092, "Kafka", Severity.MEDIUM, "Kafka 默认无认证，可读取/写入主题消息。"),
    10250: PortInfo(10250, "Kubelet API", Severity.HIGH, "kubelet API 暴露可导致容器逃逸或命令执行。"),
    15672: PortInfo(15672, "RabbitMQ 管理台", Severity.MEDIUM, "RabbitMQ 管理界面暴露，默认 guest/guest 仅限本机但仍需防护。"),
    27017: PortInfo(27017, "MongoDB", Severity.HIGH, "MongoDB 默认无认证。"),
    5000: PortInfo(5000, "常见的开发/Web 端口", Severity.LOW, "确认是否为开发服务对外暴露。"),
}

DEFAULT_PORTS = sorted(PORT_RISKS)


def _normalize_host(host: str) -> str:
    return host.strip().lower()


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def scan_ports(host: str, ports: list[int], timeout: float = 0.6, workers: int = 64) -> list[int]:
    open_ports: list[int] = []

    def probe(port: int) -> int | None:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return port
        except OSError:
            return None

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as pool:
        for result in pool.map(probe, ports):
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)


def _check_ports(ctx: AuditContext) -> list[Finding]:
    host = ctx.option("host")
    if not host:
        return []
    raw_ports = ctx.option("ports")
    if raw_ports:
        try:
            ports = sorted({int(p) for p in str(raw_ports).split(",") if p.strip()})
        except ValueError:
            ports = list(DEFAULT_PORTS)
    else:
        ports = list(DEFAULT_PORTS)

    try:
        open_ports = scan_ports(host, ports)
    except OSError as exc:
        return [
            Finding(
                rule_id="SG-NET-000",
                title="端口扫描失败",
                severity=Severity.INFO,
                category="network",
                message=f"扫描 {host} 时出错：{exc}",
                remediation="确认主机名解析和网络连通性后重试。",
            )
        ]

    loopback = _is_loopback(host)
    findings: list[Finding] = []
    for port in open_ports:
        info = PORT_RISKS.get(port) or PortInfo(port, "未知服务", Severity.INFO, "确认该端口对应的服务与访问控制。")
        severity = info.severity
        note = info.note
        if loopback and severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM):
            severity = severity.downgrade()
            note = note + " 目标为本机回环地址，外部主机不可达，风险已降级。"
        if info.severity == Severity.INFO and port not in PORT_RISKS:
            note = "非内置端口表中的服务，确认是否需要监听。"
        findings.append(
            Finding(
                rule_id="SG-NET-001",
                title=f"开放端口 {port}/tcp（{info.service}）",
                severity=severity,
                category="network",
                message=f"{host}:{port} 可连接，服务标识为 {info.service}。{note}",
                remediation=(
                    "如无业务需要请关闭该端口；必须开放时用防火墙限制来源 IP，"
                    "并确保服务启用认证与最新补丁。"
                ),
                evidence=f"tcp://{host}:{port}",
            )
        )
    return findings


def _check_tls(ctx: AuditContext) -> list[Finding]:
    url = ctx.option("url")
    if not url:
        return []
    if "://" not in url:
        url = "https://" + url
    scheme, _, rest = url.partition("://")
    if scheme.lower() != "https":
        return [
            Finding(
                rule_id="SG-NET-010",
                title="目标地址未使用 HTTPS",
                severity=Severity.MEDIUM,
                category="network",
                message=f"{url} 使用 {scheme} 明文协议。",
                remediation="为站点启用 TLS 并强制跳转到 HTTPS。",
                evidence=url,
            )
        ]
    host_port = rest.split("/", 1)[0]
    host, _, port_text = host_port.partition(":")
    port = int(port_text) if port_text.isdigit() else 443

    context = ssl.create_default_context()
    findings: list[Finding] = []
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                version = tls.version() or "unknown"
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return [
            Finding(
                rule_id="SG-NET-011",
                title="TLS 证书校验失败",
                severity=Severity.HIGH,
                category="network",
                message=f"连接 {host}:{port} 时证书校验失败：{exc.verify_message if hasattr(exc, 'verify_message') else exc}",
                remediation="部署由受信任 CA 签发的有效证书，并确保证书链与主机名匹配。",
                evidence=f"{host}:{port}",
            )
        ]
    except (OSError, ssl.SSLError) as exc:
        return [
            Finding(
                rule_id="SG-NET-012",
                title="TLS 连接失败",
                severity=Severity.INFO,
                category="network",
                message=f"无法完成到 {host}:{port} 的 TLS 握手：{exc}",
                remediation="确认地址可访问且 443 端口已开放。",
            )
        ]

    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(
            Finding(
                rule_id="SG-NET-013",
                title="服务端只协商到过期的 TLS 协议版本",
                severity=Severity.HIGH,
                category="network",
                message=f"{host}:{port} 协商使用 {version}。",
                remediation="禁用 TLS 1.0/1.1，至少启用 TLS 1.2（推荐 1.3）。",
                evidence=f"{host}:{port} {version}",
            )
        )

    not_after = cert.get("notAfter") if cert else None
    if not_after:
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
        if days_left < 0:
            findings.append(
                Finding(
                    rule_id="SG-NET-014",
                    title="TLS 证书已过期",
                    severity=Severity.HIGH,
                    category="network",
                    message=f"{host} 的证书已于 {expires.date()} 过期。",
                    remediation="立即续签并部署新证书，同时配置到期监控与自动续期。",
                    evidence=f"notAfter={not_after}",
                )
            )
        elif days_left < 30:
            findings.append(
                Finding(
                    rule_id="SG-NET-015",
                    title="TLS 证书即将过期",
                    severity=Severity.MEDIUM,
                    category="network",
                    message=f"{host} 的证书将在 {days_left} 天后过期（{expires.date()}）。",
                    remediation="尽快续签并部署，推荐使用 ACME 自动续期。",
                    evidence=f"notAfter={not_after}",
                )
            )
    if not findings:
        findings.append(
            Finding(
                rule_id="SG-NET-016",
                title="HTTPS 配置检查通过",
                severity=Severity.INFO,
                category="network",
                message=f"{host}:{port} 使用 {version}，证书有效。",
                remediation="",
                evidence=f"{host}:{port} {version}",
            )
        )
    return findings


def enabled(ctx: AuditContext) -> bool:
    return bool(ctx.option("host") or ctx.option("url"))


def run(ctx: AuditContext) -> list[Finding]:
    return _check_ports(ctx) + _check_tls(ctx)
