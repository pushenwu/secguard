"""Web 安全基线检查（对 --url 目标做只读检查，不修改目标状态）。

覆盖：安全响应头、Cookie 属性、CORS 配置、HTTPS 强制跳转、敏感路径暴露、
目录列举、危险 HTTP 方法、服务器版本泄露。
"""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
from dataclasses import dataclass

from ..core import AuditContext
from ..http import HttpResponse, fetch
from ..models import Finding, Severity

SECURITY_HEADERS = {
    "content-security-policy": "内容安全策略（CSP）",
    "x-content-type-options": "MIME 类型嗅探防护",
    "x-frame-options": "点击劫持防护",
    "referrer-policy": "Referer 泄露控制",
    "permissions-policy": "浏览器特性权限控制",
}


@dataclass(frozen=True)
class SensitivePath:
    path: str
    title: str
    severity: Severity
    marker: str | None = None  # 响应体必须包含的特征串，用于避免“软 404”误报
    regex: str | None = None
    remediation: str = ""


SENSITIVE_PATHS: list[SensitivePath] = [
    SensitivePath("/.git/HEAD", "Git 仓库元数据可被公开读取", Severity.HIGH, marker="ref:", remediation="在 Web 服务器上禁止访问 .git 目录，并检查代码历史是否泄露。"),
    SensitivePath("/.git/config", "Git 仓库配置文件可被公开读取", Severity.HIGH, marker="[core]", remediation="禁止访问 .git 目录。"),
    SensitivePath("/.env", "环境变量文件可被公开下载", Severity.CRITICAL, regex=r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*.+", remediation="立即移除该文件、轮换其中所有凭据，并禁止 Web 访问点文件。"),
    SensitivePath("/.svn/entries", "SVN 元数据可被公开读取", Severity.HIGH, marker="dir", remediation="禁止访问 .svn 目录。"),
    SensitivePath("/.DS_Store", "macOS 目录索引文件泄露", Severity.LOW, marker="Bud1", remediation="禁止访问点文件并从发布物中移除。"),
    SensitivePath("/phpinfo.php", "phpinfo 调试页面暴露", Severity.MEDIUM, marker="phpinfo()", remediation="删除 phpinfo 页面，禁止在生产环境暴露环境信息。"),
    SensitivePath("/server-status", "Apache 运行状态页暴露", Severity.MEDIUM, marker="Server Status", remediation="限制 mod_status 只允许内网访问。"),
    SensitivePath("/actuator", "Spring Boot Actuator 端点暴露", Severity.MEDIUM, marker="_links", remediation="关闭或鉴权保护 Actuator 端点。"),
    SensitivePath("/actuator/env", "Actuator env 端点泄露配置与凭据", Severity.HIGH, marker="propertySources", remediation="关闭 env 端点并轮换已暴露的配置凭据。"),
    SensitivePath("/actuator/heapdump", "Actuator heapdump 可下载（含内存中的密钥与口令）", Severity.CRITICAL, remediation="关闭 heapdump 端点。"),
    SensitivePath("/actuator/mappings", "Actuator 接口映射暴露", Severity.MEDIUM, marker="dispatcherServlets", remediation="关闭或鉴权保护 Actuator 端点。"),
    SensitivePath("/swagger-ui.html", "Swagger UI 文档暴露", Severity.LOW, remediation="生产环境关闭或限制 API 文档访问。"),
    SensitivePath("/swagger-ui/index.html", "Swagger UI 文档暴露", Severity.LOW, remediation="生产环境关闭或限制 API 文档访问。"),
    SensitivePath("/v2/api-docs", "API 文档接口暴露", Severity.LOW, marker="swagger", remediation="生产环境关闭或限制 API 文档访问。"),
    SensitivePath("/v3/api-docs", "OpenAPI 文档接口暴露", Severity.LOW, marker="openapi", remediation="生产环境关闭或限制 API 文档访问。"),
    SensitivePath("/openapi.json", "OpenAPI 文档文件暴露", Severity.LOW, marker="openapi", remediation="生产环境关闭或限制 API 文档访问。"),
    SensitivePath("/wp-config.php.bak", "WordPress 配置备份泄露数据库口令", Severity.CRITICAL, marker="DB_", remediation="删除备份文件并轮换数据库口令。"),
    SensitivePath("/backup.zip", "站点备份压缩包可下载", Severity.HIGH, remediation="删除备份文件并检查访问日志。"),
    SensitivePath("/backup.sql", "数据库备份可下载", Severity.CRITICAL, remediation="删除备份并轮换数据库凭据。"),
    SensitivePath("/dump.sql", "数据库备份可下载", Severity.CRITICAL, remediation="删除备份并轮换数据库凭据。"),
    SensitivePath("/.htpasswd", "Apache 口令文件暴露", Severity.HIGH, marker=":", remediation="禁止访问点文件。"),
    SensitivePath("/package.json", "Node 项目依赖清单暴露", Severity.LOW, marker='"dependencies"', remediation="仅部署构建产物，不要把 package.json 暴露到 Web 根目录。"),
    SensitivePath("/composer.json", "PHP 依赖清单暴露", Severity.LOW, marker="require", remediation="仅部署构建产物。"),
    SensitivePath("/server-info", "Apache 服务器配置详情暴露", Severity.MEDIUM, marker="Server Settings", remediation="关闭 mod_info。"),
]

INFO_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")


def _base_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _target_url(base: str, path: str) -> str:
    parts = urllib.parse.urlsplit(urljoin(base, path))
    return urllib.parse.urlunsplit(parts)


def urljoin(base: str, path: str) -> str:
    if not base.endswith("/"):
        base += "/"
    return urllib.parse.urljoin(base, path.lstrip("/"))


def _fetch_root(url: str, insecure: bool) -> HttpResponse | None:
    try:
        return fetch(url, follow=True, insecure=insecure, timeout=10.0)
    except (OSError, urllib.error.URLError):
        return None


def _check_headers(resp: HttpResponse, url: str, scheme: str) -> list[Finding]:
    findings: list[Finding] = []
    lower = {k.lower(): v for k, v in resp.headers.items()}

    missing: list[str] = []
    for name, label in SECURITY_HEADERS.items():
        if name not in lower:
            missing.append(f"{name}（{label}）")
    if scheme == "https" and "strict-transport-security" not in lower:
        missing.append("strict-transport-security（HSTS 强制 HTTPS）")
    if scheme != "https":
        # http 站点不检查 HSTS（本身就不安全）
        pass
    if missing:
        findings.append(
            Finding(
                rule_id="SG-WEB-001",
                title="缺少 Web 安全响应头",
                severity=Severity.MEDIUM,
                category="web",
                message=f"{url} 的响应缺少以下安全头：{'、'.join(missing)}。",
                remediation="在 Web 服务器或框架中统一添加安全响应头，例如 CSP、X-Frame-Options: DENY、X-Content-Type-Options: nosniff、Referrer-Policy 与 HSTS。",
                path=url,
                evidence="; ".join(f"{k}: {v}" for k, v in sorted(lower.items()) if k in ("server", "x-powered-by", "x-frame-options", "content-security-policy"))[:300],
            )
        )

    leak_headers = [k for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version") if k in lower]
    if leak_headers:
        findings.append(
            Finding(
                rule_id="SG-WEB-002",
                title="响应头泄露服务器与框架版本",
                severity=Severity.LOW,
                category="web",
                message=f"{url} 返回了版本相关响应头：{', '.join(f'{k}: {lower[k]}' for k in leak_headers)}。",
                remediation="关闭或隐藏 Server / X-Powered-By 等版本信息响应头。",
                path=url,
                evidence=", ".join(f"{k}={lower[k]}" for k in leak_headers)[:300],
            )
        )

    if not lower.get("x-frame-options") and "frame-ancestors" not in lower.get("content-security-policy", ""):
        pass  # 已包含在 SG-WEB-001 的缺失列表中

    return findings


def _check_cookies(resp: HttpResponse, url: str, scheme: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in resp.header_all("Set-Cookie"):
        name = raw.split("=", 1)[0].strip() or "?"
        lowered = raw.lower()
        problems: list[str] = []
        if scheme == "https" and "secure" not in lowered:
            problems.append("缺少 Secure")
        if "httponly" not in lowered:
            problems.append("缺少 HttpOnly")
        if "samesite" not in lowered:
            problems.append("缺少 SameSite")
        if problems:
            findings.append(
                Finding(
                    rule_id="SG-WEB-003",
                    title=f"Cookie {name} 属性不完整",
                    severity=Severity.MEDIUM,
                    category="web",
                    message=f"{url} 下发的 Cookie「{name}」{', '.join(problems)}。",
                    remediation="为会话 Cookie 设置 Secure、HttpOnly 与 SameSite=Lax/Strict，降低被脚本读取和跨站发送的风险。",
                    path=url,
                    evidence=f"Set-Cookie: {raw[:160]}",
                )
            )
    return findings


def _check_cors(url: str, insecure: bool, scheme: str) -> list[Finding]:
    origin = "https://secguard-cors-canary.example"
    try:
        resp = fetch(url, headers={"Origin": origin}, follow=True, insecure=insecure, timeout=10.0)
    except (OSError, urllib.error.URLError):
        return []
    acao = resp.header("Access-Control-Allow-Origin")
    acac = resp.header("Access-Control-Allow-Credentials").lower() == "true"
    body = resp.body
    if acao == origin or (acao == "*" and acac):
        severity = Severity.HIGH if acac else Severity.MEDIUM
        return [
            Finding(
                rule_id="SG-WEB-004",
                title="CORS 配置允许任意来源读取",
                severity=severity,
                category="web",
                message=f"{url} 对任意 Origin 返回 Access-Control-Allow-Origin: {acao}"
                + ("，且允许携带凭据。" if acac else "。"),
                remediation="将 Access-Control-Allow-Origin 限制为可信来源白名单；携带凭据时不要使用通配符或反射请求来源。",
                path=url,
                evidence=f"Origin: {origin} → ACAO: {acao}; ACAC: {acac}",
            )
        ]
    return []


def _check_https_redirect(url: str, insecure: bool) -> list[Finding]:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http":
        return []
    try:
        resp = fetch(url, follow=False, insecure=insecure, timeout=10.0)
    except (OSError, urllib.error.URLError):
        return []
    location = resp.header("Location")
    if resp.status in (301, 302, 307, 308) and location.lower().startswith("https://"):
        return []
    return [
        Finding(
            rule_id="SG-WEB-005",
            title="HTTP 未强制跳转到 HTTPS",
            severity=Severity.MEDIUM,
            category="web",
            message=f"{url} 没有返回指向 HTTPS 的跳转（状态码 {resp.status}）。",
            remediation="在 Web 服务器配置 301 跳转到 HTTPS，并启用 HSTS。",
            path=url,
            evidence=f"status={resp.status}, Location={location or '无'}",
        )
    ]


def _check_sensitive_paths(base: str, insecure: bool) -> list[Finding]:
    findings: list[Finding] = []
    for item in SENSITIVE_PATHS:
        target = _target_url(base, item.path)
        try:
            resp = fetch(target, follow=False, insecure=insecure, timeout=8.0)
        except (OSError, urllib.error.URLError):
            continue
        if resp.status != 200:
            continue
        if item.marker and item.marker not in resp.body:
            continue
        if item.regex and not re.search(item.regex, resp.body):
            continue
        if not item.marker and not item.regex and len(resp.body) < 8:
            continue
        findings.append(
            Finding(
                rule_id="SG-WEB-006",
                title=f"敏感路径暴露：{item.path}",
                severity=item.severity,
                category="web",
                message=f"{target} 可匿名访问（HTTP 200，{item.title}）。",
                remediation=item.remediation or "禁止 Web 访问该路径，并检查访问日志中是否存在异常下载。",
                path=target,
                evidence=f"HTTP 200，响应体 {len(resp.body)} 字节，片段：{resp.body[:80]!r}",
            )
        )
    return findings


def _check_directory_listing(base: str, insecure: bool) -> list[Finding]:
    findings: list[Finding] = []
    for path in ("/", "/uploads/", "/files/", "/static/", "/images/"):
        target = _target_url(base, path)
        try:
            resp = fetch(target, follow=False, insecure=insecure, timeout=8.0)
        except (OSError, urllib.error.URLError):
            continue
        if resp.status == 200 and "Index of /" in resp.body:
            findings.append(
                Finding(
                    rule_id="SG-WEB-007",
                    title="Web 目录允许列举",
                    severity=Severity.MEDIUM,
                    category="web",
                    message=f"{target} 返回了目录索引页面（Index of /）。",
                    remediation="关闭 Web 服务器的目录列举（如 Apache Options -Indexes、Nginx autoindex off）。",
                    path=target,
                )
            )
    return findings


def _check_http_methods(url: str, insecure: bool) -> list[Finding]:
    try:
        resp = fetch(url, method="OPTIONS", follow=False, insecure=insecure, timeout=10.0)
    except (OSError, urllib.error.URLError):
        return []
    allow = resp.header("Allow") or resp.header("Access-Control-Allow-Methods")
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    risky = sorted(methods & {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"})
    if not risky:
        return []
    severity = Severity.MEDIUM if "TRACE" in risky else Severity.LOW
    return [
        Finding(
            rule_id="SG-WEB-008",
            title="服务端启用了不推荐的 HTTP 方法",
            severity=severity,
            category="web",
            message=f"{url} 的 OPTIONS 响应允许方法：{', '.join(risky)}。",
            remediation="仅保留 GET/HEAD/POST 等必要方法；关闭 TRACE，并对 PUT/DELETE 做鉴权。",
            path=url,
            evidence=f"Allow: {allow}",
        )
    ]


def enabled(ctx: AuditContext) -> bool:
    return bool(ctx.option("url"))


def run(ctx: AuditContext) -> list[Finding]:
    url = ctx.option("url")
    if "://" not in url:
        url = "https://" + url
    insecure = bool(ctx.option("insecure", False))
    scheme = urllib.parse.urlsplit(url).scheme.lower()

    root = _fetch_root(url, insecure)
    if root is None:
        return [
            Finding(
                rule_id="SG-WEB-000",
                title="Web 目标无法访问",
                severity=Severity.INFO,
                category="web",
                message=f"无法连接 {url}，跳过 Web 安全基线检查。",
                remediation="确认地址可访问、端口已开放后重试。",
                path=url,
            )
        ]

    findings: list[Finding] = []
    findings.extend(_check_headers(root, url, scheme))
    findings.extend(_check_cookies(root, url, scheme))
    findings.extend(_check_cors(url, insecure, scheme))
    findings.extend(_check_https_redirect(url, insecure))
    findings.extend(_check_sensitive_paths(_base_url(url), insecure))
    findings.extend(_check_directory_listing(_base_url(url), insecure))
    findings.extend(_check_http_methods(url, insecure))
    return findings
