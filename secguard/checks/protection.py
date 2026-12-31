"""Web 防护识别：WAF/CDN 指纹、注入拦截行为、速率限制。

仅在传入 --url 时运行。请求量很小（指纹 1 次 + 拦截探测 1 次 + 速率限制 8 次），
不会模拟真实攻击流量。
"""

from __future__ import annotations

import urllib.error
import urllib.parse

from ..core import AuditContext
from ..http import HttpResponse, fetch
from ..models import Finding, Severity

WAF_FINGERPRINTS: list[tuple[str, str | None, str]] = [
    ("cf-ray", None, "Cloudflare"),
    ("server", "cloudflare", "Cloudflare"),
    ("x-amz-cf-id", None, "AWS CloudFront"),
    ("x-akamai-transformed", None, "Akamai"),
    ("x-akamai-request-id", None, "Akamai"),
    ("x-sucuri-id", None, "Sucuri"),
    ("x-sucuri-block", None, "Sucuri"),
    ("x-iinfo", None, "Imperva/Incapsula"),
    ("x-waf", None, "WAF"),
    ("x-protected-by", None, "WAF"),
    ("x-cdn", None, "CDN"),
    ("x-cache", "cloudfront", "AWS CloudFront"),
    ("x-cache", "akamai", "Akamai"),
    ("x-cache", "aliyun", "阿里云 CDN"),
    ("via", "aliyun", "阿里云 CDN"),
    ("x-oss-request-id", None, "阿里云 OSS"),
    ("server", "tengine", "Tengine/阿里云"),
    ("server", "openresty", "OpenResty"),
]

BLOCK_KEYWORDS = (
    "access denied",
    "request blocked",
    "web application firewall",
    "blocked by",
    "已被拦截",
    "访问被拒绝",
    "安全狗",
    "云锁",
    "加速乐",
)
BLOCK_STATUS = {403, 406, 429}

RATE_LIMIT_PROBES = 8


def _normalize(url: str) -> str:
    return url if "://" in url else "https://" + url


def _fingerprint(resp: HttpResponse) -> list[str]:
    hits: list[str] = []
    for header, needle, product in WAF_FINGERPRINTS:
        value = resp.header(header)
        if not value:
            continue
        if needle is None or needle in value.lower():
            if product not in hits:
                hits.append(product)
    return hits


def _append_param(url: str, key: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.append((key, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urllib.parse.urlencode(query), ""))


def _blocked(resp: HttpResponse) -> bool:
    if resp.status in BLOCK_STATUS:
        return True
    lowered = resp.body[:4000].lower()
    return any(keyword in lowered for keyword in BLOCK_KEYWORDS)


def _check_waf(url: str, insecure: bool) -> list[Finding]:
    findings: list[Finding] = []
    try:
        base = fetch(url, follow=True, insecure=insecure, timeout=10.0)
    except (OSError, urllib.error.URLError):
        return findings

    products = _fingerprint(base)
    if products:
        findings.append(
            Finding(
                rule_id="SG-PROT-001",
                title="检测到 Web 防护 / CDN 层",
                severity=Severity.INFO,
                category="protection",
                message=f"目标响应头命中防护指纹：{', '.join(products)}。",
                remediation="确认防护策略处于开启状态，并保留 WAF 日志用于攻击溯源。",
                path=url,
                evidence="; ".join(f"{h}={base.header(h)}" for h in ("server", "cf-ray", "x-waf", "x-sucuri-id") if base.header(h))[:200],
            )
        )
    else:
        findings.append(
            Finding(
                rule_id="SG-PROT-002",
                title="未识别到 WAF / CDN 防护指纹",
                severity=Severity.LOW,
                category="protection",
                message=f"{url} 的响应头没有命中常见 WAF/CDN 指纹（也可能是自建或隐藏了标识）。",
                remediation="面向公网的服务建议前置 WAF 或反向代理防护，并配置注入/扫描类规则。",
                path=url,
            )
        )

    probe_url = _append_param(url, "secguard_probe", "1' OR '1'='1")
    try:
        probe = fetch(probe_url, follow=False, insecure=insecure, timeout=10.0)
        blocked = _blocked(probe) and probe.status != base.status
    except (OSError, urllib.error.URLError):
        blocked = False
    if blocked:
        findings.append(
            Finding(
                rule_id="SG-PROT-003",
                title="WAF 能拦截常见注入探测",
                severity=Severity.INFO,
                category="protection",
                message=f"向 {url} 发送无害的 SQL 注入特征串后返回 HTTP {probe.status}，防护策略生效。",
                remediation="保持规则库更新，并对拦截事件设置告警。",
                path=probe_url,
                evidence=f"status={probe.status}",
            )
        )
    else:
        findings.append(
            Finding(
                rule_id="SG-PROT-004",
                title="未观察到 WAF 对注入特征串的拦截",
                severity=Severity.LOW,
                category="protection",
                message=f"向 {url} 发送 SQL 注入特征串后响应状态与正常请求一致（未被拦截）。",
                remediation="如果这是公网业务，建议接入 WAF；应用层仍需参数化查询与输出编码作为根本防护。",
                path=probe_url,
            )
        )
    return findings


def _check_rate_limit(url: str, insecure: bool) -> list[Finding]:
    limited = False
    observed = None
    for _ in range(RATE_LIMIT_PROBES):
        try:
            resp = fetch(url, follow=False, insecure=insecure, timeout=8.0)
        except (OSError, urllib.error.URLError):
            break
        if resp.status in (429, 503) or resp.header("Retry-After"):
            limited = True
            observed = resp.status
            break
    if limited:
        return [
            Finding(
                rule_id="SG-PROT-005",
                title="检测到速率限制",
                severity=Severity.INFO,
                category="protection",
                message=f"对 {url} 连续 {RATE_LIMIT_PROBES} 次请求内触发了限流（HTTP {observed}）。",
                remediation="保持限流阈值合理，避免误伤正常用户，并监控 429 比例。",
                path=url,
                evidence=f"status={observed}",
            )
        ]
    return [
        Finding(
            rule_id="SG-PROT-006",
            title="未观察到速率限制",
            severity=Severity.LOW,
            category="protection",
            message=f"对 {url} 连续 {RATE_LIMIT_PROBES} 次快速请求未触发 429/503。",
            remediation="对登录、查询、接口类端点增加基于 IP/账号的限流与验证码，防止爆破与刷接口。",
            path=url,
        )
    ]


def enabled(ctx: AuditContext) -> bool:
    return bool(ctx.option("url"))


def run(ctx: AuditContext) -> list[Finding]:
    url = _normalize(ctx.option("url"))
    insecure = bool(ctx.option("insecure", False))
    findings = _check_waf(url, insecure)
    findings.extend(_check_rate_limit(url, insecure))
    return findings
