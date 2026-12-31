"""访问日志攻击识别（`python -m secguard logs <日志路径>`）。

解析常见 Web 访问日志（Combined Log Format），识别 SQL 注入、XSS、路径穿越、命令注入、
敏感路径探测、扫描器指纹、Webshell 特征，以及按来源 IP 聚合的暴力破解与目录扫描行为。
"""

from __future__ import annotations

import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .models import AuditReport, Finding, Severity

COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

TOKEN_RE = re.compile(
    r"(?i)(union[\s+]+select|or[\s+]+1\s*=\s*1|'\s*(?:--|#)|sleep\s*\(\s*\d|benchmark\s*\(|"
    r"information_schema|xp_cmdshell)"
)
XSS_RE = re.compile(r"(?i)(<script|%3cscript|javascript:|onerror\s*=|onload\s*=|%3csvg|<svg|<iframe)")
TRAVERSAL_RE = re.compile(r"(\.\./|%2e%2e%2f|%2e%2e/|\.\.\\|/etc/passwd|win\.ini)")
CMD_RE = re.compile(r"(?i)(;|\||%3b|%7c)\s*(id|whoami|cat|ls|curl|wget|nc|bash)\b|\$\([a-z0-9_]+\)|`id`")
SENSITIVE_PATH_RE = re.compile(
    r"(?i)(/\.env|/\.git|/\.svn|/wp-admin|/wp-login|/phpmyadmin|/actuator|/swagger|"
    r"/\.aws/credentials|/config\.json|/backup\.(?:zip|sql|tar\.gz)|/\.htpasswd)"
)
SCANNER_UA_RE = re.compile(
    r"(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|nuclei|zgrab|acunetix|nessus|openvas|wpscan|whatweb|ffuf)"
)
WEBSHELL_RE = re.compile(r"(?i)(eval\s*\(|base64_decode\s*\(|shell_exec\s*\(|passthru\s*\(|assert\s*\(|/cgi-bin/.*\.sh)")

REQUEST_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    ("SG-LOG-001", "疑似 SQL 注入请求", Severity.HIGH, TOKEN_RE, "确认应用层使用参数化查询，并在 WAF 上保持对应规则开启。"),
    ("SG-LOG-002", "疑似 XSS 攻击请求", Severity.HIGH, XSS_RE, "确认输出已做上下文编码，并对命中的来源 IP 做限制。"),
    ("SG-LOG-003", "疑似路径穿越/文件读取请求", Severity.HIGH, TRAVERSAL_RE, "检查文件访问是否做了白名单与目录约束。"),
    ("SG-LOG-004", "疑似命令注入请求", Severity.HIGH, CMD_RE, "确认命令调用未拼接用户输入，排查是否已被执行成功。"),
    ("SG-LOG-005", "敏感路径探测", Severity.MEDIUM, SENSITIVE_PATH_RE, "确认这些路径已下线或鉴权，并检查是否返回过 200。"),
    ("SG-LOG-007", "疑似 Webshell / 代码执行特征", Severity.HIGH, WEBSHELL_RE, "排查对应上传目录与脚本文件，检查是否为已知 Webshell。"),
]

BRUTE_FORCE_THRESHOLD = 10
DIR_SCAN_THRESHOLD = 20


@dataclass
class RuleHit:
    count: int = 0
    ips: Counter = field(default_factory=Counter)
    first_line: int | None = None
    sample: str = ""

    def add(self, ip: str, lineno: int, line: str) -> None:
        self.count += 1
        if ip:
            self.ips[ip] += 1
        if self.first_line is None:
            self.first_line = lineno
            self.sample = line[:200]


def _decode(value: str) -> str:
    try:
        return urllib.parse.unquote(value)
    except Exception:
        return value


def analyze_file(path: Path) -> AuditReport:
    hits: dict[str, RuleHit] = defaultdict(RuleHit)
    ip_hits: dict[str, RuleHit] = defaultdict(RuleHit)
    status_auth: Counter = Counter()
    status_404: Counter = Counter()
    total = 0
    parsed = 0
    ips: set[str] = set()

    text = path.read_text(encoding="utf-8", errors="replace")
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        total += 1
        match = COMBINED_RE.match(line)
        if match:
            parsed += 1
            ip = match.group("ip")
            request = match.group("req")
            status = int(match.group("status"))
            ua = match.group("ua") or ""
            parts = request.split()
            target = parts[1] if len(parts) > 1 else request
            searchable = _decode(target) + " " + target
        else:
            ip = line.split(" ", 1)[0]
            status = None
            ua = ""
            searchable = _decode(line) + " " + line

        if ip:
            ips.add(ip)
        if status is not None:
            if status in (401, 403):
                status_auth[ip] += 1
            if status == 404:
                status_404[ip] += 1

        for rule_id, _title, _severity, pattern, _remediation in REQUEST_RULES:
            if pattern.search(searchable):
                hits[rule_id].add(ip, lineno, line)
        if ua and SCANNER_UA_RE.search(ua):
            hits["SG-LOG-006"].add(ip, lineno, line)

    findings: list[Finding] = []
    titles = {
        "SG-LOG-001": ("疑似 SQL 注入请求", Severity.HIGH, "确认应用层使用参数化查询，并在 WAF 上保持对应规则开启。"),
        "SG-LOG-002": ("疑似 XSS 攻击请求", Severity.HIGH, "确认输出已做上下文编码，并对命中的来源 IP 做限制。"),
        "SG-LOG-003": ("疑似路径穿越/文件读取请求", Severity.HIGH, "检查文件访问是否做了白名单与目录约束。"),
        "SG-LOG-004": ("疑似命令注入请求", Severity.HIGH, "确认命令调用未拼接用户输入，排查是否已被执行成功。"),
        "SG-LOG-005": ("敏感路径探测", Severity.MEDIUM, "确认这些路径已下线或鉴权，并检查是否返回过 200。"),
        "SG-LOG-006": ("扫描器/自动化工具特征", Severity.MEDIUM, "对扫描来源做封禁或限速，并评估暴露面是否需要收敛。"),
        "SG-LOG-007": ("疑似 Webshell / 代码执行特征", Severity.HIGH, "排查对应上传目录与脚本文件，检查是否为已知 Webshell。"),
    }
    for rule_id, hit in sorted(hits.items()):
        title, severity, remediation = titles[rule_id]
        top_ips = ", ".join(f"{ip}({count})" for ip, count in hit.ips.most_common(3)) or "未知来源"
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category="log",
                message=f"{path.name} 中命中 {hit.count} 条，来源 IP：{top_ips}。",
                remediation=remediation,
                path=str(path),
                line=hit.first_line,
                evidence=hit.sample,
            )
        )

    for ip, count in status_auth.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="SG-LOG-008",
                    title="疑似暴力破解（大量 401/403）",
                    severity=Severity.HIGH,
                    category="log",
                    message=f"来源 {ip} 触发 {count} 次认证失败响应（401/403）。",
                    remediation="对该来源限速/封禁，启用 MFA 与验证码，并检查是否有账号登录成功。",
                    path=str(path),
                    evidence=f"ip={ip}; 401/403 count={count}",
                )
            )
    for ip, count in status_404.items():
        if count >= DIR_SCAN_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="SG-LOG-009",
                    title="疑似目录/路径扫描（大量 404）",
                    severity=Severity.MEDIUM,
                    category="log",
                    message=f"来源 {ip} 产生 {count} 次 404 响应，行为类似路径扫描。",
                    remediation="对该来源限速或封禁；检查是否存在真实敏感路径被扫到 200。",
                    path=str(path),
                    evidence=f"ip={ip}; 404 count={count}",
                )
            )

    findings.append(
        Finding(
            rule_id="SG-LOG-010",
            title="日志分析摘要",
            severity=Severity.INFO,
            category="log",
            message=f"{path.name}：共 {total} 行，识别为访问日志 {parsed} 行，独立来源 IP {len(ips)} 个。",
            remediation="",
            path=str(path),
        )
    )

    return AuditReport(
        target=str(path),
        findings=findings,
        scanned_files=1,
        checks_run=["logscan"],
        duration_ms=0,
    )


def analyze_path(path: Path) -> AuditReport:
    path = path.resolve()
    if path.is_file():
        return analyze_file(path)
    merged: list[Finding] = []
    files = sorted(p for p in path.rglob("*") if p.is_file() and p.stat().st_size <= 50_000_000 and p.suffix.lower() in (".log", ".txt", ".out"))
    for file in files:
        merged.extend(analyze_file(file).findings)
    return AuditReport(target=str(path), findings=merged, scanned_files=len(files), checks_run=["logscan"], duration_ms=0)
