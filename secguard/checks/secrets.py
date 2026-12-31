"""硬编码凭据与密钥扫描。"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..core import AuditContext
from ..models import Finding, Severity


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str
    value_group: int = 0


SECRET_RULES: list[SecretRule] = [
    SecretRule(
        "SG-SECRET-001",
        "疑似 AWS 访问密钥",
        Severity.HIGH,
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "在 AWS IAM 中吊销该密钥并轮换，改用 IAM Role 或环境变量注入。",
    ),
    SecretRule(
        "SG-SECRET-002",
        "私钥材料出现在源码中",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
        "立即吊销/轮换该密钥对，并把它移出代码库（加入 .gitignore，清理历史提交记录）。",
    ),
    SecretRule(
        "SG-SECRET-003",
        "GitHub 访问令牌",
        Severity.CRITICAL,
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "在 GitHub 设置中撤销该令牌并重新签发最小权限的令牌。",
    ),
    SecretRule(
        "SG-SECRET-004",
        "Slack 令牌",
        Severity.HIGH,
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        "在 Slack 后台撤销并重新生成令牌，改为通过密钥管理服务注入。",
    ),
    SecretRule(
        "SG-SECRET-005",
        "硬编码凭据/密钥赋值",
        Severity.HIGH,
        re.compile(
            r"(?i)(?:^|[^A-Za-z0-9])(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|"
            r"access[_-]?key|auth[_-]?token|token)\s*[:=]\s*[\"']([^\"'\s]{6,})[\"']"
        ),
        "改为从环境变量或密钥管理服务读取，并轮换已经写入源码的凭据。",
        value_group=1,
    ),
    SecretRule(
        "SG-SECRET-006",
        "明文连接串包含密码",
        Severity.HIGH,
        re.compile(r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:@/]+:([^\s@/]{3,})@"),
        "把连接串改为从环境变量读取，并轮换已泄露的口令。",
        value_group=1,
    ),
]

_PLACEHOLDER = re.compile(
    r"(?i)^(?:<[^>]*>|\$\{[^}]*\}|%[^%]*%|x{3,}|\*{3,}|\.{3,}|-{3,}|change[_-]?me|example|sample|"
    r"dummy|placeholder|your[_-].*|todo|fixme|none|null|true|false|password|passwd|secret|token|"
    r"[a-z_]+_here)$"
)


def _looks_like_placeholder(value: str) -> bool:
    if _PLACEHOLDER.match(value.strip()):
        return True
    lowered = value.lower()
    return any(marker in lowered for marker in ("example", "changeme", "your_", "your-", "placeholder", "todo"))


def redact(value: str) -> str:
    """只保留极短前缀，避免把真实凭据写进报告。"""
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:3]}…({len(value)} 字符，已脱敏)"


def run(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []
    for source in ctx.files:
        for lineno, line in enumerate(source.lines(), start=1):
            for rule in SECRET_RULES:
                for match in rule.pattern.finditer(line):
                    value = match.group(rule.value_group) if rule.value_group else match.group(0)
                    if rule.value_group and _looks_like_placeholder(value):
                        continue
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            category="secrets",
                            message=f"在 {source.rel} 第 {lineno} 行发现{rule.title}。",
                            remediation=rule.remediation,
                            path=source.rel,
                            line=lineno,
                            evidence=f"匹配片段：{redact(value)}",
                        )
                    )
    return findings
