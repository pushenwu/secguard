"""基础设施即代码（IaC）与服务器配置的安全识别。

识别的文件类型：
- Kubernetes YAML（含 apiVersion + kind）
- Nginx 配置（文件名含 nginx 的 .conf，或包含 server { / proxy_pass 的 .conf）
- Terraform（*.tf）
"""

from __future__ import annotations

import re

from ..core import AuditContext
from ..models import Finding, Severity

K8S_LINE_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    ("SG-IAC-001", "Kubernetes 容器以 privileged 特权模式运行", Severity.HIGH,
     re.compile(r"^\s*-?\s*privileged\s*:\s*true\b"), "移除 privileged，按需通过 capabilities 授予最小能力。"),
    ("SG-IAC-002", "Kubernetes 容器使用宿主机网络（hostNetwork）", Severity.MEDIUM,
     re.compile(r"^\s*-?\s*hostNetwork\s*:\s*true\b"), "关闭 hostNetwork，改用 Service/Ingress 暴露。"),
    ("SG-IAC-003", "Kubernetes 容器使用宿主机 PID（hostPID）", Severity.MEDIUM,
     re.compile(r"^\s*-?\s*hostPID\s*:\s*true\b"), "关闭 hostPID，避免容器内可见进程。"),
    ("SG-IAC-004", "Kubernetes 挂载宿主机路径（hostPath）", Severity.MEDIUM,
     re.compile(r"^\s*-?\s*hostPath\s*:"), "避免 hostPath 挂载；确需挂载时限定只读路径并做白名单。"),
    ("SG-IAC-005", "Kubernetes 容器以 root 用户运行（runAsUser: 0）", Severity.MEDIUM,
     re.compile(r"^\s*-?\s*runAsUser\s*:\s*0\b"), "设置非 root 的 runAsUser 与 runAsNonRoot: true。"),
    ("SG-IAC-006", "Kubernetes 容器允许权限提升（allowPrivilegeEscalation: true）", Severity.MEDIUM,
     re.compile(r"^\s*-?\s*allowPrivilegeEscalation\s*:\s*true\b"), "设置 allowPrivilegeEscalation: false。"),
    ("SG-IAC-007", "Kubernetes 自动挂载服务账户令牌", Severity.LOW,
     re.compile(r"^\s*-?\s*automountServiceAccountToken\s*:\s*true\b"), "默认关闭自动挂载，仅在需要时显式开启。"),
    ("SG-IAC-008", "Kubernetes 容器授予了 ALL 能力", Severity.HIGH,
     re.compile(r"^\s*-\s*[\"']?ALL[\"']?\s*$"), "收敛 capabilities，只保留必需的单项能力。"),
    ("SG-IAC-009", "Kubernetes 镜像使用 :latest 标签", Severity.LOW,
     re.compile(r"^\s*-?\s*image\s*:\s*\S+:latest\s*$"), "固定镜像 tag 或 digest，避免不可控更新。"),
    ("SG-IAC-010", "Kubernetes 容器可写根文件系统", Severity.LOW,
     re.compile(r"^\s*-?\s*readOnlyRootFilesystem\s*:\s*false\b"), "建议设置 readOnlyRootFilesystem: true。"),
]

RBAC_WILDCARD = re.compile(r"(?m)^\s*(?:resources|verbs)\s*:\s*\[?\s*[\"']\*[\"']")

TERRAFORM_LINE_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    ("SG-IAC-020", "Terraform 资源允许公网访问（0.0.0.0/0）", Severity.MEDIUM,
     re.compile(r"^\s*(?:cidr_blocks|ipv6_cidr_blocks)\s*=.*0\.0\.0\.0/0"), "把安全组/防火墙入站来源收敛到具体网段。"),
    ("SG-IAC-021", "Terraform 数据库实例可被公网访问（publicly_accessible = true）", Severity.HIGH,
     re.compile(r"^\s*publicly_accessible\s*=\s*true\b"), "关闭 publicly_accessible，改为内网访问。"),
    ("SG-IAC-022", "Terraform 存储桶 ACL 为公网可读", Severity.HIGH,
     re.compile(r"^\s*acl\s*=\s*[\"']public-read"), "移除 public-read，使用桶策略按需授权。"),
    ("SG-IAC-023", "Terraform 存储/数据库未开启加密（encrypted = false）", Severity.MEDIUM,
     re.compile(r"^\s*\w*encrypted\s*=\s*false\b"), "开启静态加密（KMS 托管密钥）。"),
    ("SG-IAC-024", "Terraform 资源忽略 TLS 校验（insecure = true）", Severity.MEDIUM,
     re.compile(r"^\s*(?:insecure|skip_credentials_validation|insecure_skip_verify)\s*=\s*true\b"), "开启证书校验。"),
    ("SG-IAC-025", "Terraform 资源使用通配权限（*）", Severity.HIGH,
     re.compile(r"^\s*actions\s*=\s*\[\s*[\"']\*[\"']\s*\]"), "把 IAM 权限收敛到最小集合。"),
]

MANAGEMENT_PORTS_RE = re.compile(r"from_port\s*=\s*(22|3389|3306|5432|6379|9200|27017|1433|2375)\b")

NGINX_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    ("SG-IAC-030", "Nginx 开启了目录列举（autoindex on）", Severity.MEDIUM,
     re.compile(r"(?i)autoindex\s+on\s*;"), "改为 autoindex off。"),
    ("SG-IAC-031", "Nginx 启用了过期的 TLS 协议", Severity.HIGH,
     re.compile(r"(?i)ssl_protocols\s+[^;]*(?:SSLv3|TLSv1(?:\s|;)|TLSv1\.1)"), "仅保留 TLSv1.2 / TLSv1.3。"),
    ("SG-IAC-032", "Nginx 暴露服务器版本（server_tokens on）", Severity.LOW,
     re.compile(r"(?i)server_tokens\s+on\s*;"), "设置 server_tokens off;。"),
    ("SG-IAC-033", "Nginx 后端使用明文 http:// 代理", Severity.LOW,
     re.compile(r"(?i)proxy_pass\s+http://"), "后端如在同一主机建议走内网或 unix socket，跨主机请用 HTTPS。"),
    ("SG-IAC-034", "Nginx 使用 if 条件做访问控制", Severity.LOW,
     re.compile(r"(?i)if\s*\([^)]*\)\s*\{\s*return\s+403"), "访问控制建议使用 allow/deny 或 map，避免 if 陷阱。"),
]


def _is_k8s(text: str) -> bool:
    return "apiVersion:" in text and "kind:" in text


def _is_nginx(source) -> bool:
    name = source.name.lower()
    if "nginx" in name and source.ext == "conf":
        return True
    if source.ext == "conf" and ("server {" in source.text or "proxy_pass" in source.text or "listen " in source.text):
        return True
    return False


def _scan_rules(source, rules, findings: list[Finding], category_title: str) -> None:
    for lineno, line in enumerate(source.lines(), start=1):
        for rule_id, title, severity, pattern, remediation in rules:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        category="iac",
                        message=f"{source.rel} 第 {lineno} 行：{title}（{category_title}）。",
                        remediation=remediation,
                        path=source.rel,
                        line=lineno,
                        evidence=line.strip()[:160],
                    )
                )


def run(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []
    for source in ctx.files:
        text = source.text
        if source.ext in ("yaml", "yml") and _is_k8s(text):
            _scan_rules(source, K8S_LINE_RULES, findings, "Kubernetes 配置")
            for match in RBAC_WILDCARD.finditer(text):
                lineno = text.count("\n", 0, match.start()) + 1
                findings.append(
                    Finding(
                        rule_id="SG-IAC-011",
                        title="Kubernetes RBAC 使用通配权限（*）",
                        severity=Severity.HIGH,
                        category="iac",
                        message=f"{source.rel} 第 {lineno} 行：RBAC 规则对资源或动词使用了通配符 *。",
                        remediation="按最小权限列出具体 resources 与 verbs，避免 *。",
                        path=source.rel,
                        line=lineno,
                        evidence=match.group(0).strip()[:120],
                    )
                )
        elif source.ext == "tf":
            _scan_rules(source, TERRAFORM_LINE_RULES, findings, "Terraform 配置")
            lines = source.lines()
            for lineno, line in enumerate(lines, start=1):
                if "0.0.0.0/0" in line:
                    window = "\n".join(lines[max(0, lineno - 8):lineno])
                    port_match = MANAGEMENT_PORTS_RE.search(window)
                    if port_match:
                        findings.append(
                            Finding(
                                rule_id="SG-IAC-026",
                                title=f"Terraform 管理端口 {port_match.group(1)} 对公网开放",
                                severity=Severity.HIGH,
                                category="iac",
                                message=f"{source.rel} 第 {lineno} 行：入站规则对 0.0.0.0/0 开放了敏感端口 {port_match.group(1)}。",
                                remediation="把来源限制为管理网段/VPN 地址，或改为堡垒机访问。",
                                path=source.rel,
                                line=lineno,
                                evidence=line.strip()[:160],
                            )
                        )
        elif _is_nginx(source):
            _scan_rules(source, NGINX_RULES, findings, "Nginx 配置")

    return findings
