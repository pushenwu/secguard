"""项目部署与配置卫生检查（密钥文件、.env、Docker 等）。"""

from __future__ import annotations

import fnmatch
import re

from ..core import AuditContext
from ..models import Finding, Severity

SENSITIVE_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk"}
SENSITIVE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".htpasswd", ".netrc", ".npmrc", ".pypirc"}
GITIGNORE_SENSITIVE = (
    r"(?:^|\n)\s*\.env(?:\.\*)?\s*(?:\n|$)",
    r"(?:^|\n)\s*\*\.pem\s*(?:\n|$)",
    r"(?:^|\n)\s*\*\.key\s*(?:\n|$)",
)


def _gitignore_text(ctx: AuditContext) -> str | None:
    for source in ctx.files:
        if source.rel in (".gitignore",) or source.rel.endswith("/.gitignore"):
            return source.text
    path = ctx.root / ".gitignore"
    if path.is_file():
        return path.read_text(encoding="utf-8", errors="ignore")
    return None


def _covered(gitignore: str, name: str) -> bool:
    for line in gitignore.splitlines():
        pattern = line.strip()
        if not pattern or pattern.startswith("#") or pattern.startswith("!"):
            continue
        pattern = pattern.lstrip("/").rstrip("/")
        if fnmatch.fnmatch(name, pattern):
            return True
    return False


def _check_env(ctx: AuditContext, gitignore) -> list[Finding]:
    findings: list[Finding] = []
    is_repo = (ctx.root / ".git").exists()
    for source in ctx.files:
        base = source.name
        if base == ".env" or (base.startswith(".env.") and base not in (".env.example", ".env.sample", ".env.template")):
            ignored = gitignore is not None and _covered(gitignore, base)
            if ignored:
                continue
            severity = Severity.MEDIUM if is_repo else Severity.LOW
            findings.append(
                Finding(
                    rule_id="SG-CFG-001",
                    title="环境变量文件未加入 .gitignore",
                    severity=severity,
                    category="config",
                    message=f"发现 {source.rel}，但 .gitignore 未排除它，容易被提交到版本库泄露凭据。",
                    remediation="把该文件加入 .gitignore，提供一份空模板（.env.example），并清理已提交的历史。",
                    path=source.rel,
                )
            )
    return findings


def _check_gitignore(ctx: AuditContext) -> list[Finding]:
    gitignore = _gitignore_text(ctx)
    if gitignore is None:
        if (ctx.root / ".git").exists():
            return [
                Finding(
                    rule_id="SG-CFG-002",
                    title="项目缺少 .gitignore",
                    severity=Severity.LOW,
                    category="config",
                    message="仓库根目录没有 .gitignore，密钥和本地配置可能被误提交。",
                    remediation="添加 .gitignore，至少排除 .env、*.pem、*.key、node_modules/、__pycache__/。",
                )
            ]
        return []
    missing = [pat for pat in ("*.pem", "*.key") if not _covered(gitignore, pat)]
    if missing:
        return [
            Finding(
                rule_id="SG-CFG-003",
                title=".gitignore 未排除私钥文件",
                severity=Severity.LOW,
                category="config",
                message=f".gitignore 中缺少对 {', '.join(missing)} 的排除规则。",
                remediation="在 .gitignore 中追加 *.pem、*.key、.env 等规则。",
                path=".gitignore",
            )
        ]
    return []


def _check_key_files(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []
    for source in ctx.files:
        if source.path.suffix.lower() in SENSITIVE_EXTENSIONS or source.name in SENSITIVE_NAMES:
            findings.append(
                Finding(
                    rule_id="SG-CFG-004",
                    title="项目内包含密钥/证书文件",
                    severity=Severity.MEDIUM,
                    category="config",
                    message=f"发现敏感文件 {source.rel}，可能包含可直接使用的私钥或凭据。",
                    remediation="移出代码库并轮换，使用密钥管理服务或部署期注入。",
                    path=source.rel,
                )
            )
    return findings


def _check_docker(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []
    for source in ctx.files:
        if source.name == "Dockerfile" or source.name.endswith(".dockerfile"):
            lines = source.lines()
            has_user = False
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                upper = stripped.upper()
                if upper.startswith("USER "):
                    has_user = True
                    user = stripped.split(None, 1)[1].strip()
                    if user.split(":")[0] in ("root", "0"):
                        findings.append(
                            Finding(
                                rule_id="SG-CFG-010",
                                title="Dockerfile 以 root 用户运行容器",
                                severity=Severity.LOW,
                                category="config",
                                message=f"{source.rel} 第 {lineno} 行将运行用户设置为 {user}。",
                                remediation="创建非特权用户并在 USER 指令中切换。",
                                path=source.rel,
                                line=lineno,
                            )
                        )
                if upper.startswith("FROM ") and stripped.endswith(":latest"):
                    findings.append(
                        Finding(
                            rule_id="SG-CFG-011",
                            title="基础镜像使用 :latest 标签",
                            severity=Severity.LOW,
                            category="config",
                            message=f"{source.rel} 第 {lineno} 行引用了未固定版本的基础镜像。",
                            remediation="固定到具体版本或 digest，保证构建可复现。",
                            path=source.rel,
                            line=lineno,
                            evidence=stripped[:120],
                        )
                    )
            if not has_user:
                findings.append(
                    Finding(
                        rule_id="SG-CFG-012",
                        title="Dockerfile 未声明运行用户",
                        severity=Severity.LOW,
                        category="config",
                        message=f"{source.rel} 没有 USER 指令，容器默认以 root 运行。",
                        remediation="添加 USER app 之类的非特权用户。",
                        path=source.rel,
                    )
                )
            for lineno, line in enumerate(lines, start=1):
                if re.search(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b", line):
                    findings.append(
                        Finding(
                            rule_id="SG-CFG-013",
                            title="Dockerfile 通过管道直接执行远程脚本",
                            severity=Severity.MEDIUM,
                            category="config",
                            message=f"{source.rel} 第 {lineno} 行从网络下载脚本直接执行，存在供应链风险。",
                            remediation="下载后校验哈希，或改用官方便携镜像/包管理器。",
                            path=source.rel,
                            line=lineno,
                        )
                    )
        if source.name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            for lineno, line in enumerate(source.lines(), start=1):
                if "privileged: true" in line or "privileged: True" in line:
                    findings.append(
                        Finding(
                            rule_id="SG-CFG-014",
                            title="容器以 privileged 特权模式运行",
                            severity=Severity.HIGH,
                            category="config",
                            message=f"{source.rel} 第 {lineno} 行启用了特权模式，容器可访问宿主机全部设备。",
                            remediation="移除 privileged，按需添加最小能力的 cap_add。",
                            path=source.rel,
                            line=lineno,
                        )
                    )
                if "docker.sock" in line:
                    findings.append(
                        Finding(
                            rule_id="SG-CFG-015",
                            title="容器挂载 Docker 守护进程套接字",
                            severity=Severity.MEDIUM,
                            category="config",
                            message=f"{source.rel} 第 {lineno} 行挂载 docker.sock，容器内等同于宿主机 root。",
                            remediation="改用受限的 API 代理或避免在业务容器中挂载。",
                            path=source.rel,
                            line=lineno,
                        )
                    )
    return findings


def run(ctx: AuditContext) -> list[Finding]:
    gitignore = _gitignore_text(ctx)
    findings: list[Finding] = []
    findings.extend(_check_env(ctx, gitignore))
    findings.extend(_check_gitignore(ctx))
    findings.extend(_check_key_files(ctx))
    findings.extend(_check_docker(ctx))
    return findings
