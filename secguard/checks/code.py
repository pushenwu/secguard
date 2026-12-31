"""危险代码用法扫描（按语言扩展名过滤，基于行内正则）。"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..core import AuditContext
from ..models import Finding, Severity

PY = frozenset({"py", "pyi"})
JS = frozenset({"js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"})
JAVA = frozenset({"java", "kt", "kts"})
PHP = frozenset({"php"})
RUBY = frozenset({"rb"})
GO = frozenset({"go"})
C = frozenset({"c", "cc", "cpp", "cxx", "h", "hpp"})
SHELL = frozenset({"sh", "bash", "zsh", "ps1", "bat", "cmd"})
YAML = frozenset({"yml", "yaml"})
CONF = frozenset({"ini", "cfg", "conf", "properties", "toml"})


@dataclass(frozen=True)
class CodeRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str
    extensions: frozenset[str] | None = None  # None 表示所有文本文件


CODE_RULES: list[CodeRule] = [
    # ---------- 通用 / 动态执行 ----------
    CodeRule(
        "SG-CODE-001",
        "动态代码执行（eval/exec）",
        Severity.HIGH,
        re.compile(r"\beval\s*\("),
        "避免对不可信输入使用 eval；改用 json.loads、ast.literal_eval 或显式分发。",
        PY | JS,
    ),
    CodeRule(
        "SG-CODE-002",
        "Python exec 执行字符串代码",
        Severity.HIGH,
        re.compile(r"(?<![\w.])exec\s*\("),
        "移除动态拼接执行逻辑，改为静态调用或受控的插件接口。",
        PY,
    ),
    CodeRule(
        "SG-CODE-003",
        "不安全的反序列化（pickle）",
        Severity.HIGH,
        re.compile(r"\bpickle\.(?:loads?|Unpickler)\s*\("),
        "不要反序列化不可信数据；改用 JSON 或带签名校验的格式。",
        PY,
    ),
    CodeRule(
        "SG-CODE-004",
        "yaml.load 未指定 SafeLoader",
        Severity.HIGH,
        re.compile(r"\byaml\.load\s*\((?![^)\n]*(?:SafeLoader|safe_load))"),
        "改用 yaml.safe_load，或显式传入 Loader=yaml.SafeLoader。",
        PY,
    ),
    CodeRule(
        "SG-CODE-005",
        "subprocess 使用 shell=True",
        Severity.MEDIUM,
        re.compile(r"\bsubprocess\.\w+\s*\([^)\n]*\bshell\s*=\s*True"),
        "去掉 shell=True，以参数列表传入命令，避免命令注入。",
        PY,
    ),
    CodeRule(
        "SG-CODE-006",
        "os.system / os.popen 执行命令",
        Severity.MEDIUM,
        re.compile(r"\bos\.(?:system|popen)\s*\("),
        "改用 subprocess.run([...], shell=False) 并校验参数。",
        PY,
    ),
    CodeRule(
        "SG-CODE-007",
        "使用弱哈希算法（MD5/SHA1）",
        Severity.LOW,
        re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
        "口令存储使用 bcrypt/argon2/PBKDF2；完整性校验使用 SHA-256 及以上。",
        PY,
    ),
    CodeRule(
        "SG-CODE-008",
        "禁用 TLS 证书校验",
        Severity.HIGH,
        re.compile(r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\burllib3\.disable_warnings\b"),
        "恢复证书校验；如需内网自签证书，请通过 CA 配置而不是关闭校验。",
        PY,
    ),
    CodeRule(
        "SG-CODE-009",
        "Web 框架调试模式开启",
        Severity.MEDIUM,
        re.compile(r"\.run\s*\([^)\n]*\bdebug\s*=\s*True"),
        "生产环境关闭 debug，改为通过环境变量控制。",
        PY,
    ),
    CodeRule(
        "SG-CODE-010",
        "Flask 关闭 CSRF 或使用宽泛 CORS",
        Severity.MEDIUM,
        re.compile(r"@csrf\.exempt\b|CORS\s*\([^)\n]*origins\s*=\s*[\"']\*"),
        "限制跨域来源白名单，并避免对写接口豁免 CSRF 校验。",
        PY,
    ),
    # ---------- JavaScript / TypeScript ----------
    CodeRule(
        "SG-CODE-011",
        "new Function 动态构造代码",
        Severity.HIGH,
        re.compile(r"\bnew\s+Function\s*\("),
        "避免在运行时拼接并执行代码。",
        JS,
    ),
    CodeRule(
        "SG-CODE-012",
        "child_process 执行外部命令",
        Severity.MEDIUM,
        re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\(|require\([\"']child_process[\"']\)"),
        "改用 execFile/spawn 并传入参数数组，严禁拼接用户输入。",
        JS,
    ),
    CodeRule(
        "SG-CODE-013",
        "innerHTML / dangerouslySetInnerHTML 注入点",
        Severity.MEDIUM,
        re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|\bdocument\.write\s*\(|\.outerHTML\s*="),
        "使用 textContent 或经过 DOMPurify 等库消毒后的内容。",
        JS,
    ),
    CodeRule(
        "SG-CODE-014",
        "Node 关闭 TLS 证书校验",
        Severity.HIGH,
        re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0"),
        "移除 rejectUnauthorized:false，改用正确的 CA 证书。",
        JS,
    ),
    CodeRule(
        "SG-CODE-015",
        "前端代码写入硬编码 http 接口地址",
        Severity.LOW,
        re.compile(r"[\"']https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^\"'\s]+[\"']\s*[,;)]?\s*$"),
        "确认使用 HTTPS；API 基址建议走环境变量配置。",
        JS,
    ),
    # ---------- SQL 注入 ----------
    CodeRule(
        "SG-CODE-020",
        "SQL 语句通过字符串拼接/格式化构造",
        Severity.HIGH,
        re.compile(
            r"(?i)(?:"
            r"\bf[\"'][^\"'\n]*\b(?:select|insert\s+into|update|delete\s+from)\b[^\"'\n]*\{"
            r"|[\"'][^\"'\n]*\b(?:select|insert\s+into|update|delete\s+from)\b[^\"'\n]*[\"']\s*(?:\+|%|\.format\s*\()"
            r"|`[^`\n]*\b(?:select|insert\s+into|update|delete\s+from)\b[^`\n]*\$\{"
            r")"
        ),
        "改用参数化查询（占位符 + 绑定参数），不要拼接 SQL 字符串。",
        PY | JS | JAVA | PHP | GO | RUBY,
    ),
    # ---------- 其他语言 ----------
    CodeRule(
        "SG-CODE-021",
        "Java/PHP 不安全反序列化或命令执行",
        Severity.HIGH,
        re.compile(r"\bObjectInputStream\b|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\b|\beval\s*\(|\bsystem\s*\("),
        "避免执行不可信输入；使用白名单反序列化或固定命令参数。",
        JAVA | PHP,
    ),
    CodeRule(
        "SG-CODE-022",
        "硬编码关闭 HTTPS 校验或使用 http:// 明文地址",
        Severity.MEDIUM,
        re.compile(r"(?i)\bhostnameVerifier\s*\(.*true|\bTrustAllCerts\b|NoopHostnameVerifier|\bdisable_ssl\b"),
        "启用标准主机名校验与证书链校验。",
        JAVA,
    ),
    CodeRule(
        "SG-CODE-023",
        "C 语言危险函数（缓冲区溢出风险）",
        Severity.MEDIUM,
        re.compile(r"\b(?:strcpy|strcat|sprintf|gets|vsprintf)\s*\("),
        "改用 strncpy_s/snprintf 等带长度限制的安全函数。",
        C,
    ),
    CodeRule(
        "SG-CODE-024",
        "通过管道直接执行远程脚本（curl|wget … | sh）",
        Severity.LOW,
        re.compile(r"curl[^\n|]*\|\s*(?:ba)?sh\b|wget[^\n|]*\|\s*(?:ba)?sh\b"),
        "下载脚本先保存、校验哈希后再执行。",
        SHELL,
    ),
    CodeRule(
        "SG-CODE-025",
        "配置文件开启调试 / 关闭认证",
        Severity.MEDIUM,
        re.compile(r"(?i)^\s*debug\s*[:=]\s*true\b|^\s*(?:auth(?:_enabled)?|enable[_-]?auth|authentication)\s*[:=]\s*false\b"),
        "生产配置中关闭 debug，并保持认证开启。",
        YAML | CONF,
    ),
]

_SUMMARIZE_LIMIT = 160


def _should_scan(source, rule: CodeRule) -> bool:
    return rule.extensions is None or source.ext in rule.extensions


def run(ctx: AuditContext) -> list[Finding]:
    findings: list[Finding] = []
    for source in ctx.files:
        relevant = [r for r in CODE_RULES if _should_scan(source, r)]
        if not relevant:
            continue
        for lineno, line in enumerate(source.lines(), start=1):
            stripped = line.strip()
            if not stripped or len(stripped) > 4000:
                continue
            for rule in relevant:
                match = rule.pattern.search(line)
                if not match:
                    continue
                evidence = line.strip()
                if len(evidence) > _SUMMARIZE_LIMIT:
                    evidence = evidence[: _SUMMARIZE_LIMIT - 1] + "…"
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category="code",
                        message=f"{source.rel} 第 {lineno} 行：{rule.title}。",
                        remediation=rule.remediation,
                        path=source.rel,
                        line=lineno,
                        evidence=evidence,
                    )
                )
    return findings
