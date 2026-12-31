from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .checks import CHECK_MODULES
from .core import run_audit
from .models import SEVERITY_LABELS, Severity
from .report import render

EXIT_OK = 0
EXIT_FINDINGS = 2
EXIT_USAGE = 1

_FAIL_ON_CHOICES = ["critical", "high", "medium", "low", "none"]
_SKIP_CHOICES = sorted(CHECK_MODULES)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secguard",
        description="secguard - 自动化网络安全审查工具：扫描源码、依赖、部署配置、本机防护与网络暴露面。",
    )
    parser.add_argument("--version", action="version", version=f"secguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit", help="对项目目录执行安全审查")
    audit.add_argument("path", nargs="?", default=".", help="待审查的项目目录（默认当前目录）")
    audit.add_argument("--format", choices=["markdown", "json", "html"], default="markdown", help="报告格式（默认 markdown）")
    audit.add_argument("-o", "--output", help="把报告写入指定文件（默认输出到标准输出）")
    audit.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default="high",
        help="达到该级别即返回非零退出码（默认 high，用于 CI 门禁；none 表示不拦截）",
    )
    audit.add_argument(
        "--skip",
        default="",
        help=f"跳过指定检查模块，逗号分隔，可选：{', '.join(_SKIP_CHOICES)}",
    )
    audit.add_argument("--online", action="store_true", help="联网查询 OSV 依赖漏洞数据库")
    audit.add_argument("--system", action="store_true", help="检查本机安全防护状态（防火墙/杀毒/SMBv1/UAC 等）")
    audit.add_argument("--host", help="扫描目标主机的开放端口（只应对你拥有或已获授权的目标使用）")
    audit.add_argument("--ports", help="与 --host 搭配，逗号分隔的端口列表（默认内置常见端口）")
    audit.add_argument("--url", help="检查 HTTPS 站点的证书、协议版本与到期时间，并做 Web 安全基线检查")
    audit.add_argument("--pentest", action="store_true", help="启用渗透验证探针（SQLi/XSS/路径穿越/命令注入/开放重定向/未授权服务），必须同时传 --authorized")
    audit.add_argument("--authorized", action="store_true", help="确认你拥有目标系统的测试授权")
    audit.add_argument("--param", help="与 --pentest 搭配，URL 中没有查询参数时用逗号指定要测试的参数名，如 id,page")
    audit.add_argument("--insecure", action="store_true", help="访问自签名/无效 HTTPS 证书的目标时跳过证书校验")
    audit.add_argument("--quiet", action="store_true", help="仅输出文本结论，不打印完整报告（配合 -o 使用）")

    rules = sub.add_parser("rules", help="列出全部检查模块与规则")
    rules.add_argument("--format", choices=["text", "json"], default="text")

    logs = sub.add_parser("logs", help="从访问日志中识别攻击与扫描行为")
    logs.add_argument("path", help="日志文件或包含日志的目录")
    logs.add_argument("--format", choices=["markdown", "json"], default="markdown", help="报告格式（默认 markdown）")
    logs.add_argument("-o", "--output", help="把报告写入指定文件")
    logs.add_argument("--fail-on", choices=_FAIL_ON_CHOICES, default="none", help="达到该级别返回非零退出码（默认 none）")
    logs.add_argument("--quiet", action="store_true", help="仅输出文本结论")
    return parser


def collect_rules() -> list[dict]:
    from .checks import code, config, iac, network, pentest, protection, secrets, services, websec

    items: list[dict] = []
    for rule in secrets.SECRET_RULES:
        items.append({"rule_id": rule.rule_id, "module": "secrets", "title": rule.title, "severity": rule.severity.value})
    for rule in code.CODE_RULES:
        items.append({"rule_id": rule.rule_id, "module": "code", "title": rule.title, "severity": rule.severity.value})
    for port in network.PORT_RISKS.values():
        items.append(
            {"rule_id": f"SG-NET-001/{port.port}", "module": "network", "title": f"开放端口 {port.port}（{port.service}）", "severity": port.severity.value}
        )
    for item in websec.SENSITIVE_PATHS:
        items.append(
            {"rule_id": "SG-WEB-006", "module": "websec", "title": f"敏感路径暴露：{item.path}（{item.title}）", "severity": item.severity.value}
        )
    for rule_id, module, title, severity, remediation in (
        ("SG-WEB-001", "websec", "缺少 Web 安全响应头", "medium", ""),
        ("SG-WEB-002", "websec", "响应头泄露服务器与框架版本", "low", ""),
        ("SG-WEB-003", "websec", "Cookie 属性不完整", "medium", ""),
        ("SG-WEB-004", "websec", "CORS 配置允许任意来源读取", "high", ""),
        ("SG-WEB-005", "websec", "HTTP 未强制跳转到 HTTPS", "medium", ""),
        ("SG-WEB-007", "websec", "Web 目录允许列举", "medium", ""),
        ("SG-WEB-008", "websec", "服务端启用了不推荐的 HTTP 方法", "medium", ""),
        ("SG-PENTEST-001", "pentest", "疑似 SQL 注入（报错型）", "critical", ""),
        ("SG-PENTEST-002", "pentest", "疑似反射型 XSS", "high", ""),
        ("SG-PENTEST-003", "pentest", "疑似路径穿越/任意文件读取", "high", ""),
        ("SG-PENTEST-004", "pentest", "疑似命令注入", "critical", ""),
        ("SG-PENTEST-005", "pentest", "开放重定向", "medium", ""),
        ("SG-PENTEST-006", "pentest", "参数注入探测未发现明显问题（提示）", "info", ""),
        ("SG-PENTEST-007", "pentest", "疑似 SSRF 服务端请求伪造", "high", ""),
        ("SG-PENTEST-008", "pentest", "疑似 XXE 外部实体注入", "high", ""),
        ("SG-PENTEST-009", "pentest", "疑似服务端模板注入 SSTI", "high", ""),
        ("SG-PENTEST-010", "pentest", "CRLF 注入 / HTTP 响应头注入", "medium", ""),
        ("SG-IAC-001", "iac", "Kubernetes 容器以 privileged 特权模式运行", "high", ""),
        ("SG-IAC-002", "iac", "Kubernetes 容器使用宿主机网络（hostNetwork）", "medium", ""),
        ("SG-IAC-003", "iac", "Kubernetes 容器使用宿主机 PID（hostPID）", "medium", ""),
        ("SG-IAC-004", "iac", "Kubernetes 挂载宿主机路径（hostPath）", "medium", ""),
        ("SG-IAC-005", "iac", "Kubernetes 容器以 root 用户运行（runAsUser: 0）", "medium", ""),
        ("SG-IAC-006", "iac", "Kubernetes 容器允许权限提升", "medium", ""),
        ("SG-IAC-007", "iac", "Kubernetes 自动挂载服务账户令牌", "low", ""),
        ("SG-IAC-008", "iac", "Kubernetes 容器授予了 ALL 能力", "high", ""),
        ("SG-IAC-009", "iac", "Kubernetes 镜像使用 :latest 标签", "low", ""),
        ("SG-IAC-010", "iac", "Kubernetes 容器可写根文件系统", "low", ""),
        ("SG-IAC-011", "iac", "Kubernetes RBAC 使用通配权限（*）", "high", ""),
        ("SG-IAC-020", "iac", "Terraform 资源允许公网访问（0.0.0.0/0）", "medium", ""),
        ("SG-IAC-021", "iac", "Terraform 数据库实例可被公网访问", "high", ""),
        ("SG-IAC-022", "iac", "Terraform 存储桶 ACL 为公网可读", "high", ""),
        ("SG-IAC-023", "iac", "Terraform 资源未开启加密", "medium", ""),
        ("SG-IAC-024", "iac", "Terraform 资源忽略 TLS 校验", "medium", ""),
        ("SG-IAC-025", "iac", "Terraform 资源使用通配权限（*）", "high", ""),
        ("SG-IAC-026", "iac", "Terraform 管理端口对公网开放", "high", ""),
        ("SG-IAC-030", "iac", "Nginx 开启目录列举", "medium", ""),
        ("SG-IAC-031", "iac", "Nginx 启用过期 TLS 协议", "high", ""),
        ("SG-IAC-032", "iac", "Nginx 暴露服务器版本", "low", ""),
        ("SG-IAC-033", "iac", "Nginx 后端使用明文 http 代理", "low", ""),
        ("SG-IAC-034", "iac", "Nginx 使用 if 条件做访问控制", "low", ""),
        ("SG-PROT-001", "protection", "检测到 Web 防护 / CDN 层", "info", ""),
        ("SG-PROT-002", "protection", "未识别到 WAF / CDN 防护指纹", "low", ""),
        ("SG-PROT-003", "protection", "WAF 能拦截常见注入探测", "info", ""),
        ("SG-PROT-004", "protection", "未观察到 WAF 对注入特征串的拦截", "low", ""),
        ("SG-PROT-005", "protection", "检测到速率限制", "info", ""),
        ("SG-PROT-006", "protection", "未观察到速率限制", "low", ""),
        ("SG-LOG-001", "logscan", "疑似 SQL 注入请求", "high", ""),
        ("SG-LOG-002", "logscan", "疑似 XSS 攻击请求", "high", ""),
        ("SG-LOG-003", "logscan", "疑似路径穿越/文件读取请求", "high", ""),
        ("SG-LOG-004", "logscan", "疑似命令注入请求", "high", ""),
        ("SG-LOG-005", "logscan", "敏感路径探测", "medium", ""),
        ("SG-LOG-006", "logscan", "扫描器/自动化工具特征", "medium", ""),
        ("SG-LOG-007", "logscan", "疑似 Webshell / 代码执行特征", "high", ""),
        ("SG-LOG-008", "logscan", "疑似暴力破解（大量 401/403）", "high", ""),
        ("SG-LOG-009", "logscan", "疑似目录/路径扫描（大量 404）", "medium", ""),
        ("SG-LOG-010", "logscan", "日志分析摘要", "info", ""),
        ("SG-SVC-001", "services", "Redis 未授权访问", "high", ""),
        ("SG-SVC-002", "services", "Memcached 未授权访问", "medium", ""),
        ("SG-SVC-003", "services", "FTP 允许匿名登录", "high", ""),
        ("SG-SVC-004", "services", "Elasticsearch 未授权访问", "high", ""),
        ("SG-SVC-005", "services", "Docker Remote API 未授权访问", "critical", ""),
        ("SG-SVC-006", "services", "etcd 未授权访问", "high", ""),
        ("SG-SVC-007", "services", "Consul 未授权访问", "high", ""),
    ):
        items.append({"rule_id": rule_id, "module": module, "title": title, "severity": severity})
    builtin = [
        ("SG-DEP-001", "deps", "依赖命中 OSV 已知漏洞（--online）", "high"),
        ("SG-DEP-002", "deps", "OSV 查询失败（提示）", "info"),
        ("SG-DEP-003", "deps", "依赖未锁定版本", "low"),
        ("SG-CFG-001", "config", "环境变量文件未加入 .gitignore", "medium"),
        ("SG-CFG-002", "config", "项目缺少 .gitignore", "low"),
        ("SG-CFG-003", "config", ".gitignore 未排除私钥文件", "low"),
        ("SG-CFG-004", "config", "项目内包含密钥/证书文件", "medium"),
        ("SG-CFG-010", "config", "Dockerfile 以 root 用户运行容器", "low"),
        ("SG-CFG-011", "config", "基础镜像使用 :latest 标签", "low"),
        ("SG-CFG-012", "config", "Dockerfile 未声明运行用户", "low"),
        ("SG-CFG-013", "config", "Dockerfile 通过管道直接执行远程脚本", "medium"),
        ("SG-CFG-014", "config", "容器以 privileged 特权模式运行", "high"),
        ("SG-CFG-015", "config", "容器挂载 Docker 守护进程套接字", "medium"),
        ("SG-HOST-001", "posture", "Windows 防火墙配置未启用", "high"),
        ("SG-HOST-002", "posture", "Microsoft Defender 实时防护未启用", "high"),
        ("SG-HOST-003", "posture", "SMBv1 协议仍处于启用状态", "medium"),
        ("SG-HOST-004", "posture", "用户账户控制（UAC）已关闭", "high"),
        ("SG-HOST-010", "posture", "未检测到启用的主机防火墙（Linux）", "medium"),
        ("SG-HOST-011", "posture", "SSH 允许 root 直接登录（Linux）", "medium"),
        ("SG-HOST-012", "posture", "SSH 允许口令登录（Linux）", "low"),
        ("SG-NET-010", "network", "目标地址未使用 HTTPS", "medium"),
        ("SG-NET-011", "network", "TLS 证书校验失败", "high"),
        ("SG-NET-012", "network", "TLS 连接失败（提示）", "info"),
        ("SG-NET-013", "network", "服务端只协商到过期的 TLS 协议版本", "high"),
        ("SG-NET-014", "network", "TLS 证书已过期", "high"),
        ("SG-NET-015", "network", "TLS 证书即将过期", "medium"),
        ("SG-NET-016", "network", "HTTPS 配置检查通过（提示）", "info"),
    ]
    for rule_id, module, title, severity in builtin:
        items.append({"rule_id": rule_id, "module": module, "title": title, "severity": severity})
    return items


def _cmd_logs(args) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"错误：路径不存在：{root}", file=sys.stderr)
        return EXIT_USAGE
    from .logscan import analyze_path

    report = analyze_path(root)
    content = render(report, args.format)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content + "\n", encoding="utf-8")
    if args.quiet:
        counts = report.counts
        summary = " / ".join(f"{SEVERITY_LABELS[s]} {counts[s.value]}" for s in Severity)
        print(f"日志分析发现：{summary}" + (f"，报告已写入 {args.output}" if args.output else ""))
    else:
        print(content)
    if args.fail_on == "none":
        return EXIT_OK
    threshold = Severity.parse(args.fail_on)
    top = report.max_severity()
    if top is not None and top.rank >= threshold.rank:
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_rules(args) -> int:
    items = collect_rules()
    if args.format == "json":
        import json

        print(json.dumps(items, ensure_ascii=False, indent=2))
        return EXIT_OK
    for item in items:
        label = SEVERITY_LABELS[Severity.parse(item["severity"])]
        print(f"{item['rule_id']:<22} [{label}] {item['title']}  ({item['module']})")
    return EXIT_OK


def _cmd_audit(args) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"错误：路径不存在：{root}", file=sys.stderr)
        return EXIT_USAGE
    if not root.is_dir():
        print(f"错误：{root} 不是目录", file=sys.stderr)
        return EXIT_USAGE

    if args.pentest and not args.authorized:
        print(
            "错误：--pentest 会向目标发送主动探测载荷。请确认你拥有该目标的测试授权，并同时传入 --authorized。",
            file=sys.stderr,
        )
        return EXIT_USAGE

    skip = {item.strip() for item in args.skip.split(",") if item.strip()}
    unknown = skip - set(CHECK_MODULES)
    if unknown:
        print(f"错误：未知的检查模块：{', '.join(sorted(unknown))}", file=sys.stderr)
        return EXIT_USAGE

    options = {
        "online": args.online,
        "system": args.system,
        "host": args.host,
        "ports": args.ports,
        "url": args.url,
        "pentest": args.pentest,
        "authorized": args.authorized,
        "param": args.param,
        "insecure": args.insecure,
        "target_label": str(root.resolve()),
    }
    report = run_audit(root, options=options, skip=skip)
    content = render(report, args.format)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content + "\n", encoding="utf-8")

    if not args.quiet:
        print(content)
    else:
        counts = report.counts
        summary = " / ".join(f"{SEVERITY_LABELS[s]} {counts[s.value]}" for s in Severity)
        print(f"评分 {report.score}/100，发现：{summary}" + (f"，报告已写入 {args.output}" if args.output else ""))

    if args.fail_on == "none":
        return EXIT_OK
    threshold = Severity.parse(args.fail_on)
    top = report.max_severity()
    if top is not None and top.rank >= threshold.rank:
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "logs":
        return _cmd_logs(args)
    parser.print_help()
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
