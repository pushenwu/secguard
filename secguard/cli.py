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
    audit.add_argument("--format", choices=["markdown", "json"], default="markdown", help="报告格式（默认 markdown）")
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
    audit.add_argument("--url", help="检查 HTTPS 站点的证书、协议版本与到期时间")
    audit.add_argument("--quiet", action="store_true", help="仅输出文本结论，不打印完整报告（配合 -o 使用）")

    rules = sub.add_parser("rules", help="列出全部检查模块与规则")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def collect_rules() -> list[dict]:
    from .checks import code, config, deps, network, posture, secrets

    items: list[dict] = []
    for rule in secrets.SECRET_RULES:
        items.append({"rule_id": rule.rule_id, "module": "secrets", "title": rule.title, "severity": rule.severity.value})
    for rule in code.CODE_RULES:
        items.append({"rule_id": rule.rule_id, "module": "code", "title": rule.title, "severity": rule.severity.value})
    for port in network.PORT_RISKS.values():
        items.append(
            {"rule_id": f"SG-NET-001/{port.port}", "module": "network", "title": f"开放端口 {port.port}（{port.service}）", "severity": port.severity.value}
        )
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
    parser.print_help()
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
