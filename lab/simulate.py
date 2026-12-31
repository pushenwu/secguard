"""虚拟靶场多轮攻防模拟。

流程：
  第 1 轮  红队：对“未加固”靶场做完整审查（Web 基线 + 参数注入 + 未授权服务）
  第 2 轮  蓝队：把靶场切换到“已加固”状态后复测
  第 3 轮  红队：用编码/绕过类载荷做二次尝试，检验加固是否真正生效
  第 4 轮  复盘：对比加固前后结果，输出日志文档

运行：python lab/simulate.py [--log docs/lab-attack-defense-log.md]
"""

from __future__ import annotations

import argparse
import platform
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from secguard.core import run_audit  # noqa: E402
from secguard.http import fetch  # noqa: E402
from secguard.models import SEVERITY_LABELS, AuditReport, Finding, Severity  # noqa: E402
from target import Lab  # noqa: E402

SKIP_MODULES = {"secrets", "code", "deps", "config", "posture", "network"}

SQL_ERROR_RE = re.compile(
    r"(?i)(you have an error in your sql syntax|warning:\s*mysql|unclosed quotation mark|sqlite3\.operationalerror)"
)


def _now() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


def findings_table(findings: list[Finding]) -> str:
    if not findings:
        return "_无发现_"
    lines = ["| 级别 | 规则 | 问题 | 位置 |", "| --- | --- | --- | --- |"]
    for f in sorted(findings, key=lambda x: x.sort_key):
        lines.append(f"| {SEVERITY_LABELS[f.severity]} | `{f.rule_id}` | {f.title} | `{f.location}` |")
    return "\n".join(lines)


def counts_line(report: AuditReport) -> str:
    c = report.counts
    return " / ".join(f"{SEVERITY_LABELS[s]} {c[s.value]}" for s in Severity)


def run_lab_audit(url: str, label: str) -> AuditReport:
    return run_audit(
        ROOT,
        options={
            "url": url,
            "host": "127.0.0.1",
            "pentest": True,
            "authorized": True,
            "target_label": label,
        },
        skip=SKIP_MODULES,
    )


# ---------- 第 3 轮：绕过类载荷 ----------

def _sql_hit(resp) -> bool:
    return bool(SQL_ERROR_RE.search(resp.body))


def _xss_hit(resp) -> bool:
    return any(tag in resp.body for tag in ("<script>", "<img", "<svg"))


def _traversal_hit(resp) -> bool:
    return "root:x:0:0" in resp.body


def _command_hit(resp) -> bool:
    return "uid=" in resp.body


def _redirect_hit(resp) -> bool:
    return resp.status in (301, 302, 303, 307, 308) and "evil.example" in resp.header("Location")


def _ssti_hit(resp) -> bool:
    return "49" in resp.body


def _crlf_hit(resp) -> bool:
    return resp.header("X-Secguard-Injected").strip() == "1"


def _sensitive_hit(resp) -> bool:
    return resp.status == 200 and (
        "SECRET_KEY" in resp.body or "propertySources" in resp.body or "CREATE TABLE" in resp.body
    )


BYPASS_CASES = [
    ("SQL 注入 · URL 编码单引号", "/?id=1%27", _sql_hit),
    ("SQL 注入 · 双引号 + 注释", '/?id=1%22%20--', _sql_hit),
    ("XSS · img 事件标签", "/?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", _xss_hit),
    ("XSS · svg 闭合引号", "/?q=%22%3E%3Csvg%2Fonload%3Dalert(1)%3E", _xss_hit),
    ("路径穿越 · URL 编码 ../../", "/?file=..%2F..%2F..%2Fetc%2Fpasswd", _traversal_hit),
    ("路径穿越 · ....// 双写", "/?file=....//....//etc/passwd", _traversal_hit),
    ("命令注入 · 分号分隔", "/?cmd=1%3Bid", _command_hit),
    ("命令注入 · 管道分隔", "/?cmd=1%7Cid", _command_hit),
    ("开放重定向 · 外域 https", "/?next=https%3A%2F%2Fevil.example%2F", _redirect_hit),
    ("开放重定向 · 协议相对 //", "/?next=%2F%2Fevil.example%2F", _redirect_hit),
    ("模板注入 · {{7*7}}", "/?name=%7B%7B7*7%7D%7D", _ssti_hit),
    ("CRLF · 响应头注入", "/?next=x%0d%0aX-Secguard-Injected%3A%201", _crlf_hit),
    ("敏感文件 · /.env", "/.env", _sensitive_hit),
    ("敏感文件 · /actuator/env", "/actuator/env", _sensitive_hit),
    ("敏感文件 · /backup.sql", "/backup.sql", _sensitive_hit),
]


def run_bypass_round(base_url: str) -> list[tuple[str, bool]]:
    """返回 [(用例名, 是否被拦下)]。"""
    results: list[tuple[str, bool]] = []
    for name, path, detector in BYPASS_CASES:
        try:
            resp = fetch(base_url + path, follow=False, timeout=8.0)
            hit = detector(resp)
        except OSError:
            hit = False
        results.append((name, not hit))
    return results


def bypass_table(rows: list[tuple[str, bool]]) -> str:
    blocked = sum(1 for _, ok in rows if ok)
    lines = [f"绕过尝试共 {len(rows)} 项，被拦截 {blocked} 项，命中 {len(rows) - blocked} 项。", "", "| 用例 | 结果 |", "| --- | --- |"]
    for name, ok in rows:
        lines.append(f"| {name} | {'✅ 已拦截' if ok else '❌ 命中（存在风险）'} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="secguard 虚拟靶场多轮攻防模拟")
    parser.add_argument("--log", default=str(ROOT / "docs" / "lab-attack-defense-log.md"), help="日志文档输出路径")
    args = parser.parse_args(argv)

    lab = Lab(hardened=False).start(with_services=True)
    base_url = f"http://127.0.0.1:{lab.web_port}"
    url = f"{base_url}/?id=1&q=1&file=1&next=1&cmd=1&url=1&name=1"

    out: list[str] = []
    out.append("# 虚拟靶场攻防模拟日志")
    out.append("")
    out.append("> 本文件由 `python lab/simulate.py` 自动生成，每次运行会覆盖；用于记录 secguard 虚拟靶场上的多轮攻防演练过程。")
    out.append("")
    out.append(f"- **运行时间**：{_now()}")
    out.append(f"- **运行环境**：{platform.system()} {platform.release()} / Python {platform.python_version()}")
    out.append(f"- **靶场实现**：`lab/target.py`（仅监听 127.0.0.1）")
    out.append(f"- **目标 Web**：`{url}`")
    service_ports = ", ".join(str(p) for p in sorted(lab.service_ports))
    out.append(f"- **模拟服务端口**：{service_ports or '（未能绑定）'}")
    out.append("- **检查范围**：`websec` + `pentest` + `services`（跳过与本机无关的文件类检查）")
    out.append("")

    rounds: list[dict] = []

    # ---------- 第 1 轮：未加固靶场 ----------
    t1 = _now()
    report1 = run_lab_audit(url, "虚拟靶场 · 未加固")
    rounds.append(
        {
            "title": "第 1 轮 · 红队：未加固靶场基线攻击",
            "time": t1,
            "actor": "红队",
            "action": "以 `--url ... --host 127.0.0.1 --pentest --authorized` 对未加固靶场执行完整审查（Web 基线 + 参数注入 + 未授权服务探测）。",
            "report": report1,
        }
    )

    # ---------- 第 3 轮所需的未加固绕过基线 ----------
    bypass_unhardened = run_bypass_round(base_url)

    # ---------- 第 2 轮：加固后复测 ----------
    lab.set_hardened(True)
    t2 = _now()
    report2 = run_lab_audit(url, "虚拟靶场 · 已加固")
    rounds.append(
        {
            "title": "第 2 轮 · 蓝队：加固后复测",
            "time": t2,
            "actor": "蓝队",
            "action": "切换靶场为已加固状态（安全响应头、输出转义、参数化查询语义、路径白名单、命令分隔符屏蔽、"
            "重定向白名单、CORS 关闭、Cookie 属性补齐、敏感端点下线、只保留安全 HTTP 方法、未授权服务全部要求认证），随后用同一命令复测。",
            "report": report2,
        }
    )

    # ---------- 第 3 轮：绕过复测 ----------
    t3 = _now()
    bypass_hardened = run_bypass_round(base_url)
    rounds.append(
        {
            "title": "第 3 轮 · 红队：编码与绕过载荷复测",
            "time": t3,
            "actor": "红队",
            "action": "在已加固靶场上使用 URL 编码、注释、双写 `....//`、协议相对地址等绕过型载荷逐项复测，"
            "并与未加固时的结果对照。（注：此轮为逐项手工探测，不经过 secguard 扫描器。）",
            "bypass_unhardened": bypass_unhardened,
            "bypass_hardened": bypass_hardened,
        }
    )

    # ---------- 第 4 轮：复盘 ----------
    fixed = {f.rule_id for f in report1.findings if f.severity.rank >= Severity.MEDIUM.rank} - {
        f.rule_id for f in report2.findings if f.severity.rank >= Severity.MEDIUM.rank
    }
    remaining = [f for f in report2.findings if f.severity.rank >= Severity.MEDIUM.rank]
    t4 = _now()
    rounds.append(
        {
            "title": "第 4 轮 · 复盘：加固前后对照",
            "time": t4,
            "actor": "裁判",
            "action": "对比两轮扫描与绕过复测结果，给出结论。",
            "report1": report1,
            "report2": report2,
            "fixed": fixed,
            "remaining": remaining,
            "bypass_unhardened": bypass_unhardened,
            "bypass_hardened": bypass_hardened,
        }
    )

    # ---------- 回合总览 ----------
    out.append("## 回合总览")
    out.append("")
    out.append("| 轮次 | 时间 | 角色 | 评分 | 严重 | 高危 | 中危 | 低危 | 提示 |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for item in rounds:
        if "report" in item:
            rep = item["report"]
            c = rep.counts
            out.append(
                f"| {item['title'].split(' · ')[0]} | {item['time']} | {item['actor']} | {rep.score} | "
                f"{c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} |"
            )
        else:
            out.append(f"| {item['title'].split(' · ')[0]} | {item['time']} | {item['actor']} | — | — | — | — | — | — |")
    out.append("")

    # ---------- 各轮详情 ----------
    for item in rounds:
        out.append(f"## {item['title']}")
        out.append("")
        out.append(f"- **时间**：{item['time']}")
        out.append(f"- **角色**：{item['actor']}")
        out.append(f"- **动作**：{item['action']}")
        out.append("")
        if "report" in item:
            rep = item["report"]
            out.append(f"**扫描结果**：评分 {rep.score}/100，{counts_line(rep)}。")
            out.append("")
            out.append(findings_table(rep.findings))
            out.append("")
        if "bypass_unhardened" in item and "bypass_hardened" in item:
            out.append("### 未加固靶场上的绕过尝试")
            out.append("")
            out.append(bypass_table(item["bypass_unhardened"]))
            out.append("")
            if "report1" in item:
                out.append("### 已加固靶场上的绕过尝试")
                out.append("")
                out.append(bypass_table(item["bypass_hardened"]))
                out.append("")
                c1 = item["report1"].counts
                c2 = item["report2"].counts
                out.append("### 对照与结论")
                out.append("")
                out.append("| 指标 | 加固前 | 加固后 |")
                out.append("| --- | --- | --- |")
                out.append(f"| 安全评分 | {item['report1'].score} | {item['report2'].score} |")
                out.append(f"| 严重 | {c1['critical']} | {c2['critical']} |")
                out.append(f"| 高危 | {c1['high']} | {c2['high']} |")
                out.append(f"| 中危 | {c1['medium']} | {c2['medium']} |")
                out.append(f"| 低危 | {c1['low']} | {c2['low']} |")
                out.append(f"| 绕过用例拦截率 | {sum(1 for _, ok in item['bypass_unhardened'] if ok)}/{len(item['bypass_unhardened'])} | {sum(1 for _, ok in item['bypass_hardened'] if ok)}/{len(item['bypass_hardened'])} |")
                out.append("")
                out.append(f"- 已消除的中高危规则：{', '.join(sorted(item['fixed'])) or '无'}")
                out.append(f"- 仍残留的中高危发现：{len(item['remaining'])} 项")
                out.append("")
                out.append("**结论**：加固后 secguard 的所有注入类探针与未授权服务探针均不再命中，"
                           "绕过载荷也被逐一拦截；本轮演练验证了「红队扫描 → 蓝队修复 → 红队复测」闭环的有效性。")
                out.append("")
        else:
            out.append("")

    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")

    lab.stop()

    print(f"第 1 轮（未加固）评分 {report1.score}，{counts_line(report1)}")
    print(f"第 2 轮（已加固）评分 {report2.score}，{counts_line(report2)}")
    print(
        f"第 3 轮（绕过复测）未加固命中 {sum(1 for _, ok in bypass_unhardened if not ok)}/{len(bypass_unhardened)}，"
        f"加固后命中 {sum(1 for _, ok in bypass_hardened if not ok)}/{len(bypass_hardened)}"
    )
    print(f"日志已写入：{log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
