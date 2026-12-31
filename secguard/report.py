"""报告输出：Markdown 与 JSON。"""

from __future__ import annotations

import json

from .models import SEVERITY_LABELS, AuditReport, Severity

CATEGORY_LABELS = {
    "secrets": "凭据与密钥",
    "code": "代码安全",
    "deps": "依赖漏洞",
    "config": "部署配置",
    "iac": "基础设施配置",
    "websec": "Web 安全基线",
    "protection": "防护识别",
    "pentest": "渗透验证",
    "services": "未授权服务",
    "posture": "本机防护",
    "network": "网络暴露面",
    "log": "日志攻击识别",
    "engine": "引擎",
}

_SEVERITY_BADGE = {
    Severity.CRITICAL: "🔴 严重",
    Severity.HIGH: "🟠 高危",
    Severity.MEDIUM: "🟡 中危",
    Severity.LOW: "🔵 低危",
    Severity.INFO: "⚪ 提示",
}


def render_markdown(report: AuditReport) -> str:
    counts = report.counts
    out: list[str] = []
    out.append("# 网络安全审查报告")
    out.append("")
    out.append(f"- **审查目标**：`{report.target}`")
    out.append(f"- **生成时间**：{report.generated_at}")
    out.append(f"- **扫描文件数**：{report.scanned_files}")
    out.append(f"- **已执行检查**：{', '.join(report.checks_run) or '无'}")
    out.append(f"- **耗时**：{report.duration_ms} ms")
    out.append(f"- **安全评分**：**{report.score}/100**")
    out.append(
        "- **发现统计**："
        + " / ".join(f"{SEVERITY_LABELS[s]} {counts[s.value]}" for s in Severity)
    )
    out.append("")

    if not report.findings:
        out.append("## 结论")
        out.append("")
        out.append("未发现任何问题。")
        out.append("")
        return "\n".join(out)

    out.append("## 结论")
    out.append("")
    top = report.max_severity()
    out.append(f"最高严重级别为 **{SEVERITY_LABELS[top]}**，共 {len(report.findings)} 项发现，请优先处理严重与高危项。")
    out.append("")

    out.append("## 发现总览")
    out.append("")
    out.append("| 级别 | 规则 | 问题 | 位置 |")
    out.append("| --- | --- | --- | --- |")
    for f in report.sorted_findings:
        out.append(f"| {SEVERITY_LABELS[f.severity]} | `{f.rule_id}` | {f.title} | `{f.location}` |")
    out.append("")

    out.append("## 详细说明")
    out.append("")
    for index, f in enumerate(report.sorted_findings, start=1):
        out.append(f"### {index}. {_SEVERITY_BADGE[f.severity]} {f.title}")
        out.append("")
        out.append(f"- **规则**：`{f.rule_id}`  ")
        out.append(f"- **分类**：{CATEGORY_LABELS.get(f.category, f.category)}  ")
        out.append(f"- **位置**：`{f.location}`")
        out.append("")
        out.append(f"{f.message}")
        out.append("")
        if f.evidence:
            out.append("```")
            out.append(f.evidence)
            out.append("```")
            out.append("")
        if f.remediation:
            out.append(f"**修复建议**：{f.remediation}")
            out.append("")
    return "\n".join(out)


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


_HTML_STYLE = """
:root { --bg:#0f172a; --card:#111c33; --line:#1f2b45; --text:#e2e8f0; --muted:#94a3b8;
  --critical:#f43f5e; --high:#fb923c; --medium:#facc15; --low:#38bdf8; --info:#64748b; }
* { box-sizing: border-box; }
body { margin:0; padding:32px; background:var(--bg); color:var(--text);
  font: 15px/1.6 -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; }
h1 { margin:0 0 4px; font-size:24px; }
h2 { margin:32px 0 12px; font-size:17px; }
.meta { color:var(--muted); font-size:13px; }
.meta span { margin-right:16px; }
.cards { display:flex; flex-wrap:wrap; gap:12px; margin:20px 0; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 18px; min-width:120px; }
.card b { display:block; font-size:22px; line-height:1.2; }
.card small { color:var(--muted); }
.score { font-size:34px; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); font-size:13.5px; vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12.5px; }
tr:last-child td { border-bottom:none; }
.tag { display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px; font-weight:600; white-space:nowrap; }
.t-critical { background:rgba(244,63,94,.16); color:var(--critical); }
.t-high { background:rgba(251,146,60,.16); color:var(--high); }
.t-medium { background:rgba(250,204,21,.16); color:var(--medium); }
.t-low { background:rgba(56,189,248,.16); color:var(--low); }
.t-info { background:rgba(100,116,139,.2); color:var(--muted); }
.detail { border-left:3px solid var(--line); padding:12px 16px; margin:14px 0; background:rgba(17,28,51,.6); border-radius:0 8px 8px 0; }
.detail h3 { margin:0 0 6px; font-size:14.5px; }
.detail p { margin:6px 0; }
code, pre { font-family: ui-monospace, Consolas, monospace; font-size:12.5px; }
pre { background:#0b1222; padding:10px 12px; border-radius:8px; overflow-x:auto; white-space:pre-wrap; word-break:break-all; margin:8px 0; }
.loc { color:var(--muted); }
details summary { cursor:pointer; }
"""


def _esc(value: object) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def render_html(report: AuditReport) -> str:
    counts = report.counts
    parts: list[str] = []
    parts.append("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    parts.append("<title>网络安全审查报告</title>")
    parts.append(f"<style>{_HTML_STYLE}</style></head><body>")
    parts.append("<h1>网络安全审查报告</h1>")
    parts.append(
        "<div class=\"meta\">"
        f"<span>目标：<code>{_esc(report.target)}</code></span>"
        f"<span>时间：{_esc(report.generated_at)}</span>"
        f"<span>文件：{report.scanned_files}</span>"
        f"<span>耗时：{report.duration_ms} ms</span>"
        f"<span>检查：{_esc(', '.join(report.checks_run) or '无')}</span>"
        "</div>"
    )
    parts.append("<div class=\"cards\">")
    parts.append(f"<div class=\"card\"><b class=\"score\">{report.score}</b><small>安全评分 / 100</small></div>")
    for severity in Severity:
        parts.append(
            f"<div class=\"card\"><b style=\"color:var(--{severity.value})\">{counts[severity.value]}</b>"
            f"<small>{SEVERITY_LABELS[severity]}</small></div>"
        )
    parts.append("</div>")

    if not report.findings:
        parts.append("<h2>结论</h2><p>未发现任何问题。</p>")
    else:
        top = report.max_severity()
        parts.append(
            f"<h2>结论</h2><p>最高严重级别为 <span class=\"tag t-{top.value}\">{SEVERITY_LABELS[top]}</span>，"
            f"共 {len(report.findings)} 项发现，请优先处理严重与高危项。</p>"
        )
        parts.append("<h2>发现总览</h2><table><thead><tr><th>级别</th><th>规则</th><th>问题</th><th>位置</th></tr></thead><tbody>")
        for f in report.sorted_findings:
            parts.append(
                f"<tr><td><span class=\"tag t-{f.severity.value}\">{SEVERITY_LABELS[f.severity]}</span></td>"
                f"<td><code>{_esc(f.rule_id)}</code></td><td>{_esc(f.title)}</td>"
                f"<td class=\"loc\"><code>{_esc(f.location)}</code></td></tr>"
            )
        parts.append("</tbody></table>")

        parts.append("<h2>详细说明</h2>")
        for f in report.sorted_findings:
            parts.append(f"<div class=\"detail\"><h3><span class=\"tag t-{f.severity.value}\">{SEVERITY_LABELS[f.severity]}</span> {_esc(f.title)}</h3>")
            parts.append(
                f"<p class=\"loc\"><code>{_esc(f.rule_id)}</code> · {CATEGORY_LABELS.get(f.category, f.category)} · "
                f"<code>{_esc(f.location)}</code></p>"
            )
            parts.append(f"<p>{_esc(f.message)}</p>")
            if f.evidence:
                parts.append(f"<pre>{_esc(f.evidence)}</pre>")
            if f.remediation:
                parts.append(f"<p><b>修复建议：</b>{_esc(f.remediation)}</p>")
            parts.append("</div>")

    parts.append("</body></html>")
    return "\n".join(parts)


def render(report: AuditReport, fmt: str = "markdown") -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    raise ValueError(f"unsupported format: {fmt}")
