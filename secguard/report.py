"""报告输出：Markdown 与 JSON。"""

from __future__ import annotations

import json

from .models import SEVERITY_LABELS, AuditReport, Severity

CATEGORY_LABELS = {
    "secrets": "凭据与密钥",
    "code": "代码安全",
    "deps": "依赖漏洞",
    "config": "部署配置",
    "posture": "本机防护",
    "network": "网络暴露面",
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


def render(report: AuditReport, fmt: str = "markdown") -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    raise ValueError(f"unsupported format: {fmt}")
