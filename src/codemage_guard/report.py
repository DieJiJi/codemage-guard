"""报告渲染：终端摘要文本与结构化 JSON。"""

from __future__ import annotations

import json

from .models import AuditReport


def render_json(report: AuditReport) -> str:
    """将 AuditReport 渲染为格式化 JSON 字符串。"""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_text(report: AuditReport) -> str:
    """将 AuditReport 渲染为适合终端阅读的摘要。"""
    lines = [
        f"目标: {report.target}",
        f"结论: {report.verdict.upper()} (schema {report.schema_version})",
        f"能力: {', '.join(report.capabilities) if report.capabilities else '无'}",
        f"发现项: {len(report.findings)}",
    ]

    for item in report.findings:
        loc = f"{item.file}:{item.line}" if item.line else item.file
        lines.append(f"  [{item.severity}] {item.rule_id} @ {loc} - {item.message}")
        if item.snippet:
            lines.append(f"    代码: {item.snippet}")
        if item.fix_hint:
            lines.append(f"    修复建议: {item.fix_hint}")
        if item.allow_hint:
            lines.append(f"    放行提示: {item.allow_hint}")

    if report.sandbox is not None:
        sbx_ok = "PASS" if report.sandbox.get("ok") else "FAIL"
        lines.append(
            f"沙箱: {sbx_ok} (exit_code={report.sandbox.get('exit_code')}, timed_out={report.sandbox.get('timed_out')})"
        )
        for violation in report.sandbox.get("violations", []):
            lines.append(f"  [VIOLATION] {violation}")

    return "\n".join(lines)
