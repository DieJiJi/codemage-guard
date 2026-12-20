"""数据模型定义：扫描发现项与审计报告。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["HARD_BLOCK", "POLICY_BLOCK", "WARN", "INFO"]
Verdict = Literal["pass", "block"]


@dataclass
class Finding:
    """单条静态审查或元数据检查发现项。"""

    rule_id: str
    severity: Severity
    file: str
    line: int = 0
    col: int = 0
    end_line: int = 0
    end_col: int = 0
    snippet: str = ""
    message: str = ""
    fix_hint: str = ""
    allow_hint: str = ""
    capabilities: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """转换为可 JSON 序列化的字典。"""
        return asdict(self)


@dataclass
class AuditReport:
    """完整插件审查报告。"""

    target: str
    findings: list[Finding] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    verdict: Verdict = "pass"
    sandbox: dict[str, Any] | None = None
    schema_version: str = "1.0"

    def __post_init__(self) -> None:
        self.capabilities = sorted(set(self.capabilities))

    def to_dict(self) -> dict[str, Any]:
        """导出结构化字典用于 JSON 报告。"""
        return {
            "schema_version": self.schema_version,
            "target": self.target,
            "verdict": self.verdict,
            "capabilities": sorted(set(self.capabilities)),
            "findings": [item.to_dict() for item in self.findings],
            "sandbox": self.sandbox,
        }
