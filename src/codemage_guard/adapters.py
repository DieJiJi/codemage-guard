"""适配器定义：针对不同插件生态的白名单与元数据校验规则。"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import Finding

MetadataValidator = Callable[[Path], list[Finding]]


def validate_astrbot_metadata(plugin_dir: Path) -> list[Finding]:
    """极简解析 AstrBot 插件的 metadata.yaml（仅支持扁平 key: value 语法）。"""
    findings: list[Finding] = []
    meta_path = plugin_dir / "metadata.yaml"
    if not meta_path.is_file():
        return findings

    try:
        content = meta_path.read_text(encoding="utf-8")
    except OSError as exc:
        findings.append(
            Finding(
                rule_id="META-001",
                severity="WARN",
                file=meta_path.name,
                message=f"无法读取 metadata.yaml：{exc}",
                fix_hint="请检查 metadata.yaml 的文件权限与 UTF-8 编码。",
            )
        )
        return findings

    parsed: dict[str, str] = {}
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # 仅支持顶层扁平 key: value；遇到缩进、列表项或复杂标记时给出 WARN。
        if raw_line[0].isspace() or stripped.startswith("-") or ":" not in stripped:
            findings.append(
                Finding(
                    rule_id="META-002",
                    severity="WARN",
                    file=meta_path.name,
                    line=line_no,
                    snippet=raw_line,
                    message="metadata.yaml 包含极简解析器不支持的 YAML 语法（仅支持扁平 key: value）。",
                    fix_hint="可将元数据简化为扁平 `key: value` 行，或进行人工复核。",
                )
            )
            continue

        key, value = stripped.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key or value in {"|", ">", "|-", ">-"} or value.startswith("[") or value.startswith("{"):
            findings.append(
                Finding(
                    rule_id="META-002",
                    severity="WARN",
                    file=meta_path.name,
                    line=line_no,
                    snippet=raw_line,
                    message="metadata.yaml 包含复杂值语法（块标量/内联集合等），极简解析器跳过该值。",
                    fix_hint="可将元数据简化为扁平 `key: value` 行。",
                )
            )
            continue
        if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
            value = value[1:-1]
        parsed[key] = value

    if "name" not in parsed or not parsed["name"]:
        findings.append(
            Finding(
                rule_id="META-003",
                severity="WARN",
                file=meta_path.name,
                message="metadata.yaml 缺少必填的 `name` 字段。",
                fix_hint="请在 metadata.yaml 中添加 `name: <plugin_name>`。",
            )
        )

    return findings


@dataclass(frozen=True)
class Adapter:
    """插件生态适配器配置。"""

    name: str
    allow_modules: frozenset[str] = field(default_factory=frozenset)
    entry: str = "main.py"
    metadata_validator: MetadataValidator | None = None

    @property
    def allow(self) -> set[str]:
        """返回可变的允许模块集合副本。"""
        return set(self.allow_modules)


ADAPTERS: dict[str, Adapter] = {
    "generic": Adapter(
        name="generic",
        allow_modules=frozenset(),
        entry="main.py",
        metadata_validator=None,
    ),
    "astrbot": Adapter(
        name="astrbot",
        allow_modules=frozenset({"astrbot", "httpx", "aiohttp", "PIL", "yaml"}),
        entry="main.py",
        metadata_validator=validate_astrbot_metadata,
    ),
}


def get_adapter(name: str) -> Adapter:
    """按名称获取适配器，未知名称抛出 ValueError。"""
    key = name.strip().lower()
    if key not in ADAPTERS:
        available = ", ".join(sorted(ADAPTERS))
        raise ValueError(f"未知适配器: {name!r}，可选: {available}")
    return ADAPTERS[key]
