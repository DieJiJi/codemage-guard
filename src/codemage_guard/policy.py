"""审查策略、模块分类与能力映射定义。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Profile = Literal["standard", "strict", "audit"]
CapabilityAction = Literal["block", "warn", "allow"]

# 硬拦截模块：os/sys 不硬拦 import，危险属性调用在 AST 规则中单独硬拦。
# pathlib 与 threading 放行。
HARD_BLOCK_MODULES: frozenset[str] = frozenset(
    {
        "ctypes",
        "cffi",
        "subprocess",
        "importlib",
        "pickle",
        "marshal",
        "pty",
        "winreg",
        "socket",
        "shutil",
        "multiprocessing","gc","nt","posix","msvcrt","_winapi","_posixsubprocess","shelve","runpy","code","codeop",
    }
)

# 不硬拦 import，但允许安全子集使用并对其危险属性进行拦截的模块。
RESTRICTED_STDLIB_MODULES: frozenset[str] = frozenset({"os", "sys"})

# 基线标准库安全集。
BASE_ALLOW: frozenset[str] = frozenset(
    {
        "re",
        "json",
        "math",
        "random",
        "datetime",
        "time",
        "collections",
        "itertools",
        "functools",
        "typing",
        "dataclasses",
        "enum",
        "hashlib",
        "base64",
        "urllib.parse",
        "asyncio",
        "logging",
        "pathlib",
        "io",
        "textwrap",
        "string",
        "html",
        "xml.etree.ElementTree",
        "csv",
        "statistics",
        "decimal",
        "fractions",
        "uuid",
        "copy",
        "contextlib",
        "abc",
        "operator",
        "heapq",
        "bisect",
        "array",
        "struct",
        "codecs",
        "unicodedata",
        "locale",
        "calendar",
        "zoneinfo",
        "threading",
    }
)

# 模块 -> 能力映射。
MODULE_CAPABILITIES: dict[str, str] = {
    "httpx": "network",
    "aiohttp": "network",
    "requests": "network",
    "urllib.request": "network",
    "socket": "network",
    "subprocess": "process",
}

# 未知模块替代建议。
MODULE_REPLACEMENTS: dict[str, str] = {
    "requests": "httpx",
    "urllib.request": "httpx",
    "urllib3": "httpx",
    "yaml": "json",
    "simplejson": "json",
    "ujson": "json",
    "orjson": "json",
    "pickle": "json",
    "marshal": "json",
    "dill": "json",
}

DEFAULT_CAPABILITY_ACTIONS: dict[str, CapabilityAction] = {
    "network": "warn",
    "fs_write": "warn",
    "fs_read": "allow",
    "env_read": "warn",
    "process": "block",
}


@dataclass
class Policy:
    """插件静态审查策略配置。"""

    profile: Profile = "standard"
    extra_allow: set[str] = field(default_factory=set)
    unsafe_allow: set[str] = field(default_factory=set)
    capability_actions: dict[str, CapabilityAction] = field(
        default_factory=lambda: dict(DEFAULT_CAPABILITY_ACTIONS)
    )

    def effective_action(self, capability: str, default: CapabilityAction = "warn") -> CapabilityAction:
        """查询某项能力在当前策略下的处置动作。"""
        return self.capability_actions.get(capability, default)

    def policy_block_severity(self) -> Literal["POLICY_BLOCK", "WARN"]:
        """audit 模式下将 POLICY_BLOCK 降级为 WARN。"""
        return "WARN" if self.profile == "audit" else "POLICY_BLOCK"

    def is_module_allowed(self, module_name: str, adapter_allow: set[str] | frozenset[str] = frozenset()) -> bool:
        """判断模块名是否在基线、策略或适配器白名单内（支持前缀匹配）。"""
        allow_pool = BASE_ALLOW | RESTRICTED_STDLIB_MODULES | set(self.extra_allow) | set(adapter_allow)
        if module_name in allow_pool:
            return True
        top = module_name.split(".", 1)[0]
        if top in allow_pool:
            return True
        return any(
            module_name.startswith(f"{allowed}.") or (allowed.startswith(f"{module_name}.") and module_name == "urllib")
            for allowed in allow_pool
        )

    def is_hard_blocked(self, module_name: str) -> bool:
        """判断模块是否命中硬拦截清单且未被 unsafe_allow 显式放行。"""
        top = module_name.split(".", 1)[0]
        if module_name in self.unsafe_allow or top in self.unsafe_allow:
            return False
        return module_name in HARD_BLOCK_MODULES or top in HARD_BLOCK_MODULES

    def fix_hint_for_module(self, module_name: str) -> str:
        """生成未知或受限模块的替换建议。"""
        if module_name in MODULE_REPLACEMENTS:
            return f"建议改用基线库 `{MODULE_REPLACEMENTS[module_name]}` 替代 `{module_name}`。"
        top = module_name.split(".", 1)[0]
        if top in MODULE_REPLACEMENTS:
            return f"建议改用基线库 `{MODULE_REPLACEMENTS[top]}` 替代 `{module_name}`。"
        return f"建议改用标准库基线安全集中的模块，或移除未授权依赖 `{module_name}`。"

    def allow_hint_for_module(self, module_name: str) -> str:
        """生成允许该模块的命令行/策略提示。"""
        top = module_name.split(".", 1)[0]
        if top in HARD_BLOCK_MODULES:
            return f"如确需放行，请在 Policy.unsafe_allow 中显式加入 `{top}`（高风险，谨慎使用）。"
        return f"如确为可信依赖，可使用 `--allow {top}` 或在 Policy.extra_allow 中加入 `{top}`。"
