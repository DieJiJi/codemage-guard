"""codemage-guard：独立插件代码审查层（纯标准库实现）。"""

from .adapters import ADAPTERS, Adapter, get_adapter
from .ast_scan import scan_path
from .installer import transactional_install
from .models import AuditReport, Finding, Severity
from .policy import BASE_ALLOW, HARD_BLOCK_MODULES, Policy
from .report import render_json, render_text
from .sandbox import SandboxBackend, SubprocessAuditBackend

__all__ = [
    "ADAPTERS",
    "Adapter",
    "AuditReport",
    "BASE_ALLOW",
    "Finding",
    "HARD_BLOCK_MODULES",
    "Policy",
    "SandboxBackend",
    "Severity",
    "SubprocessAuditBackend",
    "get_adapter",
    "render_json",
    "render_text",
    "scan_path",
    "transactional_install",
]

__version__ = "0.1.0"
