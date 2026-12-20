"""基于标准库 AST 的插件静态扫描器。"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .models import AuditReport, Finding, Severity
from .policy import MODULE_CAPABILITIES, Policy

BINARY_EXTENSIONS: frozenset[str] = frozenset({".so", ".pyd", ".dll", ".exe", ".pyc", ".pyo", ".pth"})

DANGEROUS_REFLECTION_ATTRS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__base__",
        "__bases__",
        "__mro__","tb_frame","gi_frame","cr_frame","ag_frame","f_globals","f_builtins","f_locals","__getattribute__",
    }
)

DANGEROUS_BUILTINS: frozenset[str] = frozenset({"__import__", "eval", "exec", "compile", "vars", "globals", "locals", "breakpoint"})

DANGEROUS_GETATTR_NAMES: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "system",
        "popen",
        "__subclasses__",
        "__globals__",
        "__builtins__",
    }
)

OS_DANGEROUS_PREFIXES: tuple[str, ...] = ("exec", "spawn")
OS_DANGEROUS_NAMES: frozenset[str] = frozenset(
    {"system", "popen", "remove", "unlink", "rmdir", "rename"}
)
PROCESS_NAMES: frozenset[str] = frozenset({"system", "popen"})

BASE64_DECODE_FUNCS: frozenset[str] = frozenset(
    {"b64decode", "urlsafe_b64decode", "standard_b64decode", "decodebytes"}
)
BASE64_STRING_RE = re.compile(r"^[A-Za-z0-9+/=_-]{64,}$")
SUSPICIOUS_VAR_RE = re.compile(r"(payload|shell|cmd|b64|base64|enc|obf|blob|code|secret)", re.IGNORECASE)

SKIP_DIRS: frozenset[str] = frozenset({".git", ".pytest_cache"})


def _get_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def _resolve_dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    current: ast.AST = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


def _is_write_mode(mode_node: ast.AST | None) -> bool:
    if mode_node is None:
        return False
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(flag in mode_node.value for flag in ("w", "a", "x", "+"))
    # 非常量模式 conservatively 视为写能力风险。
    return True


def _capability_severity(policy: Policy, capability: str, default_sev: Severity) -> Severity:
    action = policy.effective_action(capability)
    if action == "block":
        return "POLICY_BLOCK" if policy.profile != "audit" else "WARN"
    if action == "warn":
        return "WARN"
    return "INFO"


def _is_base64_decode_call(node: ast.AST, b64_aliases: set[str], b64_func_aliases: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in b64_aliases and func.attr in BASE64_DECODE_FUNCS:
            return True
    if isinstance(func, ast.Name) and func.id in b64_func_aliases:
        return True
    return False


def _contains_base64_decode(node: ast.AST, b64_aliases: set[str], b64_func_aliases: set[str], b64_vars: set[str]) -> bool:
    if isinstance(node, ast.Name) and node.id in b64_vars:
        return True
    if _is_base64_decode_call(node, b64_aliases, b64_func_aliases):
        return True
    for child in ast.iter_child_nodes(node):
        if _contains_base64_decode(child, b64_aliases, b64_func_aliases, b64_vars):
            return True
    return False


class _PluginASTVisitor(ast.NodeVisitor):
    def __init__(
        self,
        rel_file: str,
        lines: list[str],
        policy: Policy,
        adapter_allow: set[str],
        local_modules: set[str],
    ) -> None:
        self.rel_file = rel_file
        self.lines = lines
        self.policy = policy
        self.adapter_allow = adapter_allow
        self.local_modules = local_modules
        self.findings: list[Finding] = []
        self.capabilities: set[str] = set()

        self.os_aliases: set[str] = {"os"}
        self.sys_aliases: set[str] = {"sys"}
        self.b64_aliases: set[str] = {"base64"}
        self.b64_func_aliases: set[str] = set()
        self.b64_vars: set[str] = set()

    def _add(
        self,
        rule_id: str,
        severity: Severity,
        node: ast.AST,
        message: str,
        fix_hint: str = "",
        allow_hint: str = "",
        capabilities: list[str] | None = None,
    ) -> None:
        line = getattr(node, "lineno", 0) or 0
        col = getattr(node, "col_offset", 0) or 0
        end_line = getattr(node, "end_lineno", line) or line
        end_col = getattr(node, "end_col_offset", col) or col
        caps = list(capabilities) if capabilities else []
        for cap in caps:
            self.capabilities.add(cap)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                file=self.rel_file,
                line=line,
                col=col,
                end_line=end_line,
                end_col=end_col,
                snippet=_get_snippet(self.lines, line),
                message=message,
                fix_hint=fix_hint,
                allow_hint=allow_hint,
                capabilities=caps,
            )
        )

    def _check_module(self, module_name: str, node: ast.AST) -> None:
        if not module_name:
            return
        top = module_name.split(".", 1)[0]
        if top in self.local_modules:
            return

        caps: list[str] = []
        if module_name in MODULE_CAPABILITIES:
            caps.append(MODULE_CAPABILITIES[module_name])
        elif top in MODULE_CAPABILITIES:
            caps.append(MODULE_CAPABILITIES[top])
        self.capabilities.update(caps)

        if self.policy.is_hard_blocked(module_name):
            self._add(
                rule_id="IMP-001",
                severity="HARD_BLOCK",
                node=node,
                message=f"禁止导入高危模块 `{module_name}`。",
                fix_hint=self.policy.fix_hint_for_module(module_name),
                allow_hint=self.policy.allow_hint_for_module(module_name),
                capabilities=caps,
            )
            return

        if not self.policy.is_module_allowed(module_name, self.adapter_allow):
            self._add(
                rule_id="IMP-002",
                severity=self.policy.policy_block_severity(),
                node=node,
                message=f"导入了未授权的未知模块 `{module_name}`。",
                fix_hint=self.policy.fix_hint_for_module(module_name),
                allow_hint=self.policy.allow_hint_for_module(module_name),
                capabilities=caps,
            )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.name
            bound = alias.asname or name.split(".", 1)[0]
            if name == "os":
                self.os_aliases.add(bound)
            elif name == "sys":
                self.sys_aliases.add(bound)
            elif name == "base64":
                self.b64_aliases.add(bound)
            self._check_module(name, node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level and node.level > 0:
            # 插件内部相对导入放行
            self.generic_visit(node)
            return

        mod = node.module or ""
        if mod == "os":
            for alias in node.names:
                if alias.name == "environ":
                    self.capabilities.add("env_read")
                    self._add(
                        rule_id="ENV-001",
                        severity=_capability_severity(self.policy, "env_read", "WARN"),
                        node=node,
                        message="从 `os` 导入 `environ`（环境变量读取能力 env_read）。",
                        fix_hint="仅在必要时读取环境变量，并避免输出敏感值。",
                        capabilities=["env_read"],
                    )
                elif alias.name == "getenv":
                    self.capabilities.add("env_read")
                elif alias.name in OS_DANGEROUS_NAMES or alias.name.startswith(OS_DANGEROUS_PREFIXES):
                    caps = ["process"] if alias.name in PROCESS_NAMES or alias.name.startswith(OS_DANGEROUS_PREFIXES) else []
                    self._add(
                        rule_id="CALL-001",
                        severity="HARD_BLOCK",
                        node=node,
                        message=f"禁止导入 `os.{alias.name}` 高危函数。",
                        fix_hint="请移除危险的系统命令执行或文件删除操作。",
                        capabilities=caps,
                    )
            return

        if mod == "base64":
            for alias in node.names:
                if alias.name in BASE64_DECODE_FUNCS:
                    self.b64_func_aliases.add(alias.asname or alias.name)
            self._check_module(mod, node)
            return

        if mod == "urllib":
            for alias in node.names:
                target = f"urllib.{alias.name}" if alias.name != "*" else "urllib"
                self._check_module(target, node)
            return

        self._check_module(mod, node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in DANGEROUS_REFLECTION_ATTRS:
            self._add(
                rule_id="REF-001",
                severity="HARD_BLOCK",
                node=node,
                message=f"禁止访问危险反射属性 `{node.attr}`。",
                fix_hint="请移除对对象内部反射属性的访问。",
            )

        dotted = _resolve_dotted_name(node)
        if dotted:
            parts = dotted.split(".")
            if len(parts) >= 2 and parts[0] in self.os_aliases and parts[1] == "environ":
                self._add(
                    rule_id="ENV-001",
                    severity=_capability_severity(self.policy, "env_read", "WARN"),
                    node=node,
                    message="访问 `os.environ`（环境变量读取能力 env_read）。",
                    fix_hint="仅在必要时读取环境变量，并避免记录敏感信息。",
                    capabilities=["env_read"],
                )
        self.generic_visit(node)

    def _is_sys_modules_target(self, target: ast.AST) -> bool:
        if isinstance(target, ast.Subscript):
            dotted = _resolve_dotted_name(target.value)
            if dotted:
                parts = dotted.split(".")
                return len(parts) == 2 and parts[0] in self.sys_aliases and parts[1] == "modules"
        if isinstance(target, ast.Attribute):
            dotted = _resolve_dotted_name(target)
            if dotted:
                parts = dotted.split(".")
                return len(parts) == 2 and parts[0] in self.sys_aliases and parts[1] == "modules"
        return False

    def _check_sys_modules_write(self, targets: list[ast.AST], node: ast.AST) -> None:
        for target in targets:
            if self._is_sys_modules_target(target):
                self._add(
                    rule_id="CALL-001",
                    severity="HARD_BLOCK",
                    node=node,
                    message="禁止修改 `sys.modules`。",
                    fix_hint="请移除对 `sys.modules` 的写入或删除操作。",
                )

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_sys_modules_write(node.targets, node)

        # 追踪 base64 解码结果变量
        if _contains_base64_decode(node.value, self.b64_aliases, self.b64_func_aliases, self.b64_vars):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.b64_vars.add(target.id)

        # 检查可疑变量名 + 长 base64 字符串常量
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if BASE64_STRING_RE.match(val):
                for target in node.targets:
                    if isinstance(target, ast.Name) and SUSPICIOUS_VAR_RE.search(target.id):
                        self._add(
                            rule_id="CALL-003",
                            severity="WARN",
                            node=node,
                            message=f"变量 `{target.id}` 赋值了疑似混淆的长 Base64 字符串。",
                            fix_hint="请改用明文配置或资源文件，并人工确认编码内容。",
                        )
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._check_sys_modules_write([node.target], node)
        self.generic_visit(node)

    def visit_Delete(self, node: ast.Delete) -> None:
        self._check_sys_modules_write(node.targets, node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        dotted = _resolve_dotted_name(func)

        # 1. REF-002: __import__ / eval / exec / compile / getattr
        if isinstance(func, ast.Name):
            if func.id in DANGEROUS_BUILTINS:
                self._add(
                    rule_id="REF-002",
                    severity="HARD_BLOCK",
                    node=node,
                    message=f"禁止调用动态执行/导入内置函数 `{func.id}`。",
                    fix_hint="请改用静态 import 与显式逻辑分支。",
                )
                if func.id in {"eval", "exec"} and any(
                    _contains_base64_decode(arg, self.b64_aliases, self.b64_func_aliases, self.b64_vars)
                    for arg in node.args
                ):
                    self._add(
                        rule_id="CALL-003",
                        severity="HARD_BLOCK",
                        node=node,
                        message=f"检测到 Base64 解码结果直接传入 `{func.id}` 执行。",
                        fix_hint="禁止对编码内容做动态解码并执行。",
                    )
            elif func.id == "getattr" and len(node.args) >= 2:
                name_arg = node.args[1]
                if isinstance(name_arg, ast.Constant) and isinstance(name_arg.value, str):
                    if name_arg.value in DANGEROUS_GETATTR_NAMES:
                        self._add(
                            rule_id="REF-002",
                            severity="HARD_BLOCK",
                            node=node,
                            message=f"禁止通过 `getattr` 获取危险属性 `{name_arg.value}`。",
                            fix_hint="请移除危险反射调用。",
                        )
                elif isinstance(name_arg, (ast.BinOp, ast.JoinedStr, ast.Call)):
                    self._add(
                        rule_id="REF-002",
                        severity="HARD_BLOCK",
                        node=node,
                        message="禁止通过 `getattr` 使用非常量拼接的属性名。",
                        fix_hint="请使用显式属性访问或静态白名单字典映射。",
                    )
            elif func.id == "open":
                mode_node: ast.AST | None = None
                if len(node.args) >= 2:
                    mode_node = node.args[1]
                else:
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_node = kw.value
                            break
                if _is_write_mode(mode_node):
                    self._add(
                        rule_id="CALL-002",
                        severity=_capability_severity(self.policy, "fs_write", "WARN"),
                        node=node,
                        message="检测到文件写入调用 `open(..., write)`（能力 fs_write）。",
                        fix_hint="如无需写入文件，请改为只读模式或在策略中显式授权 fs_write。",
                        capabilities=["fs_write"],
                    )
                else:
                    self._add(
                        rule_id="CALL-002",
                        severity=_capability_severity(self.policy, "fs_read", "INFO"),
                        node=node,
                        message="检测到文件读取调用 `open(...)`（能力 fs_read）。",
                        capabilities=["fs_read"],
                    )

        # 2. CALL-001: os.system/popen/exec*/spawn*/remove/unlink/rmdir/rename 以及 sys.modules 写入方法
        if dotted:
            parts = dotted.split(".")
            if len(parts) == 2 and parts[0] in self.os_aliases:
                attr = parts[1]
                if attr in OS_DANGEROUS_NAMES or attr.startswith(OS_DANGEROUS_PREFIXES):
                    caps = ["process"] if attr in PROCESS_NAMES or attr.startswith(OS_DANGEROUS_PREFIXES) else []
                    self._add(
                        rule_id="CALL-001",
                        severity="HARD_BLOCK",
                        node=node,
                        message=f"禁止调用危险系统函数 `{dotted}`。",
                        fix_hint="请移除危险的系统命令执行或文件删除操作。",
                        capabilities=caps,
                    )
                elif attr == "getenv":
                    self._add(
                        rule_id="ENV-001",
                        severity=_capability_severity(self.policy, "env_read", "WARN"),
                        node=node,
                        message="调用 `os.getenv`（环境变量读取能力 env_read）。",
                        fix_hint="仅在必要时读取环境变量，并避免记录敏感信息。",
                        capabilities=["env_read"],
                    )
            elif len(parts) == 3 and parts[0] in self.sys_aliases and parts[1] == "modules":
                if parts[2] in {"setdefault", "pop", "update", "clear", "popitem"}:
                    self._add(
                        rule_id="CALL-001",
                        severity="HARD_BLOCK",
                        node=node,
                        message=f"禁止通过 `{dotted}` 修改 `sys.modules`。",
                        fix_hint="请移除对 `sys.modules` 的修改操作。",
                    )

        self.generic_visit(node)


def _collect_local_modules(root: Path) -> set[str]:
    names: set[str] = set()
    if not root.is_dir():
        return names
    for item in root.iterdir():
        if item.name in SKIP_DIRS:
            continue
        if item.is_file() and item.suffix == ".py":
            names.add(item.stem)
        elif item.is_dir() and (item / "__init__.py").is_file():
            names.add(item.name)
    return names


def scan_path(
    path: str | Path,
    policy: Policy | None = None,
    adapter_allow: set[str] | frozenset[str] = frozenset(),
) -> AuditReport:
    """扫描插件目录或单个 Python 文件并返回 AuditReport。"""
    target = Path(path)
    pol = policy or Policy()
    allow_set = set(adapter_allow)
    findings: list[Finding] = []
    capabilities: set[str] = set()

    if not target.exists():
        findings.append(
            Finding(
                rule_id="IO-001",
                severity="HARD_BLOCK",
                file=str(target),
                message=f"扫描目标不存在：{target}",
            )
        )
        return AuditReport(
            target=str(target),
            findings=findings,
            capabilities=[],
            verdict="block",
        )

    if target.is_file():
        files = [target]
        base_dir = target.parent
        local_modules: set[str] = set()
    else:
        base_dir = target
        local_modules = _collect_local_modules(target)
        files = sorted(
            p for p in target.rglob("*") if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(target).parts)
        )

    for file_path in files:
        rel_name = file_path.relative_to(base_dir).as_posix()

        if file_path.suffix.lower() in BINARY_EXTENSIONS:
            findings.append(
                Finding(
                    rule_id="BIN-001",
                    severity="HARD_BLOCK",
                    file=rel_name,
                    message=f"检测到不允许的二进制/可执行文件：{rel_name}",
                    fix_hint="请移除 .so/.pyd/.dll/.exe 文件，仅保留纯 Python 源码与必要资源。",
                )
            )
            continue

        if file_path.suffix.lower() != ".py":
            continue

        try:
            source = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(
                Finding(
                    rule_id="SYN-001",
                    severity="HARD_BLOCK",
                    file=rel_name,
                    message=f"无法按 UTF-8 读取源文件：{exc}",
                )
            )
            continue

        lines = source.splitlines()
        try:
            tree = ast.parse(source, filename=rel_name)
        except SyntaxError as exc:
            line_no = exc.lineno or 0
            findings.append(
                Finding(
                    rule_id="SYN-001",
                    severity="HARD_BLOCK",
                    file=rel_name,
                    line=line_no,
                    col=exc.offset or 0,
                    snippet=_get_snippet(lines, line_no),
                    message=f"Python 语法错误：{exc.msg}",
                    fix_hint="请修复语法错误后重新扫描。",
                )
            )
            continue

        visitor = _PluginASTVisitor(
            rel_file=rel_name,
            lines=lines,
            policy=pol,
            adapter_allow=allow_set,
            local_modules=local_modules,
        )
        visitor.visit(tree)
        findings.extend(visitor.findings)
        capabilities.update(visitor.capabilities)

    has_block = any(f.severity in {"HARD_BLOCK", "POLICY_BLOCK"} for f in findings)
    return AuditReport(
        target=str(target),
        findings=findings,
        capabilities=sorted(capabilities),
        verdict="block" if has_block else "pass",
    )
