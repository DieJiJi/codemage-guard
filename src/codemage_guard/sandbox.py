"""子进程审计钩子沙箱后端：用于插件顶层导入烟雾测试（非容器隔离）。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Protocol


class SandboxBackend(Protocol):
    """沙箱后端协议。"""

    def run(self, plugin_dir: str | Path, entry: str = "main.py", timeout: int = 10) -> dict[str, Any]:
        """在受限环境中导入插件入口并返回结果字典。"""
        ...


# 在子进程中执行的引导脚本：先安装 sys.addaudithook，再用 spec_from_file_location 导入入口。
_SANDBOX_RUNNER = r"""
import importlib.util
import json
import os
import sys
import traceback
from pathlib import Path

config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
plugin_dir = Path(config["plugin_dir"]).resolve()
sandbox_dir = Path(config["sandbox_dir"]).resolve()
entry_path = Path(config["entry_path"]).resolve()
result_path = Path(config["result_path"]).resolve()

# 仅允许读取插件目录、沙箱临时目录及 Python 运行时只读目录
read_roots = [plugin_dir, sandbox_dir]
for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, getattr(sys, "base_exec_prefix", sys.prefix)):
    if p:
        rp = Path(p).resolve()
        if rp not in read_roots:
            read_roots.append(rp)

# Linux 下尽力设置基础 resource 限额
try:
    import resource  # type: ignore

    mem_limit = 256 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem_limit, mem_limit))
    cpu_limit = max(1, int(config.get("timeout", 10)))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
except Exception:
    pass

violations = []

def _is_under(target: Path, roots: list[Path]) -> bool:
    for root in roots:
        try:
            target.relative_to(root)
            return True
        except ValueError:
            continue
    return False

def _is_write_mode(mode) -> bool:
    if isinstance(mode, int):
        write_flags = getattr(os, "O_WRONLY", 1) | getattr(os, "O_RDWR", 2) | getattr(os, "O_CREAT", 64) | getattr(os, "O_TRUNC", 512) | getattr(os, "O_APPEND", 1024)
        return bool(mode & write_flags)
    if isinstance(mode, str):
        return any(ch in mode for ch in ("w", "a", "x", "+"))
    return False

def _record_and_block(event: str, detail: str) -> None:
    msg = f"{event}: {detail}"
    violations.append(msg)
    raise PermissionError(f"Sandbox audit blocked {msg}")

def _audit_hook(event: str, args: tuple) -> None:
    if event == "open":
        path_arg = args[0] if len(args) >= 1 else None
        mode_arg = args[1] if len(args) >= 2 else "r"
        if isinstance(path_arg, int) or path_arg is None:
            return
        try:
            raw_path = os.fsdecode(path_arg)
            resolved = Path(raw_path).resolve()
        except Exception:
            return
        # 始终允许写入 result_path 以便回传结果
        if resolved == result_path:
            return
        if _is_write_mode(mode_arg):
            if not _is_under(resolved, [sandbox_dir]):
                _record_and_block(event, f"write denied -> {resolved}")
        else:
            if not _is_under(resolved, read_roots):
                _record_and_block(event, f"read denied -> {resolved}")
    elif event in ("socket.connect", "socket.bind", "socket.sendto", "socket.getaddrinfo"):
        _record_and_block(event, f"network blocked {args!r}")
    elif event in ("subprocess.Popen", "os.system", "os.popen", "os.exec", "os.posix_spawn", "os.spawn", "os.remove", "os.unlink", "os.rmdir", "os.rename", "os.symlink", "os.link", "os.chmod", "os.startfile", "os.truncate", "shutil.rmtree", "shutil.copyfile", "shutil.move") or event.startswith("winreg."):
        _record_and_block(event, f"process blocked {args!r}")

sys.dont_write_bytecode = True
sys.addaudithook(_audit_hook)

error_text = ""
try:
    sys.path.insert(0, str(plugin_dir))
    spec = importlib.util.spec_from_file_location("codemage_sandbox_entry", str(entry_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {entry_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
except BaseException as exc:
    error_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))

payload = {
    "violations": violations,
    "error": error_text,
}
result_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
if error_text:
    sys.stderr.write(error_text)
    sys.exit(1)
sys.exit(0)
"""


def _build_minimal_env() -> dict[str, str]:
    """仅保留最小必要环境变量，避免向插件泄露敏感配置。"""
    allow_keys = ("PATH", "SystemRoot", "TEMP", "TMP")
    return {k: os.environ[k] for k in allow_keys if k in os.environ}


class SubprocessAuditBackend:
    """基于独立子进程和 sys.addaudithook 的烟雾测试沙箱。"""

    def run(
        self,
        plugin_dir: str | Path,
        entry: str = "main.py",
        timeout: int = 10,
    ) -> dict[str, Any]:
        """在受限子进程中导入插件入口文件并收集审计违规记录。"""
        pdir = Path(plugin_dir).resolve()
        entry_path = (pdir / entry).resolve()
        if not entry_path.is_file():
            return {
                "ok": False,
                "exit_code": None,
                "stdout": "",
                "stderr": f"入口文件不存在：{entry_path}",
                "violations": [],
                "timed_out": False,
            }

        with tempfile.TemporaryDirectory(prefix="codemage_sbx_") as tmp:
            sandbox_dir = Path(tmp).resolve()
            runner_path = sandbox_dir / "_runner.py"
            config_path = sandbox_dir / "_config.json"
            result_path = sandbox_dir / "_result.json"

            runner_path.write_text(_SANDBOX_RUNNER, encoding="utf-8")
            config_path.write_text(
                json.dumps(
                    {
                        "plugin_dir": str(pdir),
                        "sandbox_dir": str(sandbox_dir),
                        "entry_path": str(entry_path),
                        "result_path": str(result_path),
                        "timeout": timeout,
                    }
                ),
                encoding="utf-8",
            )

            proc = subprocess.Popen(
                [sys.executable, "-I", str(runner_path), str(config_path)],
                cwd=str(sandbox_dir),
                env=_build_minimal_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )

            timed_out = False
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                stdout, stderr = proc.communicate()

            violations: list[str] = []
            if result_path.is_file():
                try:
                    data = json.loads(result_path.read_text(encoding="utf-8"))
                    if isinstance(data.get("violations"), list):
                        violations = [str(v) for v in data["violations"]]
                except Exception:
                    pass

            exit_code = proc.returncode
            ok = (not timed_out) and (exit_code == 0) and (not violations)
            return {
                "ok": ok,
                "exit_code": exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "violations": violations,
                "timed_out": timed_out,
            }
