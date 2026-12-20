"""事务化插件安装器：静态扫描门禁、差异预览、备份快照、沙箱自检与自动回滚。"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters import Adapter
from .ast_scan import SKIP_DIRS, scan_path
from .models import AuditReport
from .policy import Policy
from .sandbox import SandboxBackend, SubprocessAuditBackend


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _snapshot_tree(root: Path) -> dict[str, str]:
    """生成相对路径 -> sha256 映射。"""
    if not root.exists():
        return {}
    manifest: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        manifest[rel.as_posix()] = _sha256_file(item)
    return manifest


def _compute_diff(
    src_dir: Path,
    dest_dir: Path,
    old_caps: list[str],
    new_caps: list[str],
) -> dict[str, Any]:
    old_manifest = _snapshot_tree(dest_dir)
    new_manifest = _snapshot_tree(src_dir)

    old_keys = set(old_manifest)
    new_keys = set(new_manifest)

    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    changed = sorted(k for k in (old_keys & new_keys) if old_manifest[k] != new_manifest[k])

    old_cap_set = set(old_caps)
    new_cap_set = set(new_caps)
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "capabilities": {
            "old": sorted(old_cap_set),
            "new": sorted(new_cap_set),
            "added": sorted(new_cap_set - old_cap_set),
            "removed": sorted(old_cap_set - new_cap_set),
        },
    }


def _create_backup(dest_dir: Path) -> Path:
    """将旧版 dest_dir 快照到同级 .backup-<时间戳> 并写入 sha256 清单。"""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup_dir = dest_dir.parent / f"{dest_dir.name}.backup-{timestamp}"
    backup_data = backup_dir / "content"
    shutil.copytree(dest_dir, backup_data, ignore=shutil.ignore_patterns(*SKIP_DIRS))
    manifest = _snapshot_tree(backup_data)
    (backup_dir / "manifest.json").write_text(
        json.dumps(
            {
                "created_at": timestamp,
                "source": str(dest_dir),
                "files": manifest,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return backup_dir


def _atomic_replace(src_dir: Path, dest_dir: Path) -> None:
    """通过同级临时目录 rename 实现原子替换。"""
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    stage_dir = dest_dir.parent / f".{dest_dir.name}.stage-{timestamp}"
    old_dir = dest_dir.parent / f".{dest_dir.name}.old-{timestamp}"

    shutil.copytree(src_dir, stage_dir, ignore=shutil.ignore_patterns(*SKIP_DIRS))
    moved_old = False
    try:
        if dest_dir.exists():
            dest_dir.rename(old_dir)
            moved_old = True
        stage_dir.rename(dest_dir)
    except Exception:
        if moved_old and old_dir.exists() and not dest_dir.exists():
            old_dir.rename(dest_dir)
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise
    else:
        if moved_old and old_dir.exists():
            shutil.rmtree(old_dir, ignore_errors=True)


def _restore_backup(backup_dir: Path | None, dest_dir: Path) -> None:
    if dest_dir.exists():
        shutil.rmtree(dest_dir, ignore_errors=True)
    if backup_dir is not None:
        content_dir = backup_dir / "content"
        if content_dir.exists():
            shutil.copytree(content_dir, dest_dir)


def _run_full_scan(plugin_dir: Path, policy: Policy, adapter: Adapter) -> AuditReport:
    report = scan_path(plugin_dir, policy=policy, adapter_allow=adapter.allow)
    if adapter.metadata_validator is not None and plugin_dir.is_dir():
        meta_findings = adapter.metadata_validator(plugin_dir)
        report.findings.extend(meta_findings)
        if any(f.severity in {"HARD_BLOCK", "POLICY_BLOCK"} for f in meta_findings):
            report.verdict = "block"
    return report


def transactional_install(
    src_dir: str | Path,
    dest_dir: str | Path,
    policy: Policy,
    adapter: Adapter | str,
    approve: bool = False,
    run_sandbox: bool = True,
    sandbox_backend: SandboxBackend | None = None,
) -> dict[str, Any]:
    """执行事务化安装：扫描门禁 -> diff 预览 -> 批准后快照替换 -> 沙箱自检与回滚。"""
    if isinstance(adapter, str):
        from .adapters import get_adapter

        adapter = get_adapter(adapter)
    src = Path(src_dir).resolve()
    dest = Path(dest_dir).resolve()

    report = _run_full_scan(src, policy, adapter)
    old_caps: list[str] = []
    if dest.is_dir():
        old_report = _run_full_scan(dest, policy, adapter)
        old_caps = old_report.capabilities

    diff = _compute_diff(src, dest, old_caps, report.capabilities)

    # 门禁检查：HARD_BLOCK 或（standard/strict 下 POLICY_BLOCK）直接拒绝不进沙箱
    has_hard_block = any(f.severity == "HARD_BLOCK" for f in report.findings)
    has_policy_block = any(f.severity == "POLICY_BLOCK" for f in report.findings)
    rejected = has_hard_block or (policy.profile in {"standard", "strict"} and has_policy_block)

    if rejected:
        return {
            "report": report,
            "diff": diff,
            "installed": False,
            "rolled_back": False,
            "backup": None,
        }

    # 默认不写任何文件，仅返回预览结果
    if not approve:
        return {
            "report": report,
            "diff": diff,
            "installed": False,
            "rolled_back": False,
            "backup": None,
        }

    backup_dir: Path | None = None
    if dest.exists():
        backup_dir = _create_backup(dest)

    try:
        _atomic_replace(src, dest)
    except Exception:
        _restore_backup(backup_dir, dest)
        return {
            "report": report,
            "diff": diff,
            "installed": False,
            "rolled_back": backup_dir is not None,
            "backup": str(backup_dir) if backup_dir else None,
        }

    if run_sandbox and (dest / adapter.entry).is_file():
        backend: SandboxBackend = sandbox_backend or SubprocessAuditBackend()
        sbx_result = backend.run(dest, entry=adapter.entry)
        report.sandbox = sbx_result
        if not sbx_result.get("ok", False):
            _restore_backup(backup_dir, dest)
            report.verdict = "block"
            return {
                "report": report,
                "diff": diff,
                "installed": False,
                "rolled_back": True,
                "backup": str(backup_dir) if backup_dir else None,
            }

    return {
        "report": report,
        "diff": diff,
        "installed": True,
        "rolled_back": False,
        "backup": str(backup_dir) if backup_dir else None,
    }
