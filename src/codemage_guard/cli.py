"""codemage-guard 命令行入口。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapters import ADAPTERS, get_adapter
from .ast_scan import scan_path
from .installer import transactional_install
from .policy import Policy
from .report import render_json, render_text
from .sandbox import SubprocessAuditBackend


def _parse_allow_list(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {item.strip() for item in raw.split(",") if item.strip()}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codemage-guard",
        description="独立插件代码审查层：静态扫描、沙箱烟雾测试与事务化安装。",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="静态扫描插件目录或文件")
    scan_cmd.add_argument("path", help="待扫描插件目录或 .py 文件路径")
    scan_cmd.add_argument("--adapter", choices=sorted(ADAPTERS), default="generic", help="适配器名称")
    scan_cmd.add_argument("--profile", choices=("standard", "strict", "audit"), default="standard", help="审查策略档位")
    scan_cmd.add_argument("--allow", default="", help="额外允许的模块列表，逗号分隔")
    scan_cmd.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")

    install_cmd = sub.add_parser("install", help="事务化安装插件（默认预览，--approve 执行写入）")
    install_cmd.add_argument("src", help="源插件目录")
    install_cmd.add_argument("dest", help="目标插件目录")
    install_cmd.add_argument("--approve", action="store_true", help="确认执行快照与原子替换安装")
    install_cmd.add_argument("--adapter", choices=sorted(ADAPTERS), default="generic", help="适配器名称")
    install_cmd.add_argument("--profile", choices=("standard", "strict", "audit"), default="standard", help="审查策略档位")
    install_cmd.add_argument("--allow", default="", help="额外允许的模块列表，逗号分隔")
    install_cmd.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")

    sbx_cmd = sub.add_parser("sandbox", help="在审计钩子沙箱中烟雾测试插件入口")
    sbx_cmd.add_argument("path", help="插件目录路径")
    sbx_cmd.add_argument("--entry", default="main.py", help="入口文件名（默认 main.py）")
    sbx_cmd.add_argument("--timeout", type=int, default=10, help="超时秒数（默认 10）")
    sbx_cmd.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI 主函数。"""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        adapter = get_adapter(args.adapter)
        policy = Policy(profile=args.profile, extra_allow=_parse_allow_list(args.allow))
        target = Path(args.path)
        report = scan_path(target, policy=policy, adapter_allow=adapter.allow)
        if adapter.metadata_validator is not None and target.is_dir():
            meta_findings = adapter.metadata_validator(target)
            report.findings.extend(meta_findings)
            if any(f.severity in {"HARD_BLOCK", "POLICY_BLOCK"} for f in meta_findings):
                report.verdict = "block"
        if args.as_json:
            print(render_json(report))
        else:
            print(render_text(report))
        return 2 if report.verdict == "block" else 0

    if args.command == "install":
        adapter = get_adapter(args.adapter)
        policy = Policy(profile=args.profile, extra_allow=_parse_allow_list(args.allow))
        result = transactional_install(
            args.src,
            args.dest,
            policy=policy,
            adapter=adapter,
            approve=args.approve,
            run_sandbox=True,
        )
        report = result["report"]
        if args.as_json:
            payload = {
                "report": report.to_dict(),
                "diff": result["diff"],
                "installed": result["installed"],
                "rolled_back": result["rolled_back"],
                "backup": result["backup"],
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(render_text(report))
            diff = result["diff"]
            print(f"文件变更: +{len(diff['added'])} -{len(diff['removed'])} ~{len(diff['changed'])}")
            cap_diff = diff["capabilities"]
            print(f"能力变更: +{cap_diff['added']} -{cap_diff['removed']}")
            print(f"已安装: {result['installed']} | 已回滚: {result['rolled_back']} | 备份: {result['backup']}")
        return 2 if report.verdict == "block" else 0

    if args.command == "sandbox":
        backend = SubprocessAuditBackend()
        result = backend.run(args.path, entry=args.entry, timeout=args.timeout)
        if args.as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            status = "PASS" if result["ok"] else "FAIL"
            print(f"沙箱结论: {status} (exit_code={result['exit_code']}, timed_out={result['timed_out']})")
            for v in result["violations"]:
                print(f"  [VIOLATION] {v}")
            if result["stderr"]:
                print(result["stderr"].strip())
        return 0 if result["ok"] else 2

    parser.print_help(sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
