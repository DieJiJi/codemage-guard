"""codemage-guard 单元测试（unittest 风格，同时兼容 pytest 直接运行）。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from codemage_guard.adapters import get_adapter
from codemage_guard.ast_scan import scan_path
from codemage_guard.cli import main as cli_main
from codemage_guard.installer import transactional_install
from codemage_guard.policy import Policy
from codemage_guard.report import render_json, render_text
from codemage_guard.sandbox import SubprocessAuditBackend


class TestCodemageGuard(unittest.TestCase):
    """覆盖静态扫描、适配器、沙箱、安装回滚与 CLI 的核心测试用例。"""

    def _make_plugin(self, root: Path, files: dict[str, str | bytes]) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                fp.write_bytes(content)
            else:
                fp.write_text(content, encoding="utf-8")
        return root

    def test_normal_plugin_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "ok_plugin",
                {
                    "main.py": (
                        "import json\n"
                        "import re\n"
                        "from urllib.parse import urlparse\n"
                        "def hello(name: str) -> str:\n"
                        "    return json.dumps({'msg': f'hi {name}'})\n"
                    )
                },
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "pass")
            self.assertEqual(report.findings, [])
            self.assertEqual(report.schema_version, "1.0")
            text = render_text(report)
            parsed = json.loads(render_json(report))
            self.assertIn("PASS", text)
            self.assertEqual(parsed["verdict"], "pass")

    def test_subprocess_hard_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "bad_subproc",
                {"main.py": "import subprocess\nsubprocess.Popen(['echo', 'hi'])\n"},
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "block")
            imp = [f for f in report.findings if f.rule_id == "IMP-001"]
            self.assertTrue(imp)
            self.assertEqual(imp[0].severity, "HARD_BLOCK")
            self.assertIn("process", report.capabilities)

    def test_dunder_import_and_getattr_bypass_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "bad_import",
                {
                    "main.py": (
                        "m = __import__('os')\n"
                        "fn = getattr(m, 'sys' + 'tem')\n"
                        "fn2 = getattr(m, 'system')\n"
                    )
                },
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "block")
            ref2 = [f for f in report.findings if f.rule_id == "REF-002"]
            self.assertGreaterEqual(len(ref2), 3)
            self.assertTrue(all(f.severity == "HARD_BLOCK" for f in ref2))

    def test_reflection_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "bad_ref",
                {"main.py": "x = ().__class__.__base__.__subclasses__()\n"},
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "block")
            ref1 = [f for f in report.findings if f.rule_id == "REF-001"]
            self.assertGreaterEqual(len(ref1), 2)
            self.assertTrue(all(f.severity == "HARD_BLOCK" for f in ref1))

    def test_os_dangerous_and_sys_modules_write_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "bad_os_sys",
                {
                    "main.py": (
                        "import os\n"
                        "import sys\n"
                        "os.system('dir')\n"
                        "sys.modules['fake'] = None\n"
                    )
                },
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "block")
            call1 = [f for f in report.findings if f.rule_id == "CALL-001"]
            self.assertEqual(len(call1), 2)
            self.assertTrue(all(f.severity == "HARD_BLOCK" for f in call1))
            self.assertIn("process", report.capabilities)

    def test_unknown_module_policy_block_and_audit_warn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "req_plugin",
                {"main.py": "import requests\n"},
            )
            std_report = scan_path(pdir, Policy(profile="standard"))
            self.assertEqual(std_report.verdict, "block")
            imp2 = [f for f in std_report.findings if f.rule_id == "IMP-002"]
            self.assertTrue(imp2)
            self.assertEqual(imp2[0].severity, "POLICY_BLOCK")
            self.assertIn("httpx", imp2[0].fix_hint)
            self.assertIn("--allow requests", imp2[0].allow_hint)
            self.assertIn("network", std_report.capabilities)

            audit_report = scan_path(pdir, Policy(profile="audit"))
            self.assertEqual(audit_report.verdict, "pass")
            imp2_audit = [f for f in audit_report.findings if f.rule_id == "IMP-002"]
            self.assertEqual(imp2_audit[0].severity, "WARN")

    def test_open_write_capability_warn_and_configurable_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "fs_plugin",
                {
                    "main.py": (
                        "def run():\n"
                        "    with open('a.txt', 'r') as f:\n"
                        "        data = f.read()\n"
                        "    with open('b.txt', 'w') as f:\n"
                        "        f.write(data)\n"
                    )
                },
            )
            warn_report = scan_path(pdir, Policy())
            self.assertEqual(warn_report.verdict, "pass")
            self.assertIn("fs_write", warn_report.capabilities)
            self.assertIn("fs_read", warn_report.capabilities)
            write_findings = [
                f for f in warn_report.findings if f.rule_id == "CALL-002" and "fs_write" in f.capabilities
            ]
            self.assertEqual(write_findings[0].severity, "WARN")

            block_policy = Policy(capability_actions={"fs_write": "block", "fs_read": "allow"})
            block_report = scan_path(pdir, block_policy)
            self.assertEqual(block_report.verdict, "block")

    def test_binary_file_hard_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "bin_plugin",
                {
                    "main.py": "x = 1\n",
                    "native.dll": b"MZ\x00\x00",
                },
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "block")
            bin_findings = [f for f in report.findings if f.rule_id == "BIN-001"]
            self.assertTrue(bin_findings)
            self.assertEqual(bin_findings[0].severity, "HARD_BLOCK")

    def test_base64_eval_and_env_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "obf_plugin",
                {
                    "main.py": (
                        "import base64\n"
                        "import os\n"
                        "token = os.getenv('API_TOKEN')\n"
                        "payload = '" + ("A" * 68) + "'\n"
                        "eval(base64.b64decode(payload))\n"
                    )
                },
            )
            report = scan_path(pdir, Policy())
            self.assertEqual(report.verdict, "block")
            self.assertIn("env_read", report.capabilities)
            self.assertTrue(any(f.rule_id == "CALL-003" for f in report.findings))
            self.assertTrue(any(f.rule_id == "ENV-001" for f in report.findings))

    def test_astrbot_adapter_metadata_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "astr_plugin",
                {
                    "main.py": "import httpx\n",
                    "metadata.yaml": "desc: demo\n  nested: bad\n",
                },
            )
            adapter = get_adapter("astrbot")
            report = scan_path(pdir, Policy(), adapter_allow=adapter.allow)
            self.assertEqual(report.verdict, "pass")
            meta_findings = adapter.metadata_validator(pdir)  # type: ignore[misc]
            self.assertTrue(any(f.rule_id == "META-002" for f in meta_findings))
            self.assertTrue(any(f.rule_id == "META-003" for f in meta_findings))

    def test_sandbox_normal_import_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "sbx_ok",
                {"main.py": "import json\nVALUE = json.dumps({'ok': True})\n"},
            )
            res = SubprocessAuditBackend().run(pdir, entry="main.py", timeout=5)
            self.assertTrue(res["ok"], msg=res)
            self.assertEqual(res["exit_code"], 0)
            self.assertFalse(res["timed_out"])
            self.assertEqual(res["violations"], [])

    def test_sandbox_blocks_reading_external_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret = base / "secret.txt"
            secret.write_text("top-secret", encoding="utf-8")
            pdir = self._make_plugin(
                base / "sbx_read_ext",
                {"main.py": f"DATA = open(r'{secret}', 'r', encoding='utf-8').read()\n"},
            )
            res = SubprocessAuditBackend().run(pdir, entry="main.py", timeout=5)
            self.assertFalse(res["ok"])
            self.assertTrue(res["violations"], msg=res)
            self.assertIn("read denied", res["violations"][0])

    def test_sandbox_infinite_loop_times_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = self._make_plugin(
                Path(tmp) / "sbx_loop",
                {"main.py": "while True:\n    pass\n"},
            )
            res = SubprocessAuditBackend().run(pdir, entry="main.py", timeout=1)
            self.assertFalse(res["ok"])
            self.assertTrue(res["timed_out"])

    def test_install_without_approve_does_not_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = self._make_plugin(base / "src", {"main.py": "import json\nX = 1\n"})
            dest = base / "dest"
            res = transactional_install(
                src,
                dest,
                policy=Policy(),
                adapter=get_adapter("generic"),
                approve=False,
            )
            self.assertFalse(res["installed"])
            self.assertFalse(res["rolled_back"])
            self.assertIsNone(res["backup"])
            self.assertFalse(dest.exists())
            self.assertIn("main.py", res["diff"]["added"])

    def test_install_rollback_on_sandbox_failure_and_capability_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret = base / "outside.txt"
            secret.write_text("no-touch", encoding="utf-8")

            # 旧版正常插件（无敏感能力）
            dest = self._make_plugin(
                base / "dest",
                {"main.py": "VERSION = 'old'\n"},
            )
            # 新版静态扫描可通过（open 读为 INFO，os.getenv 为 WARN），但沙箱导入时越权读外部文件失败
            src = self._make_plugin(
                base / "src",
                {
                    "main.py": (
                        "import os\n"
                        "VERSION = 'new'\n"
                        "TOKEN = os.getenv('X')\n"
                        f"LEAK = open(r'{secret}', 'r', encoding='utf-8').read()\n"
                    )
                },
            )
            res = transactional_install(
                src,
                dest,
                policy=Policy(),
                adapter=get_adapter("generic"),
                approve=True,
                run_sandbox=True,
            )
            self.assertFalse(res["installed"])
            self.assertTrue(res["rolled_back"])
            self.assertIsNotNone(res["backup"])
            self.assertTrue(Path(res["backup"]).exists())
            self.assertTrue((Path(res["backup"]) / "manifest.json").is_file())
            # 确认旧版内容已恢复
            self.assertIn("VERSION = 'old'", (dest / "main.py").read_text(encoding="utf-8"))
            # 确认能力 diff 记录了新增 env_read 与 fs_read
            cap_diff = res["diff"]["capabilities"]
            self.assertIn("env_read", cap_diff["added"])
            self.assertIn("fs_read", cap_diff["added"])

    def test_cli_scan_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_dir = self._make_plugin(Path(tmp) / "ok", {"main.py": "import math\n"})
            bad_dir = self._make_plugin(Path(tmp) / "bad", {"main.py": "import subprocess\n"})
            self.assertEqual(cli_main(["scan", str(ok_dir), "--json"]), 0)
            self.assertEqual(cli_main(["scan", str(bad_dir), "--json"]), 2)


if __name__ == "__main__":
    unittest.main()


class NeonP0Tests(unittest.TestCase):
    def test_pyc_and_frame_and_gc_blocked(self) -> None:
        import tempfile
        from pathlib import Path
        from codemage_guard.ast_scan import scan_path
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "main.py").write_text("import gc\nx = (lambda: 0).__code__\n", encoding="utf-8")
            (d / "__pycache__").mkdir()
            (d / "__pycache__" / "main.cpython-313.pyc").write_bytes(b"\x00")
            r = scan_path(d)
            self.assertEqual(r.verdict, "block")
            rules = {f.rule_id for f in r.findings}
            self.assertIn("BIN-001", rules)
            self.assertIn("IMP-001", rules)
