# codemage-guard

<!-- license-switch:badge:start -->
![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-black.svg)
<!-- license-switch:badge:end -->

独立插件代码审查层：基于纯 Python 标准库（零第三方依赖，Python >= 3.11），为插件提供**静态 AST 扫描门禁**、**子进程审计钩子烟雾测试**以及**事务化安装与自动回滚**能力。

## 定位说明

`codemage-guard` 的定位是**安装前代码门禁（Gate）+ 轻量烟雾测试（Smoke Test）**，**并非**容器级或操作系统级安全隔离方案。

- 静态扫描用于在导入/执行前拦截显式高危模式、危险反射、可疑混淆与未授权依赖；
- `SubprocessAuditBackend` 使用独立子进程、`sys.addaudithook`、最小环境变量、临时工作目录与超时终止做行为烟雾测试，不能替代 Docker、VM、seccomp、AppArmor 或 Windows Job Object/AppContainer 等强隔离环境；
- 生产环境处理不可信代码时，应结合容器隔离、最小权限账户与人工代码审计使用。

## 威胁模型

### 本工具尝试拦截的风险
- 显式导入高危系统/序列化/执行模块（如 `subprocess`、`ctypes`、`cffi`、`pickle`、`marshal`、`socket`、`shutil`、`multiprocessing` 等）
- 调用 `os`/`sys` 上的危险属性（如 `os.system`、`os.popen`、`os.exec*`、`os.spawn*`、`os.remove`、`os.unlink`、`os.rmdir`、`os.rename` 以及写入 `sys.modules`）
- 危险反射与动态代码执行（`__subclasses__`、`__globals__`、`__builtins__`、`__base__`、`__bases__`、`__mro__`、`__import__`、`eval`、`exec`、`compile`、危险或动态拼接的 `getattr`）
- 可疑混淆（如 `base64` 解码结果直接传入 `eval`/`exec`，或可疑变量名承载长 Base64 字符串）
- 未授权第三方/未知模块导入与二进制可执行文件（`.so`、`.pyd`、`.dll`、`.exe`）
- 文件写入、环境变量读取等敏感能力声明与策略管控
- 插件顶层导入阶段越权读取外部文件、发起网络连接、创建子进程或死循环

### 本工具不保证防御的风险
- 针对 CPython 内部实现或 C 扩展的逃逸攻击
- 高度混淆但完全绕过静态规则的逻辑炸弹
- 在入口导入后、仅在特定运行时回调路径触发的恶意行为
- 完整替代 OS 级网络防火墙、磁盘配额或内存硬隔离（Linux 下仅尽力设置 `resource` 限额）

## 安装与运行

无需安装第三方依赖，可直接使用 `PYTHONPATH=src` 运行，或通过标准打包工具进行本地安装：

```bash
pip install .
```

安装后可使用命令行入口 `codemage-guard`，也可直接运行：

```bash
python -m codemage_guard.cli --help
```

## 用法

### 1. 静态扫描 (`scan`)

```bash
codemage-guard scan ./my_plugin --adapter generic --profile standard
codemage-guard scan ./my_plugin --adapter astrbot --profile strict --allow foo,bar --json
```

退出码：
- `0`：通过（`verdict=pass`）
- `2`：拦截（`verdict=block`）

### 2. 沙箱烟雾测试 (`sandbox`)

```bash
codemage-guard sandbox ./my_plugin --entry main.py --timeout 10 --json
```

### 3. 事务化安装 (`install`)

默认不写入目标目录（`approve=False`），仅输出静态扫描结果、文件差异和能力差异预览：

```bash
codemage-guard install ./src_plugin ./dest_plugin --adapter astrbot --profile standard
```

确认后加上 `--approve` 执行备份、原子替换和沙箱自检；若沙箱自检失败，自动回滚到快照版本：

```bash
codemage-guard install ./src_plugin ./dest_plugin --adapter astrbot --profile standard --approve
```

## 策略配置

核心策略由 `Policy`（位于 `codemage_guard.policy`）控制：

- `profile`：
  - `standard`（默认）：`HARD_BLOCK` 与 `POLICY_BLOCK` 均导致拦截；
  - `strict`：与 `standard` 相同，并将敏感能力（如默认配置外的策略）按更严格标准执行；
  - `audit`：将 `POLICY_BLOCK` 降级为 `WARN` 便于审计盘点，`HARD_BLOCK` 仍拦截。
- `extra_allow`：额外允许导入的模块名集合（如 `--allow mylib,utils`）。
- `unsafe_allow`：显式放行的硬拦截模块名集合（请谨慎使用，仅在 Python API 中配置）。
- `capability_actions`：按能力名控制动作（`"block"` / `"warn"` / `"allow"`），支持的能力包括：
  - `network`：`httpx`、`aiohttp`、`requests`、`urllib.request`、`socket`
  - `fs_write`：`open(...)` 写模式（默认 `warn`，可设为 `block`）
  - `fs_read`：`open(...)` 读模式（默认 `info`/`allow`）
  - `env_read`：`os.environ`、`os.getenv`（默认 `warn`）
  - `process`：`subprocess`、`os.system` 等

## 适配器扩展

内置适配器位于 `codemage_guard.adapters.ADAPTERS`：

- `generic`：无额外允许模块，可选入口 `main.py`。
- `astrbot`：额外允许 `{"astrbot", "httpx", "aiohttp", "PIL", "yaml"}`，并对 `metadata.yaml` 进行极简扁平 `key: value` 解析（不支持的 YAML 语法或缺 `name` 字段时发出 `WARN`）。

扩展自定义适配器时，只需构造 `Adapter` 实例并注册到 `ADAPTERS` 字典中即可（指定 `name`、`allow_modules`、`entry` 及可选 `metadata_validator`）。

## 与 CodeMage 的关系

`codemage-guard` 的门禁分层与能力审计理念**灵感来源于 CodeMage**，但本项目为完全独立的从零实现，**无任何代码复用**，且不依赖任何第三方库。

## 测试

项目测试位于 `tests/test_guard.py`，采用标准库 `unittest` 风格编写，可同时被 `pytest` 和 `python -m unittest` 运行：

```bash
python -m unittest discover -s tests -v
# 或
pytest
```

## 许可

MIT License
