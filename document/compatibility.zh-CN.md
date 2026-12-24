# IDAnalysister 3.0 兼容性

[English](compatibility.md) · [用户手册](user_manual.zh-CN.md)

[3.0 公开接口清单](../tests/contracts/api-v3.json)覆盖 Python 接口和扩展。测试继续对照 1.x 和 2.x 的公开名称和签名。[本地项目](project-v3.zh-CN.md)采用独立版本，需要 v3 读取器。旧调用报告版本保持不变。下方矩阵记录 2.0 的原验证范围，本版参见[3.0 评测](../benchmarks/README.zh-CN.md)。

3.0 在 Windows x64 上用 Python 3.13 和 IDA 9.4 无界面环境验证原生集成，并用 Python 3.13 和 3.14 检查离线功能。这轮没有实测 IDA 9.3、Linux、macOS 或逐项手动操作桌面菜单。工作量统计来自固定样例，未测量多人复核时间。

## 检查当前会话

在 IDA 打开数据库后，从主线程运行下列示例。也可以在独立 Python 环境检查离线安装。默认检查不会打开数据库或尝试加载反编译器授权。

```python
from idanalysister import API_VERSION, REPORT_SCHEMA_VERSION, __version__, check_compatibility

print(__version__, API_VERSION, REPORT_SCHEMA_VERSION)
runtime = check_compatibility()
print(runtime.compatible, runtime.issues, runtime.processor, runtime.bits)
print(runtime.ui_available, runtime.hexrays_available)
```

`compatible` 表示当前会话满足 x86、x64 或小端 AArch64 指令分析的最低接口要求。AArch64 主要覆盖有界的整数场景，大端 Arm 报告 `unsupported_endianness`。它无法核实每个函数原型、代码质量以及全部 SDK 调用行为。离线 Python 通常报告 `ida_unavailable`，仍可运行离线示例和测试。`unsupported_ida` 表示内核版本过旧或无法识别。出现 `unsupported_processor` 或 `unsupported_bitness` 时请检查处理器和位数。以 `missing_api:` 开头的诊断会列出缺少必要入口的模块。

`ui_available` 要求桌面版 IDA 以及原生选择窗口、表单、菜单动作和定时器接口。默认的 `hexrays_available` 为 `None`，在兼容环境中显式调用 `check_compatibility(probe_hexrays=True)` 才会尝试初始化反编译器。指令分析无需这两项可选功能。

## 稳定接口

- 从 `idanalysister` 或 [`idanalysister.extensions`](extensions.zh-CN.md) 导入公开名称。两个模块的 `__all__` 清单界定支持范围。内部模块和私有属性可能变化，请避免直接调用界面内部控制器或改写运行中的任务。
- `__version__` 表示安装版本，`API_VERSION` 为主、次版本整数组成的二元组。2.0 保留文档中的 1.x 公开导入方式和调用形式。处理器支持与可移植历史采用独立版本约定。后续版本可增加可选参数和结果属性。请按名称识别枚举，对不认识的诊断保守处理。
- `REPORT_SCHEMA_VERSION` 独立表示序列化格式版本。JSON 根对象沿用 `schema_version=1`。读取时忽略附加字段，CSV 按列名读取。1.0 增加 `evidence_level`，旧报告可能缺少该字段，不能据此判为已证实。HTML 供人工阅读。
- 无效设置会按场景抛出 `ValueError`、`TypeError` 或 `ConventionError`。证据不足会返回 `Unknown` 和具名诊断。批量分析还应检查 `complete`、`cancelled` 和 `failures`。使用上下文管理器可及时释放 IDB 观察器。
- [Python 接口清单](../tests/contracts/api-v1.json)记录公开名称、函数参数、默认值和枚举名称。[报告样例](../tests/contracts/report-v1.json)固定一份 JSON 文档和 CSV 表头顺序。修改清单时应逐项审查对现有用户的影响。
- [第二版公开 API](../tests/contracts/api-v2.json) 和[第二版代表性文档](../tests/contracts/report-v2.json)还覆盖联合路径、返回值、对象内存、目标发现、跨构建分析、复核历史和可移植设置。[迁移指南](migration.zh-CN.md)给出纯数据迁移与并行验证步骤。

## 从 0.6 升级

原有调用沿用 `analysis_mode="balanced"` 和 `engine_mode="raw"`。位置构造参数及 `use_hexrays_fallback=True` 仍有效。通过[三种策略](user_manual.zh-CN.md#318-证据等级与分析策略)控制证据收集。查询预算与缓存大小须为非负整数，布尔选项须传入布尔值。某些 MOV 局部写入在其余位来源完整时可恢复出整个寄存器。原来指令结果未知的参数现在可能被识别为双引擎冲突。

如需隔离自定义代码，可将全局处理器注册迁移到显式的 `ExtensionRegistry`，再调用 `ex.build_from_config(config)`。旧的 `registry=` 仍可传入定位器注册表。它与 `extensions=` 同时指定会引发 `ValueError`。

## 2.0 适配器兼容性与复核检查

读取函数信息、段信息、控制流图、栈差、帧偏移和跳板时，适配器优先使用当前 IDA 提供的地址接口。旧版接口使用函数和段对象。读取失败时保留诊断或未知结果。[离线检查](../tests/unit/adapters/test_ida_sdk.py)覆盖两种接口、合法零地址和无效控制流边。真实 IDA 验证使用仓库自建样例产生的临时数据库。

回归测试包含 [JSON 和证据往返](../tests/unit/api/test_interop_acceptance.py)、[复核历史与分享](../tests/unit/api/test_workbench.py)和[桌面回调](../tests/unit/ui/test_workflow_acceptance.py)。检查范围包括过期的调用判断、未覆盖的参数、旧地址跳转保护、签名变化、空结果和会话重开。导出脱敏预览后，原始历史仍需保密。

## 验证矩阵

| 环境 | 本次验证范围 |
|---|---|
| Windows x64，Python 3.13.9 和 3.14.5 | 离线单元测试、公开签名、示例和安装后的 wheel 导入 |
| Windows x64，IDA 9.4，Python 3.13.9 | 无界面 x86、x64 和小端 AArch64 样例、可选的 Hex-Rays、原生表单编译和选择窗口回调 |
| 最低支持版本 IDA 9.3 | 模拟旧接口测试，未获得真实 9.3 环境 |
| 交互式桌面 | 模拟菜单、导航、取消和会话更换。实际视觉布局和鼠标操作仍需桌面验证 |
| Linux 与 macOS | 已配置[持续集成](../.github/workflows/compatibility.yml)离线任务，本机未运行 |

在源码根目录运行 `python -m pip install ".[dev]"` 和 `python -m pytest -q tests/unit`。原生套件需要已授权的 IDA、匹配的 idalib Python 环境、NASM 以及 ld 或 ld.lld。AArch64 样例还需要支持 AArch64 汇编的 Clang。运行 `python -m pytest -q -rs tests/integration`，查看跳过项后再解读覆盖情况。实测数据以及原生和模拟耗时的区别见[评测说明](../benchmarks/README.zh-CN.md)。
