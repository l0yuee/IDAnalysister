# 2.0.1 审计与回归案例

[English](audit-2.0.1.md) · [迁移说明](migration.zh-CN.md) · [评测方法](../benchmarks/README.zh-CN.md)

本次以 `bef0f7e` 为审计起点，对照 2.0.0 的 `d3f17b1`。版本仍为 2.0.1。下文介绍修复后的行为和验证方法。已有脚本可继续使用。检查点会因分析设置签名变化而重新计算。

## 一次可以复现的退化

在[自建源码](../benchmarks/callers.c)的 MSVC x64 `frame` 构建中，`pass_call` 把 `add_pair(5, 8)` 的返回值传给 `receive_values`。启用返回值推导并提供辅助函数签名后，原始 2.0.1 只得到符号值，停止原因为缺少入边。

两个调用者都用尾跳转进入同一函数。IDA 给每个调用者放置了一个长度为零的出口块。先前的逻辑将另一个调用者的跳转当作本函数的额外入口。修复后只对包含指令的块检查外部入口，仍会保守处理真正的共享代码。这个样例重新得到 `13`。同一组中各位置候选都准确的调用由 70/72 恢复为 71/72。见[原生回归](../tests/integration/test_revision_adapter.py)。

## 如何解读修复后的结果

| 情况 | 现在的行为 |
|---|---|
| 调用通过跳转桩 | 最多向上查找四层。分别判断每个桩是否有调用者。没有调用者的桩仍保留跳转。会改写参数的调整桩不能当作透明跳转。经桩跳回自己的循环与真正的递归调用分别处理。 |
| 名称与原型 | 普通批次、增量批次、摘要和单调用查询使用同样的名称解析。若 `_Work@4` 和 `_Work@8` 同时存在，使用确切名称或地址。无参原型扩展到更多实参时，追踪保留 `prototype_extension` 及适用的 `guessed_prototype`。 |
| x86 栈与返回值 | 直接调用下一条指令时按压入返回地址处理。可验证的 PC 跳板保留其写入的寄存器结果。异常路径和同函数处理器不继承普通调用返回值。栈位置无法确定、可能存在别名或有未建模的写入时，结果可能为 `Unknown`。 |
| AArch64 和位宽 | AAPCS64 大型结构体间接返回使用 X8，普通整数参数仍从 X0 开始。混合位宽段不能证明整个数据库使用 32 位代码。地址宽度前缀可能使完整指针失效。 |
| Hex-Rays 对照 | 需要可验证的物理位置和兼容宽度。重复位置、栈区间重叠、非零寄存器偏移或缺少完整位置的分片参数不会按序号补值。缺少可比答案时仍保留指令分析结果。 |
| 复核与续跑 | 每个查询检查 IDA 线程要求，缓存命中也执行检查。修改 PC 跳板或栈探针后，选择性恢复会检查引用它们的调用者。改动范围或交叉引用不完整时，请省略 `changed_addresses` 以免沿用旧判断。 |

## 数值相同，来源不同

假设两个调用都传入 `42`，分别由 `[A] + 1` 和 `[B] + 1` 得到。按值比较仍将二者视作相同。使用 `before.diff_evidence(after)` 可看到来源变化。指针取值依赖多个位置时，仅有其中一个位置只读，不足以排除指针和局部对象相互覆盖。

```python
from idanalysister.core.bitslice import origins_of

for site in report.call_sites:
    for arg in site.arguments:
        reads = origins_of(arg.raw_value)
        print(hex(site.call_ea), arg.index, [hex(ea) for ea in reads])
```

`Concrete.from_memory` 保存首个来源，`Concrete.memory_origins` 保存其余来源。`origins_of` 会合并 `MemoryRef` 链。完整 JSON 中可选的 `memory_origins` 包含所有来源，普通 HTML 和界面证据视图也可能展示地址。旧报告缺少这些记录时无法补算，需在原数据库重新分析。共享前使用 `redacted_preview` 检查脱敏结果。计数和顺序仍可能透露信息。

## 复测

在安装开发依赖的源码目录运行。第一行使用离线数据。其余命令需要[原生环境](compatibility.zh-CN.md)，编译矩阵还需要相应编译器。

```sh
python -m pytest -q tests/unit
python -m pytest -q -rs tests/integration
python -m benchmarks.accuracy --suite returns --baseline benchmarks/baselines/v2/returns.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
```

[调用与检查点](../tests/unit/api/test_revision_callers.py)、[写入与控制流](../tests/unit/core/test_revision_call_effects.py)、[多来源与内存](../tests/unit/test_revision_provenance.py)和[适配器](../tests/unit/adapters/test_revision_adapter.py)覆盖主要反例。原生测试还覆盖 [AAPCS64 结构体返回](../tests/integration/test_revision_aapcs64.py)和[线程检查](../tests/integration/test_effects.py)。

本机在 Windows x64、IDA 9.4 与 Python 3.13 环境运行无界面集成测试，并用 Python 3.14 验证离线套件。GCC、Clang、MSVC 三组编译器合计 54 个构建，默认、启用辅助函数签名及独立源码三套任务分别为 62/72、71/72、68/72，均与固定基线一致。这些自建样例不能代表任意数据库的准确率。真实 IDA 9.3、Linux、macOS 和人工桌面操作未在本次验证中覆盖。
