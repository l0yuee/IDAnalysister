[English](discovery.md) · [用户手册](user_manual.zh-CN.md) · [直接调用返回值](returns.zh-CN.md)

# 从调用者发现调用目标

当寄存器调用缺少指向最终目标的交叉引用时，可以用 `discover_calls` 从调用者入口出发，遍历控制流图中的可达基本块，检查向外发出的调用。查询只读取数据库，不添加交叉引用、不改原型，也不执行程序。原有 `extract_calls` 仍按被调用函数查找调用点。

## 复核一个调用点

把示例中的地址换成当前数据库里的调用者入口、该函数中的调用指令和候选函数入口，在 IDAPython 中执行。以下两个 x86 候选目标使用不同的参数布局。

```python
from idanalysister import ConventionBuilder, FASTCALL, FunctionSpec, ParamExtractor

signatures = {
    0x402000: FunctionSpec(FASTCALL, 2),
    0x403000: FunctionSpec(ConventionBuilder().reg(0, "edx").build(), 1),
}
with ParamExtractor() as ex:
    scan = ex.discover_calls(0x401000)
    for site in scan.call_sites:
        print(hex(site.call_ea), [hex(t.func_ea) for t in site.targets], site.complete)
    print(scan.scan_failure, scan.unresolved_count)

    call = ex.discover_call(0x401020, signatures=signatures, analyze=True)
    for target in call.targets:
        for proof in target.evidence:
            print(proof.kind, proof.origin_eas, proof.slot_ea, proof.thunk_eas)
            print(proof.blocks, proof.decisions, proof.verified, proof.arguments)
        print(target.result, target.failure)
    for gap in call.unresolved:
        print(gap.failure, gap.slot_ea, gap.import_name, gap.blocks)
```

扫描时设置 `include_direct=False` 可以只看操作数为间接形式的调用。直接调用跳板即使在跳板内部读取指针，也会按原调用指令的直接操作数归类。单点查询接受调用指令或跨函数无条件跳转。扫描跳过函数内跳转，也跳过仍有普通本地后继的间接跳转，以免把分支分发表误作尾调用。

### 解读结果

- `site.target(ea)` 返回匹配的候选，未找到时返回 `None`。每个不同的函数入口各有一份证据和可选的实参结果。同一目标经由不同路径到达时会保留各自记录。`origin_eas` 从调用指令开始逆向列出相关定义，`slot_ea` 标记读取指针的位置，`thunk_eas` 按执行顺序记录透明跳板。
- `complete` 描述当前模型下的枚举情况。调用点至少找到一个目标且没有未解部分时为完整，`is_unique` 还要求只有一个不同的入口。`verified` 记录这条路径的证据是否充分，其中包括分支结果是否可验证。枚举到两条结构上可行的路径，无法证明二者运行时都能到达。
- `analyze=True` 对每个目标分别使用其显式 `FunctionSpec` 或已识别原型，在选中该目标的路径上回放。上例可在第一条分支读取 ECX 和 EDX，在另一条分支只读取 EDX。缺少布局时，仅在相应候选上记录 `target.failure`。实参回放耗尽预算也单独记录。复核时应同时检查目标和各个实参。
- `proof.arguments` 是这一条路径上的原始实参组合，`target.result` 只合并通往同一入口的路径。此查询使用原始分析，不运行类型处理器、反编译回退或返回值替换。严格模式可能保留依赖间接目标假设的实参为未知。默认 `analyze=False` 跳过实参分析。
- 遇到空报告时先检查 `scan_failure`。查询中途若数据库或定位器注册表发生变化，该次快照会失效。其他情况下可保留已完成的部分。`truncated` 表示扫描或目标枚举触及预算上限。

### 支持的来源和停止条件

支持近直接调用、寄存器复制、简单地址运算、x86 LEA 和条件传送，以及部分 AArch64 ADR、ADRP、ADRL、LDR 序列。对已标记的跳板，只有首条指令为透明跳转时才沿链追踪。若无法确定导入函数运行时的地址，会在 `unresolved` 中保留声明的导入名称和槽位。可写导入槽中的字节不能提供数值目标。

指针必须覆盖完整机器字，全部字节已加载且位于同一可读、不可写段。与其冲突或可能别名的可见写入会阻止读取。下标未知时，仅对已声明且步长匹配的指针数组做有界枚举，逐槽核对。即使所有已查元素一致，也会保留未解下标。分析不会根据相邻数据猜测表长。线程局部存储的段相对地址、部分寄存器覆盖、不透明指令和中途寄存器破坏会中止对应追踪。数值形式的间接目标必须是已识别的函数入口，且入口指令可解码。

在可重定位目标文件中，函数可能从地址零开始。若入口代码存在，直接转移、明确给出该地址的 AArch64 ADR 或 ADRL 及其完整宽度复制都可识别这一入口。值为零的表槽、MOV 写入的零和单独的页地址仍视为未解。

| 选项 | 默认值 | 范围与适用对象 |
|---|---:|---|
| `max_targets` | 16 | 每个调用点 1 至 256 个不同目标 |
| `max_paths` | 64 | 每个调用点和每个目标的实参回放各 1 至 4096 条路径 |
| `max_steps` | 4096 | 每次查询共享 0 至 1048576 个工作单位，覆盖扫描、路径解码、读槽和实参回放 |
| `max_sites` | 1024 | `discover_calls` 最多报告 1 至 65536 个调用点 |

单条路径中的基本块最多访问一次。遇到重复访问会记录限制。跳板链允许八次跳转，指针定义链最多 32 层，每个数组最多枚举 256 个槽。原有解码和实参预算仍生效。

## 评测与导出

[离线计分基准](discovery_metrics.zh-CN.md) 汇总 11 个自建场景的站点覆盖率、目标漏报与误报、未解调用点和实参配对错误。

对整个调用者准备独立的参考答案。空元组表示已知这里有调用，但不预期给出静态目标。发现的目标若未列入参考答案，就会计入意外目标。参考答案不全可能高估误报数。

```python
score = scan.score({0x401020: (0x402000, 0x403000), 0x401030: ()})
print(score.recall, score.precision, score.false_positives)
print(score.missing, score.missed_calls, score.unresolved_calls)
scan.export_json("caller.json")
```

同一调用地址和目标入口组成的边只计一次。召回率为匹配边数除以参考边数，精确率为匹配边数除以发现边数。分母为零时返回 `None`。`missed_calls` 列出未扫描到的参考调用点，`unresolved_calls` 列出扫描到但仍有未解部分的调用点。扫描报告、单个调用点和评分都支持 `to_dict()`、`to_json()` 和原子写入的 `export_json(path)`。这些诊断 JSON 包含地址、数值和可能存在的导入名称，分享前请检查。

在源码根目录执行 `python -m pytest -q tests/unit/test_discovery.py tests/unit/test_discovery_paths.py tests/unit/test_discovery_adapters.py`，可离线验证可写槽、透明导入跳板、两类候选签名、重复目标、扫描预算和 AArch64 寄存器调用。
