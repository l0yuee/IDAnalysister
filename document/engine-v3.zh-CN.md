# 联合调用证据、对象变化与 AAPCS64 标量传参

[English](engine-v3.md) · [路径](paths.zh-CN.md) · [对象内存](memory.zh-CN.md) · [AArch64](aarch64.zh-CN.md)

## 在同一条路径上核对调用证据

在已打开的数据库中传入有效的 `ParamExtractor` 和调用指令地址。示例假设目标按 x86 FASTCALL 接受一个指针和一个字节数，辅助函数是接受两个整数参数并返回四字节整数的纯函数。只有在签名有依据时才提供该声明。

```python
from idanalysister import FASTCALL, FunctionSpec, MemoryRequest, inspect_call, read_evidence

def inspect_buffer(ex, site, helper):
    report = inspect_call(
        ex, site, convention=FASTCALL, num_args=2,
        request=MemoryRequest.argument(0, length_from_arg=1),
        signatures={helper: FunctionSpec(FASTCALL, 2, 4)},
        max_paths=64, max_steps=10000, max_bytes=65536,
    )
    for row in report["paths"]:
        print(row["target"], row["values"], row["verified"], row["reason"])
        if row["memory"] is not None:
            print(row["memory"]["size"], row["memory"]["spans"])
    return read_evidence(report)
```

`JointCall` 格式版本 1 在目标发现、实参恢复、可选的返回值代入和对象读取之间共享路径、分支选择和工作预算。省略 `func_ea` 可发现支持的间接目标，省略 `request` 可跳过对象读取。指针或长度证据冲突时停止该次读取，长度未知时不会任意选择范围。先前调用缺少可用的内存契约，也未证明返回表达式无副作用时，可能使内存失效。`summaries` 将函数地址映射到显式[内存效果](memory.zh-CN.md)。

- `path_id` 只在本次查询内有效。`blocks`、`decisions`、`origins` 和 `target_evidence` 描述路径及依据。不同报告的路径不能按序号拼接。
- `raw_values` 保留原始实参。已核对的辅助函数结果必须与回放一致才能细化 `values`。`returns` 记录调用、追踪过程、失败原因及应用后的参数下标 `used_by`。窄返回类型只提供低位，读取更宽的值需要独立证据。
- `complete` 表示所选模型的覆盖情况。`verified` 表示控制条件与目标证据是否经过验证。`evidence_complete` 还要求请求的实参和对象结果齐全。条件未验证时仍可有两套描述完整的结果。`is_unique` 在证据齐全时比较目标和实参组合，判断对象内容是否不同还需检查字节分段。
- 复核时检查 `assumptions`、`reason`、`excluded`、`unresolved` 和 `limits`。超限或取消后不会宣称唯一，分析修订发生变化时会舍弃混合证据。本地报告可能包含地址、名称和原始字节，对外分享前请检查脱敏预览。

[联合查询测试](../tests/unit/test_engine_v3.py)覆盖两组合法的指针与长度、仅一条路径使用的辅助函数结果、长度冲突和截断。各项独立查询仍可单独使用。

## 识别编译器生成的选择逻辑

x86 和 x64 下，可检查最多八条连续的立即数寄存器传送和一条普通近返回构成的直接叶函数，保留其未改写的易失寄存器输入。部分写与隐式写都会使对应父寄存器失效。扫描计入分析步数，指令缺失、嵌套转移或未支持的写入会阻止这项证明。

路径回放可跟踪部分单比特掩码、相邻的 `NOT` 与 `AND` 以及 `SBB` 后的窄位更新。对稳定栈槽的重复比较可沿用同一次读取的身份。可能的别名、重叠写入、基址变化或中间调用会解除关联。标志无法确定时，候选条件仍标为未验证。详见[编译回归源码](../benchmarks/layout.c)和[栈槽与别名测试](../tests/unit/test_memory_changes_v3.py)。

## 比较同一对象在两个位置的变化

两个位置都必须是同一函数内的指令起点。每条路径通过后一个位置确定地址和范围，再回看前一条指令执行前的同一段字节，即便当时还没有给指针赋值。没有经过前一个位置的路径会保留原因。按参数选择对象时，后一个位置必须是直接调用。两次传入同一调用地址并设置 `after_call=True` 可预览输出参数契约的影响。

```python
from idanalysister import DataType, FASTCALL, MemoryEffect, MemoryRequest, MemorySummary, compare_memory

def preview(ex, site, target):
    shape = DataType.struct({"id": (0, DataType.integer(2)),
                             "flags": (2, DataType.integer(2))}, size=4)
    request = MemoryRequest.argument(0, 4, data_type=shape)
    effect = MemorySummary((MemoryEffect.write(0, 2, offset=2),), FASTCALL, 1)
    return compare_memory(ex, site, site, request, after_call=True, summaries={target: effect})
```

`MemoryChanges` 格式版本 1 的 `fields` 首行描述完整范围，其余各行描述顶层字段，包括可以展开的 `DataType.named` 布局。声明缺失时保留可用原始字节并记录 `layout_failure`。检查两侧的 `known_bytes` 和 `spans`，以及中途发生的 `writes`。仅凭路径覆盖不能确定类型解释是否完整。

| `change` | 含义 |
|---|---|
| `changed`、`source_changed`、`unchanged` | 字节变化、字节相同但最后写入来源变化、字节和来源均相同 |
| `defined`、`invalidated` | 只有后一次或只有前一次观察具备完整字节 |
| `partial`、`unknown`、`unknown_extent` | 仅部分字节已知、全部未知、无法确定可用字段范围 |

`trace_memory` 与 `compare_memory` 支持一类简单的 x86/x64 初始化循环。单个连续基本块必须具有自环和顺序退出边、一次固定步长的计数更新、可证明且无回绕的次数，以及 `JNE` 或 `JNZ` 回边。可验证的前置判断允许循环执行零次。回放检查每次访问、写入步长及对象边界。循环体含分支至多 64 条指令，至多执行 4096 次，同时受更小的工作预算限制。次数不明、写入超出对象或观察点位于循环内部时停止恢复。两项新查询均可传入无参回调 `cancelled`，返回真即停止。

## 使用小端 AAPCS64 混合原型

```python
from idanalysister import aapcs64_scalars

def mixed(ex, site, target):
    kinds = ("i32", "f64", "f32", "ptr")
    abi = aapcs64_scalars(*kinds)
    layout = ex.entry_layout(target, abi, len(kinds))
    return layout, ex.extract_call(site, convention=abi, num_args=len(kinds))
```

四个参数依次使用 X0 低 32 位、D0、S1 和 X1。显式类型支持 `i8`、`u8`、`i16`、`u16`、`i32`、`u32`、`i64`、`u64`、`ptr`、`f32` 和 `f64`。整数与标量浮点寄存器分别计数，每组可容纳八个输入。寄存器用尽后，各组溢出的参数按声明顺序共用从 SP+0 开始的八字节栈槽。支持的 IDA 原型也可直接提供布局。X8 保留间接返回结果地址的语义。

标量传送、部分加载与存储、成对访存和前后变址写回会区分原基址和更新后的基址。`UXTW` 和 `SXTW` 等索引先扩展再缩放。通用 SIMD、浮点算术、平台特有的可变参数分配以及未经验证的聚合布局均超出这一模型的范围。

离线运行 `python -m pytest -q tests/unit/test_engine_v3.py tests/unit/test_memory_changes_v3.py tests/unit/test_mixed_a64_v3.py`。安装 Clang 和 idalib 后，运行 `python -m pytest -q -rs tests/integration/test_mixed_a64.py`，把[独立样例](../tests/integration/fixtures/mixed_a64.c)编译为临时小端目标文件。测试检查 18 个参数、两组溢出栈槽、参数转发、来源及有符号和无符号索引，全程不执行目标文件。
