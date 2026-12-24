# 对象内存与输出参数

[English](memory.md) · [类型解释](types.zh-CN.md) · [用户手册](user_manual.zh-CN.md)

分析员拿到指针后，还需要确认目标指令执行前有哪些字节有效、它们来自哪些写入、如何解释。使用 `ParamExtractor.trace_memory()` 可以在内存中回放调用者。分析过程不会执行待分析程序，也不会修改数据库。已有 `extract_call()` 处理器沿用静态数据库读取方式。

## 查看调用前的数据包

下例使用 x86，ECX 保存指针，EDX 保存双字节元素的数量。请根据当前数据库替换示例地址、调用约定和类型声明。

```python
from idanalysister import FASTCALL, DataType, ParamExtractor
from idanalysister.memory import MemoryRequest, MemorySummary

header = DataType.struct({
    "tag": (0, DataType.integer(2)),
    "count": (2, DataType.integer(2)),
}, size=4)
request = MemoryRequest.argument(0, length_from_arg=1, element_size=2, data_type=header)

with ParamExtractor() as ex:
    report = ex.trace_memory(0x401100, request, convention=FASTCALL, num_args=2,
                             summaries={0x402000: MemorySummary.memmove()})

print(report.location, report.raw_value, report.value, report.evidence_level)
for path in report.paths:
    if path.size is not None and path.size >= 4:
        print(path.blocks, path.history(offset=2, size=2))
    for span in path.spans:
        print(span.offset, span.size, span.source, span.ea, span.data)
```

上例把 0x402000 处**已经核实的直接调用目标**声明为内存移动函数。如果没有这样的函数，可略去映射。三个参数的拷贝和填充函数有各自的调用约定，可以显式传入或使用其原型。

- `MemoryRequest.argument(0, 16, offset=4)` 从参数 0 指向的地址加 4 开始读取 16 字节。固定 `size` 始终以字节为单位。动态长度等于同一路径上另一参数 `length_from_arg` 的值乘以 `element_size`，后者默认为 1。
- `MemoryRequest.stack(-32, 8)` 从**调用者函数入口 SP 减 32** 处读取 8 字节。已知的帧指针副本和确定偏移使用同一坐标。若存在已声明的栈对象，所选范围必须在该对象内部。
- `MemoryRequest.absolute(0x405000, 8)` 选择绝对地址。两种固定范围查询均可在函数内任意指令头使用。指针参数查询需要调用或尾跳转。指定 `func_ea` 可声明假定的间接目标。
- `data_type` 描述所选内存中**直接存放的对象**，包含结构体填充和数组步长。遇到指针字段时，从恢复出的字节读取指针并在同一内存状态中继续解引用。命名类型使用当前数据库声明。`DataType.buffer()` 的动态长度以字节为单位，应提供对应调用和足够的 `num_args`。文本可以使用 `DataType.string("utf-16-le", max_length=64)`、UTF-8 或 UTF-32LE。字节上限包含按编码对齐的结束符。缺少结束符或编码无效时，解释结果为未知。

## 声明输出参数

设置 `after_call=True`，可以用调用前的实参定位调用后的输出。下例声明一个先读取 2 字节、再替换接下来 2 字节、最后可能更新另外 4 字节的函数。

```python
from idanalysister import FASTCALL, ParamExtractor
from idanalysister.memory import MemoryEffect, MemoryRequest, MemorySummary

update = MemorySummary((
    MemoryEffect.read(0, 2),
    MemoryEffect.write(0, 2, offset=2, data=b"OK"),
    MemoryEffect.inout(0, 4, offset=4),
), convention=FASTCALL, num_args=1, name="update_record")

with ParamExtractor() as ex:
    report = ex.trace_memory(0x401150, MemoryRequest.argument(0, 8),
                             summaries={0x403000: update}, after_call=True)
print(report.preview_comment())
for path in report.paths:
    print(path.history(2, 2), path.spans)
```

函数摘要需要列出该函数**所有**相关的内存副作用。框架会把声明记录为显式假设。使用前应确认目标、调用约定、长度单位、偏移、拷贝规则、输出和栈清理方式。回放按声明顺序应用副作用，指针和计数参数统一取自调用前。

| 声明 | 行为 |
|---|---|
| `MemorySummary((), convention=FASTCALL, num_args=1)` | 声明没有应用数据写入。易失寄存器和栈临时区仍受调用约定影响。 |
| `MemoryEffect.read(0, 4)` | 记录输入范围。 |
| `MemoryEffect.write(0, 4)`、`MemoryEffect.inout(0, 4)` | 将输出字节标为未知。可选的确切替换字节 `data` 必须与固定长度一致。 |
| `MemoryEffect.copy(0, 1, length_from_arg=2)` | 从参数 1 拷贝到参数 0。未知输入字节在拷贝后仍为未知。用 `source_offset` 和 `offset` 指定字节偏移。 |
| `MemoryEffect.fill(0, 8, value=0)` | 重复填充一个字节。`value_from_arg` 取标量参数的低字节。 |
| `MemorySummary.memcpy()`、`.memmove()`、`.memset()` | 常见的三个参数函数，返回目的地址。memcpy 遇到重叠时目的内容未知。memmove 先保存输入快照再写入。 |

其他函数可用 `returns_arg` 声明哪一个输入会传到返回寄存器。IDA 没有提供栈增量时，`stack_cleanup` 指定被调用者弹出的参数字节数。未声明的直接或间接调用会使内存模型失效。未知写入地址或未知输出长度可能影响任何已追踪字节。此时也会禁用对静态旧值的回退。之后的确定写入可重新建立所覆盖字节的值。

在 x86 中，如果被调用者负责清栈且数据库缺少栈增量和完整原型，请提供总参数数目 `num_args` 或 `stack_cleanup`。仅凭摘要引用的参数下标无法确定调用后的 SP。即使数据库默认使用 Microsoft x64 约定，System V 或约定不明的被调用者仍可能改写 RSI 和 RDI。

即使函数没有声明写入，也可能使用调用栈帧。栈指针未知或被改到绝对地址时，栈帧可能影响两种地址空间。回放会先使两者失效，再应用已核实的输出范围。声明的栈对象边界同样适用于嵌套指针字段和摘要访问范围。隐式字符串存储、掩码存储和可变位索引可能写入所示操作数范围以外的字节。存在重叠可能时，历史旧值不会作为最终结论。

## 理解证据和限制

| 结果 | 含义 |
|---|---|
| `report.location` | 所有完整路径上相同的指针位置。不同指针可能指向相同内容。 |
| `report.raw_value` | 所有请求字节或明确的未知原因。 |
| `report.value` | 类型解释结果。即使缺少填充字节，完整字段仍可单独解释。 |
| `report.paths_complete`、`report.failures` | 所选路径是否全部完成回放，以及未完成原因。 |
| `path.spans` | 按最后写入合并的连续字节。缺失或被保留的内容用 `None` 表示。 |
| `path.events`、`path.history(offset, size)` | 按顺序记录的访问和可能涉及指定字段的访问。可能的别名也会保留。拷贝会单独记录源读取。 |
| `report.assumptions` | 静态快照、声明的函数副作用、推测的原型和平台默认约定等假设。 |

引擎保守地把假设保留到当前路径结束。严格模式会隐藏依赖假设的内容，包括各段数据，并要求原始区域完整才给出类型解释。`preview_comment()` 仅预览注释，不含对象内容。`to_dict()`、`to_json()` 和 `export_json(path)` 包含完整报告，可能带有敏感地址或数据，分享前请检查。

对象回放支持 x86 与 x64 标量搬运、栈操作、确定偏移、部分算术和有界字节覆盖。小端 AArch64 使用适配器归一化后的标量加载和存储、窄访问、整数寄存器对和增量明确的前后索引写回。使用 `convention=AAPCS64` 时，整数参数 0 到 7 依次使用 X0 到 X7。BL 和尾跳转 B 的第一个栈参数都从调用点 SP 开始。无法定位的写入可能使全部字节失效。

栈坐标和绝对地址分开建模。[x86/x64 计数循环](engine-v3.zh-CN.md)要求可证明的次数与写入范围。其他循环或不一致的控制流边会使汇总结果为未知。缺少流程图时可在记录假设后执行直线回放，遇到无法验证的跳转就会停止。回放可检查简单的零值和立即数比较条件，未实现通用约束求解。结果描述所选静态模型，运行时的别名、其他线程及外部写入可能改变对象。

默认最多 64 条路径，每个对象或副作用最多 65,536 字节，显式提高时最多 1 MiB。共享步数预算默认为提取器 `max_steps` 的 50 倍，上限 100,000，也可在查询中指定 `max_steps`。回放总字节工作量限制为 2 MiB，最多读取 16,384 次静态数据。事件容量同时受 `max_paths * max_evidence` 和 100,000 限制。默认类型读取最多 1,024 个元素、深度 8。`truncated` 包括类型与对象预算耗尽。路径不完整时不会给出唯一确定的汇总结论。

可运行 `python -m pytest -q tests/unit/test_object_memory.py tests/unit/test_object_memory_contracts.py tests/unit/test_object_memory_limits.py tests/unit/test_object_memory_aarch64.py` 做离线检查。
