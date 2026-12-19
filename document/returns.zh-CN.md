[English](returns.md) · [用户手册](user_manual.zh-CN.md) · [传参位置](abi.zh-CN.md)

# 在调用报告中解释直接调用的返回值

分析 `receive_values(add_pair(5, 8), 33, 77)` 时，第一个参数可能显示为 `Symbolic("ret(0x401012)")`。这个符号指向前一次调用。提供辅助函数的具体签名并开启返回值分析后，可以查看每层调用的输入、计算表达式和停止原因。

## 运行一次查询

在对应的 x86 数据库中，将三个示例地址分别替换为辅助函数入口、调用辅助函数的指令地址、调用接收函数的指令地址。示例假设辅助函数按 CDECL 接收两个 32 位无符号整数，在 EAX 中返回 4 字节结果。

```python
from idanalysister import CDECL, FunctionSpec, ParamExtractor, ReturnPolicy

helper, invocation, consumer = 0x402000, 0x401012, 0x401020
policy = ReturnPolicy({helper: FunctionSpec(CDECL, 2, 4)})

with ParamExtractor(return_policy=policy) as ex:
    result = policy.explain(ex, invocation)
    print(result.original, result.value, result.failure)
    for step in result.steps:
        print(hex(step.call_ea), step.arguments, step.expression, step.value)

    site = ex.extract_call(consumer, convention=CDECL, num_args=3, trace=True)
    first = site.argument(0)
    print(first.raw_value, first.evidence_level, first.return_trace)
```

能完整恢复加法时，两个输入分别为 5 和 8，表达式可能是 `(arg0 + arg1)`，最终结果为 `Concrete(13)`。编译器优化可能改变表达式，经过常量传播的辅助函数也可能不接收参数，直接返回 13。请依据编译后的实际签名配置。

- `ReturnPolicy.explain(extractor, call_ea)` 直接检查一次调用，无需先找到使用返回值的位置。已有提取器即使没有启用返回值策略，也可以传给这个方法。
- 给 `ParamExtractor` 传入策略后，`extract_call`、`extract_calls`、`start_batch` 与 `extract_batch` 均可进行返回值替换。默认关闭。该步骤仅尝试处理指令分析得到的符号值，已有常量、普通未知值和未经验证的间接调用保留原结果。
- 尝试替换过的参数带有 `return_trace`，可以读取 `original`、`value`、`steps`、`failure`、`complete` 和 `truncated`。成功时，步骤从内层调用依次回到使用结果的位置，分别记录目标、调用地址、实际输入、局部表达式、深度、尾调用标记和返回点。报告 JSON 按需包含该追踪信息。
- 完整性仅说明这次返回值计算是否完成。严格策略仍可能拒绝发布，双引擎也可能出现冲突。请结合参数最终值、相关假设及批次的完成标记解读。

## 证据与边界

求值器复用已有的正向栈帧和调用模型。替换前先在调用者中核实带有来源标识的依赖关系。符号的显示文本本身无法证明来源。各次调用分别绑定实参，一次查询中只共享函数局部公式。新的分析会重新构建摘要，避免原型或函数修改后沿用旧输入。

可为每个辅助函数显式提供 `FunctionSpec`，也可使用数据库中已知且明确声明整数返回宽度的非猜测原型。宽度以字节为单位，零表示无返回值。猜测原型、缺少返回宽度、无法解释的控制流、外部写入和递归依赖均可能令计算停止。此时保留原符号，可查看 `trace.failure.reason` 与 `trace.failure.detail`，并通过已完成的局部步骤定位原因。

当前支持定宽寄存器和可验证的栈输入、参数直传、整数调整和扩展、部分二元整数运算、带比例索引的 LEA、多层直接调用及尾跳转。多个返回点须得到一致结果。全局状态、未知指针副作用、浮点算术和未知被调函数超出该纯整数模型的范围。分析过程不会执行被分析的指令。

在 x86 上，PUSH 和 CALL 会向当前栈指针下方写入数据。若无法确认该写入位于函数入口 SP 以下，分析会保留原返回符号。POP 写入内存或通过段覆盖写入也会停止替换。跨调用的清栈和寄存器保留规则须来自已识别的 ABI，仅凭自定义布局的显示名称无法确定这些规则。

| 配置 | 默认值 | 含义 |
|---|---:|---|
| `max_depth` | 4 | 返回关系嵌套层数，可选 0 至 16 |
| `max_functions` | 128 | 含调用者的不同函数摘要数量，可选 1 至 1024 |
| `max_steps` | 4096 | 指令模拟和关系替换次数，可选 0 至 65536 |
| `max_paths` | 64 | 调用上下文和额外返回点数量，可选 1 至 4096 |

单个调用报告中的替换尝试共享上述预算。解码、栈帧、控制流图和表达式还各有上限。预算耗尽会记录 `BUDGET_EXCEEDED`。开启追踪时，只有原始证据完整且候选唯一才更新该候选。调用者一侧的假设会保留，严格策略可在其他参数或类型处理器使用该结果前拒绝发布。可选的双引擎比较会使用替换后的整数，发现不一致时仍会报告冲突。

## Microsoft x64 寄存器暂存区

显式 `MS_X64` 模板或已核实的 Microsoft x64 原型会在返回地址上方预留 32 字节用于暂存寄存器。分析可识别通过 RSP 或与 RSP 的关系已核实的帧指针访问该区域的写入。若帧寄存器被改写为无关指针、写入超出暂存区，或仅将自定义布局命名为 `"ms_x64"`，都无法据此认定写入仅作用于函数本地。

若 64 位数据库中的函数接收两个 32 位整数，需同时声明 ABI 与较窄的寄存器视图。下例假设已创建提取器 `ex`，并已知辅助函数入口。

```python
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype

inputs = tuple(ArgLocation(i, True, ex.port.register_by_name(name), size=4)
               for i, name in enumerate(("rcx", "rdx")))
abi = PrototypeConvention(FunctionPrototype("ms_x64", inputs, return_size=4))
policy = ReturnPolicy({helper: FunctionSpec(abi, 2, 4)})
```

## AAPCS64 整数调用

在小端 AArch64 数据库中，若辅助函数接收两个机器字并返回一个机器字的和，可声明 `FunctionSpec(AAPCS64, 2, 8)`。直接 BL 调用的函数体若为 `add x0, x0, x1` 和 `ret`，可恢复该加法结果。AAPCS64 模板将前八个机器字实参放在 X0 至 X7，接下来两个实参位于 SP+0 和 SP+8，返回寄存器为 X0。返回地址保存在链接寄存器中，普通调用与尾跳都采用相同的栈偏移约定。窄值需声明准确类型和宽度。下文的分片与浮点直传仅适用于 x86 和 x64。

## 追踪未经改写的分片和浮点入参

在 x86 和 x64 上，`summarize_function` 与 `trace_origin` 可以追踪短小、无分支包装函数直接转发的分片整数或有限浮点值。须声明两端的精确位置，物理分片、顺序、宽度和浮点解释必须一致。栈分片在尾跳转前后物理位置相同时可沿用。上层调用者也可提供完全恢复的局部值，包括 XMM 低位标量。对于这些位置，原来的 `entry_layout` 单槽结果仍为 `None`。

```python
from idanalysister import ConventionBuilder, FunctionSpec, ParamExtractor

abi = ConventionBuilder().reg_pair(0, "eax", "edx", floating=True).build()
wrapper, sink, jump = 0x402000, 0x403000, 0x402008
specs = {ea: FunctionSpec(abi, 1, 4) for ea in (wrapper, sink)}
with ParamExtractor() as ex:
    summary = ex.summarize_function(wrapper, signatures=specs)
    print(summary.call(jump).forwarding)
    print(ex.trace_origin(jump, 0, signatures=specs).candidates)
```

若寄存器视图被改写、分片重叠、出现中间调用或栈位置不确定，就无法证明原样直传。分析会区分浮点正零和负零。浮点运算、x87 和浮点返回值仍在支持范围之外。

## 回归验证

在源码根目录执行 `python -m pytest -q tests/unit/test_return_substitution.py tests/unit/test_return_transport.py tests/unit/test_return_aarch64.py tests/unit/interproc`。这些测试覆盖调用上下文隔离、重复调用同一函数、部分写入、分支一致性、副作用、引擎冲突和分析中断。编译观察结果的同签名对照方式见[评测说明](../benchmarks/README.zh-CN.md)。
