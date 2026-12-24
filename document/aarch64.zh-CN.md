[English](aarch64.md) · [用户手册](user_manual.zh-CN.md) · [兼容性](compatibility.zh-CN.md)

# 读取 AArch64 整数和指针参数

在小端、64 位 Arm 数据库中，可使用 `AAPCS64` 模板读取标量整数和指针参数。原生适配器会检查处理器、位数和字节序。32 位 Arm、大端 Arm 以及其他架构的内置调用约定不能套用这个模板。配置中的名称为 `aapcs64`。环境检查步骤见[兼容性说明](compatibility.zh-CN.md)。

## 检查一个调用点

在已打开数据库的 IDA 会话中，将 `site` 替换为一条直接调用十参数函数的 `BL` 指令地址。示例明确指定了调用约定和参数个数，假定十个参数都是整数或指针。

```python
from idanalysister import AAPCS64, ParamExtractor

site = 0x401050
with ParamExtractor() as ex:
    result = ex.extract_call(site, convention=AAPCS64, num_args=10, trace=True)
    for arg in result.arguments:
        print(arg.index, arg.raw_value, arg.evidence_level, arg.assumptions)
    layout = ex.entry_layout(result.func_ea, AAPCS64, 10)
    print(layout[8].stack_offset, layout[9].stack_offset)
    paths = ex.extract_paths(site, convention=AAPCS64, num_args=10)
    print(paths.complete, [group.values for group in paths.combinations])
```

在[十参数测试样例](../tests/integration/fixtures/arguments_a64.S)的 `pass_ten` 调用点，预期数值依次是 `17, 23, 0x12345678, 40, 42, 44, 46, 48, 50, 52`。最后两个参数来自栈写入。入口布局会打印 `0 8`。

`raw_value` 表示应用声明的类型处理器之前的解析结果。读取内存时可能得到同时包含地址和读出值的 `MemoryRef`。IDA 也可能把多条构造宽立即数的机器指令合并为一条。查看结果的来源、假设和追踪记录，可以判断参数值有哪些依据。[同路径组合](paths.zh-CN.md)只使用指令证据，多个参数依赖同一判断时会保留它们的对应关系。

省略调用约定时，优先使用已识别的函数原型所给出的参数位置。如果没有可用原型，指定 `num_args` 即可采用平台模板。这种结果会记录 `platform_convention` 假设，严格模式可能暂不提供依赖该假设的数值。单靠模板无法确定调用者传入了多少个参数。

## 参数位置和调用行为

| 位置 | 含义 |
|---|---|
| `X0` 到 `X7` | 依次对应下标 0 到 7 的参数。`Wn` 是 `Xn` 的低 32 位，写入 `Wn` 会清零高 32 位。 |
| `[SP]`、`[SP+8]` 等 | 从下标 8 开始，每个栈槽占八字节。被调函数入口和尾转移使用相同偏移，没有影子空间。 |
| `X0` 或 `W0` | 标量返回值。参见[返回值解释](returns.zh-CN.md)，了解如何将直接调用的返回值与输入关联。 |
| `X29`、`X30` | 分别对应帧指针 `FP` 和链接寄存器 `LR`。带链接的调用将返回地址写入 `X30`。 |
| `XZR`、`WZR` | 读取恒为零，写入会丢弃。栈指针拥有独立的寄存器编号。 |

经过中间调用后，分析器会将 `X0` 到 `X18` 及 `X30` 的旧值视为失效，其中平台寄存器 `X18` 采用保守处理。符号返回值仍可标识前一次调用。已写入栈的参数是否可恢复取决于栈帧和栈指针变化信息。

可将直接调用 `BL` 和无条件跳转 `B` 用作调用点。将 `B` 解释为尾调用之前，先核对目的地址是否确实位于另一个函数。对 `BLR` 或 `BR` 使用 `extract_call` 时，显式给出的目标会记录为 `explicit_indirect_target` 假设。条件分支 `B.<cond>`、`CBZ`、`CBNZ`、`TBZ` 和 `TBNZ` 不能用作调用点。后四种指令还可在寄存器值或所测位已知时约束[路径选择](paths.zh-CN.md)。模型无法确认的条件保留为未验证状态。

## 指令覆盖范围与限制

AAPCS64 间接返回大型结构体时，结果地址使用 X8。整数参数仍从 X0 开始，前八个占用 X0 至 X7，随后的机器字大小参数从栈偏移 0 和 8 开始。[原生回归用例](../tests/integration/test_revision_aapcs64.py)检查该布局，未对返回结构体本身进行解码。

- 适配器保留寄存器宽度，识别 `MOV`、`MOVZ`、`MOVN`、`MOVK`、`ADR`、`ADRP` 以及 IDA 合并后的 `ADRL`。单独出现的 `MOVK` 需要证据确定其余保留位。算术结果按目标位宽截断。
- 支持的三操作数整数形式包括 `ADD`、`SUB`、`MUL`、`AND`、`ORR`、`EOR`、`LSL`、`LSR` 和 `ASR`。适配器会还原立即数加减中的移位。寄存器操作数带有尚未支持的扩展或移位时，会停止常量折叠。
- 反向查找支持标量 `LDR` 和 `STR` 系列、非缩放偏移、部分符号扩展形式，并分别解析 `LDP`、`STP`、`LDNP`、`STNP` 和 `LDPSW` 的两个元素。原生解码器从机器码核对实际访存宽度。例如，IDA 可能把 `STRB W5` 表示为规范助记符 `STR` 和四字节寄存器，但实际只改变一个字节。
- 前变址使用调整后的地址，后变址使用原地址。位移已知时可以更新基址，供后续访存或寄存器复制使用。成对操作读取指令执行前的状态。支持的 `UXTW`、`SXTW`、`SXTX` 和 `LSL` 形式先按指定宽度扩展索引，再进行缩放。
- 动态索引、无法建模的原子写入、存在歧义的写回或不支持的操作数都可能使恢复停止。指针认证指令可能使对应寄存器的旧值失效，分析器不会验证指针签名或执行被分析代码。混合整数与标量浮点输入可使用经过核对的原型或 [`aapcs64_scalars`](engine-v3.zh-CN.md)。通用 SIMD、平台特有的可变参数规则以及聚合类型的自动分配超出模型范围。请核对实际原型和 [ABI 布局](abi.zh-CN.md)。

## 本地验证

运行 `python -m pytest -q tests/unit/test_aarch64.py tests/unit/test_aarch64_adapter.py` 可执行离线测试。合成样例使用 `FakeIdaPort(architecture="aarch64")`，通过 `register_by_name` 获取寄存器编号。写回形式需在内存操作数中给出带符号位移，再向 `add_instruction` 传入 `pre=True` 或 `post=True`。第三方适配器应返回 `architecture() == "aarch64"`，并提供匹配的规范化指令、寄存器视图和寄存器角色。只提供指针宽度的旧适配器仍沿用 x86 系列约定。

配置好原生测试依赖后，运行 `python -m pytest -q -rs tests/integration/test_aapcs64.py`。[原生测试](../tests/integration/test_aapcs64.py)覆盖十参数、两组相关分支结果、标量返回、入口栈槽、宽常量、混合宽度内存更新、间接目标和条件分支误判。判断原生验证是否有效之前，请先检查跳过项。
