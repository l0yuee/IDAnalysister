# 分片参数与浮点参数

[English](abi.md)

x86/x64 调用点分析可以从多个寄存器、栈或两者的组合中还原一个参数。偏移和宽度均以字节为单位，结果按小端序拼接。

## 使用 IDA 原型

如果目标函数在 IDA 中已有原型，直接调用 `ex.extract_call(call_ea)` 即可。下面的 x86 声明分别描述寄存器对、寄存器与栈混合传参，以及栈上的浮点参数。

```c
void __usercall pair32(__int64 value@<edx:eax>);
void __usercall mixed32(__int64 value@<0:eax,4:^0.4>);
void __cdecl stack_fp32(float v, double x);
```

当 EAX 为 `0x01234567`、EDX 为 `0x76543210` 时，第一条声明会得到一个参数 `Concrete(0x7654321001234567)`。第二条声明改从调用前的栈顶读取高四字节。IDA 的分散位置也可以包含三个或更多分片，各片在参数中的偏移决定拼接顺序。最后一条声明按原型中的标量宽度解码浮点数。

## 显式指定布局

打开 IDA 数据库，在 IDAPython 中运行以下代码。将调用指令地址传给 `inspect_call(call_ea)` 或 `inspect_call(call_ea, mixed)`。

```python
from idanalysister import ArgPart, ConventionBuilder, ParamExtractor

abi = (
    ConventionBuilder("pair_and_float")
    .reg_pair(0, "eax", "edx")
    .reg(1, "xmm0", size=4, floating=True)
    .build()
)

mixed = (
    ConventionBuilder("mixed")
    .split(0, ArgPart(0, 4, reg_name="eax"), ArgPart(4, 4, stack_offset=0))
    .stack_offset(1, 4, size=8, floating=True)
    .build()
)

def inspect_call(call_ea, convention=abi):
    with ParamExtractor() as ex:
        result = ex.extract_call(call_ea, convention=convention, num_args=2, trace=True)
        return [arg.raw_value for arg in result.arguments]
```

- `reg_pair(index, low, high, part_size=4)` 先写低位寄存器，再写高位寄存器。两个 64 位寄存器需要设置 `part_size=8`。
- `split(index, *parts)` 至少需要两个 `ArgPart(offset, size, ...)`。偏移从结果的最低字节开始。每片只能指定一个来源，可用寄存器名 `reg_name`、适配器提供的寄存器编号 `reg` 或栈偏移 `stack_offset`。每片宽度可为 1、2、4 或 8 字节。所有分片须从偏移 0 起连续覆盖整个参数，不能重叠，总宽度不超过 16 字节。
- 栈偏移以普通调用前的 SP 为基准。x86 与 x64 尾跳时，提取器会跳过已有的返回地址。[AAPCS64 整数调用](returns.zh-CN.md#aapcs64-整数调用)使用链接寄存器，无需额外栈偏移。x86 上分两次压栈的 double 应使用 `stack_offset`，单个 `stack_push` 槽最多容纳一个机器字。
- `floating=True` 表示按 IEEE 754 的 binary32 或 binary64 格式解码。单个寄存器或栈槽需指定 `size=4` 或 `size=8`。使用 `reg_pair` 或 `split` 时，拼接后的总宽度决定格式。位置声明指定取值来源，[数据类型](types.zh-CN.md)控制后续解读。

## 解读结果

完整的分片整数按无符号值返回。超过 `2**53 - 1` 的整数在 JSON 中表示为十六进制字符串。有限浮点数如 `-0.5` 返回 `Concrete(-0.5, ValueKind.FLOAT)`。从已知内存地址读取的标量可能保留外层的 `MemoryRef`。正负零可以区分，非有限值返回未知结果。

提取器能跟踪常见 MOVSS、MOVSD、MOVD、MOVQ 和寄存器复制指令的低位标量，包括支持的 VEX 形式，也能识别相同来源的向量异或清零。遇到不支持的算术运算、x87、掩码写入、寄存器被覆盖或缺少分片时，结果可能未知。只有低位已知时不会将其当作完整参数。

同一参数的分片共享搜索预算和分支选择。开启 `trace=True` 后可查看 `fragment` 事件和候选路径。分片与浮点位置在 `entry_layout` 中没有对应的单一标量槽。在 x86 和 x64 上，若所有分片保持不变，函数摘要和来源查询可追踪[已核实的直接转发](returns.zh-CN.md#追踪未经改写的分片和浮点入参)。
