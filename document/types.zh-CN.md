# v0.6.0 参数类型解释

[English](types.md) · [用户手册](user_manual.zh-CN.md)

调用约定决定实参存放在哪里，`ArgTypeSpec` 负责解释解析结果。提取器会先收集**同一调用点**的所有原始值，再执行后处理。改变长度参数的显示格式不会改变其他参数使用的缓冲区长度。

## 在没有 IDA 的环境中运行示例

第一个参数指向 6 字节的头部，第二个参数指向数据，第三个参数给出数据长度。数据中间有一个零字节。

```python
from idanalysister import ArgTypeSpec, CallContext, Concrete, DataType
from idanalysister.adapters.fake_port import FakeIdaPort

port = FakeIdaPort(pointer_size=4)
port.set_memory(0x4000, b"\x03\x00\xfe\xff\x04\x00")
port.set_memory(0x5000, b"A\x00B-extra")
values = (Concrete(0x4000), Concrete(0x5000), Concrete(3))
header = DataType.struct({
    "mode": (0, DataType.flags(2, {1: "read", 2: "write"})),
    "samples": (2, DataType.array(DataType.integer(2, signed=True), 2)),
}, size=6)
types = {
    0: ArgTypeSpec.typed(0, header, label="header"),
    1: ArgTypeSpec.buffer(1, length_from_arg=2, max_length=16),
    2: ArgTypeSpec.integer(2, hex_format=True),
}

def interpret(i):
    context = CallContext(0x1010, 0x2020, i, values)
    return types[i].postprocessors.run(values[i], port, context=context)

record = interpret(0).value
assert record["mode"].value == "read | write"
assert record["samples"].value[0] == Concrete(-2)
assert interpret(1).value == b"A\x00B"
assert interpret(2).value == "0x3"
print(record.to_dict())
```

在真实 IDB 中，若 x86 cdecl 函数具有相同声明，可从 `idanalysister` 导入 `CDECL` 和 `ParamExtractor`，调用 `extractor.extract_calls(target_ea, CDECL, 3, types, trace=True)`。单调用点、调用者列表和批量提取都会自动创建上下文。用 `site.argument(1).raw_value` 查看指针，`processed_value` 查看字节，`assumptions` 查看分析所依赖的假设。IDB 静态快照无法证明运行时这些字节一直未被修改。

## 声明类型

使用 `ArgTypeSpec.typed(index, data_type, label=None, *, max_bytes=65536, max_elements=1024, max_depth=8)`。大小、偏移和读取上限均以**字节**为单位。布局使用小端序。

| DataType 工厂方法 | 解释规则 |
|---|---|
| `integer(size, signed=False)` | 截取低 1、2、4、8 或 16 字节，可按有符号补码解释。 |
| `floating(size)` | 按 IEEE 754 解释 4 或 8 字节的位模式。已解析的浮点数按声明精度舍入。非有限值返回未知。 |
| `enum(size, values, signed=False)` | 按整数查表，如 `{1: "ready"}`。没有对应名称时保留数值。 |
| `flags(size, values)` | 按声明顺序匹配掩码，并清除已匹配位。剩余位以十六进制显示。零键表示全部标志清零。组合掩码需要优先时应放在前面。 |
| `string(encoding="utf-8", max_length=4096)` | 严格读取 UTF-8、UTF-16LE 或 UTF-32LE。字节上限包含按码元对齐的零终止符。宽字符编码可用 `"utf-16-le"`、`"utf-32-le"`。 |
| `buffer(length_from_arg, max_length=4096)` | 从另一个参数获取原始字节数并精确读取，保留中间零字节。长度为零时允许空指针。 |
| `array(element, count)` | 按声明的元素大小依次解析数组。 |
| `struct(fields, size=None)` | 字段名映射到 `(偏移, DataType)`。缺省大小为所有字段末端的最大值。存在尾部填充时，请显式指定结构体大小，以确定数组元素间距。 |
| `pointer(target)` | 跟随地址读取目标。`DataType.pointer(DataType.pointer(DataType.integer(4)))` 先读取指针，再读取 32 位整数。 |
| `named(name)` | 每次查询通过 `port.get_named_type(name)` 查找 IDA 本地类型。找不到类型或布局不受支持时返回 `Unknown`。 |

顶层数值按值传递。顶层字符串、缓冲区、数组和结构体的原始参数是对象地址。上述类型作为结构体字段时按内嵌布局读取。内嵌字符串和缓冲区占用 `max_length` 字节。若字段存放的是地址，需要用 `pointer(...)` 声明。命名类型解析后遵循相同规则。

对于单个缓冲区，`ArgTypeSpec.buffer(index, length_from_arg, max_length=4096, label=None)` 将读取预算设为 `max_length`。长度必须是同一调用中另一个参数的确定非负整数。缺失或无法解释的长度不会触发试探性读取。遇到负长度、超限、读取不完整或编码错误时返回 `Unknown`。不会静默截断或把部分字段当作完整结构返回。解释失败仍可查看原始值。

复合结果是包含不可变 `AggregateValue` 的 `Concrete`。使用字段名或从零开始的数组下标访问子项，得到另一个 `Concrete`。`to_dict()` 返回包含 `kind` 和 `items` 的字典。字节串使用十六进制编码，超出 JSON 安全范围的整数转换为十六进制字符串。结果分组时保留标量类型和浮点零的正负号。

## 配置文件

可用从 JSON 加载的字典描述相同类型。`arg_types` 的键是参数序号，枚举与标志的键可用十进制整数或相应的十进制字符串。

```python
from idanalysister.config.schema import build_from_config

config = {
    "num_args": 3,
    "convention": "cdecl",
    "arg_types": {
        "0": {"type": "struct", "label": "header", "size": 6, "fields": {
            "mode": {"offset": 0, "type": "flags", "size": 2,
                     "values": {"1": "read", "2": "write"}},
            "samples": {"offset": 2, "type": "array", "count": 2,
                        "element": {"type": "integer", "size": 2, "signed": True}},
        }},
        "1": {"type": "buffer", "length_from_arg": 2, "max_length": 16},
        "2": {"type": "integer", "hex": True},
    },
}
abi, count, types = build_from_config(config)
```

其他类型包括带 `size` 的 `float`、带 `size` 和 `values` 的 `enum`、带嵌套 `target` 的 `pointer`、带 `name` 的 `named`，以及可指定 `encoding` 和 `max_length` 的 `string`。在顶层参数声明中设置 `max_depth`、`max_elements`、`max_bytes`。无 `size` 的旧版 `integer`、`c_string`、`wide_string` 和注册的自定义处理器保持原有语义。

在自定义调用约定中，`floating: true` 标记浮点参数**位置**。使用 `parts` 描述分散存放的单个标量，每一部分提供相对最低有效字节的偏移、大小以及寄存器名或栈偏移。下面的 x86 示例将 ECX 和 EDX 拼成一个值，再从调用者栈顶读取另一个独立的浮点数。

```json
{"convention": {"custom": [
    {"index": 0, "parts": [
        {"offset": 0, "size": 4, "reg": "ecx"},
        {"offset": 4, "size": 4, "reg": "edx"}
    ]},
    {"index": 1, "stack_offset": 0, "size": 4, "floating": true}
]}, "num_args": 2}
```

## 预算、证据和扩展

- 每个参数的一次解释最多读取 1 MiB，数组元素和结构体字段合计最多 4,096 项，最多嵌套 16 层。默认预算更小。根节点深度为零，访问子项、解引用或展开命名类型各增加一层。另有限制布局复杂度、缓存类型声明量和展开标签总长度的检查。预算耗尽返回 `BUDGET_EXCEEDED`。
- 旧版字符串和固定偏移字段读取器也会拒绝超过 1 MiB 的读取请求，并防止地址回绕。旧版 `max_len` 仍按码元计数，新版 `DataType.string` 以字节为单位。
- 打开 `trace=True` 后，可查看 `memory_read`、`argument_length` 和 `named_type` 事件。成功读取数据库字节会记录 `static_memory_snapshot` 假设。证据数量上限可能减少显示的事件。
- 要访问同一调用点的其他参数，请继承 `ContextProcessor` 并实现 `process_context(self, value, port, context, recorder)`。通过 `context.argument(i)` 取得原始值，返回 `ValueLattice`。记录器是可选项，独立运行的处理链可能没有上下文。旧版处理器继续实现 `process(value, port)`。
