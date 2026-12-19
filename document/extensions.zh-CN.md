# 复用分析扩展

[English](extensions.md) · [用户手册](user_manual.zh-CN.md)

用 `ExtensionPack` 把多个脚本共用的指令定位器、调用约定和后处理器放在一起。将扩展包安装到 `ExtensionRegistry`，再把返回的快照交给各个提取器。这样，项目的规则只作用于选用了该快照的会话。

## 离线运行完整示例

使用已安装本包的 Python 3.13 或更高版本。下面的模拟 x86 调用者先将 7 写入 ECX，再统计其中值为 1 的位数，最后用 ECX 传递结果。示例新增处理 POPCNT 双 32 位寄存器形式的定位器、单参数调用约定和显示单位的处理器。原始参数仍是整数 3，处理值为 `3 bits`。

```python
from idanalysister import Concrete, ConventionBuilder, ParamExtractor, ValueKind
from idanalysister.extensions import (
    ExtensionPack, ExtensionRegistry, Instruction, Locator, LocatorOutcome,
    LocatorSpec, Operand, OperandKind, PostProcessor,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo


class PopCount(Locator):
    name = "demo.popcnt32"

    def matches(self, instr):
        return (
            instr.mnem == "popcnt"
            and len(instr.operands) == 2
            and all(op.kind is OperandKind.REG and op.dtype_size == 4 for op in instr.operands)
        )

    def extract(self, instr, dest_operand, ctx):
        if dest_operand != 0:
            return LocatorOutcome.not_applicable()
        src = instr.operands[1]
        prior = ctx.resolve_register(src.reg, instr.ea, src.dtype_size)
        if isinstance(prior, Concrete) and type(prior.value) is int:
            return LocatorOutcome.resolved(Concrete((prior.value & 0xffffffff).bit_count()))
        return LocatorOutcome.not_applicable()


class FormatCount(PostProcessor):
    def __init__(self, unit):
        if unit not in ("bits", "flags"):
            raise ValueError("unsupported unit")
        self.unit = unit

    def process(self, value, port):
        if isinstance(value, Concrete) and type(value.value) is int:
            return Concrete(f"{value.value} {self.unit}", ValueKind.STRING)
        return value


def count_abi():
    return ConventionBuilder("count_abi").reg(0, "ecx", size=4).build()


pack = ExtensionPack(
    "counts", "1.0",
    locators=(LocatorSpec(PopCount.name, PopCount),),
    conventions={"count_abi": count_abi},
    postprocessors={"format_count": FormatCount},
)
base = ExtensionRegistry()
snapshot = base.install(pack)
request = {
    "convention": "count_abi",
    "num_args": 1,
    "arg_types": {"0": {"type": "custom", "postprocessors": [["format_count", {"unit": "bits"}]]}},
}

port = FakeIdaPort(pointer_size=4)
ecx = port.register_by_name("ecx")
dst = Operand(OperandKind.REG, 0, reg=ecx, dtype_size=4)
src = Operand(OperandKind.REG, 1, reg=ecx, dtype_size=4)
seven = Operand(OperandKind.IMMEDIATE, 1, imm_value=7, dtype_size=4)
target = Operand(OperandKind.NEAR, 0, addr=0x2000)
port.add_instructions([
    Instruction(0x1000, "mov", 1, 5, (dst, seven), (True, False), (False, True)),
    Instruction(0x1005, "popcnt", 2, 4, (dst, src), (True, False), (False, True)),
    Instruction(0x1009, "call", 3, 5, (target,), (False,), (True,), is_control_transfer=True),
])
port.set_function(0x1000, 0x100e, (BasicBlockInfo(0x1000, 0x100e, (), ()),))
port.set_function(0x2000, 0x2001)
with ParamExtractor(port=port, extensions=snapshot) as ex:
    abi, count, specs = ex.build_from_config(request)
    result = ex.extract_call(0x1009, convention=abi, num_args=count, arg_types=specs, trace=True)
    arg = result.argument(0)
    assert arg.raw_value == Concrete(3)
    assert arg.processed_value.value == "3 bits"
    print(arg.processed_value.value)

assert snapshot.without("counts").manifest() == base.manifest()
assert snapshot.manifest()["packs"][0]["version"] == "1.0"
```

在 IDA 内使用时，可以省略 `FakeIdaPort` 样例的构造，改用 `ParamExtractor(extensions=snapshot)`，传入符合该约定的实际调用指令地址。通过 `ex.build_from_config(request)` 让传参位置和解释规则与指令处理器来自同一快照。返回的三个值也适用于 `extract_calls`、`start_batch` 和 `extract_batch`。

## 注册与生命周期

| 操作 | 行为 |
|---|---|
| `ExtensionPack(name, version, *, locators=(), postprocessors={}, conventions={})` | 复制扩展声明。定位器以 `LocatorSpec` 序列传入，处理器和约定分别使用名称到 Python 工厂函数的映射。 |
| `ExtensionRegistry()` | 初始快照包含内置定位器、后处理器和调用约定。 |
| `new = old.install(pack)` | 先校验名称和冲突，再返回新快照。请保存返回值。 |
| `new = old.without("counts")` | 按扩展包的确切名称移除。名称不存在时引发 `KeyError`。已有的提取器继续使用原快照。 |
| `snapshot.manifest()` | 返回可转为 JSON 的独立字典，包含内置名称、扩展包名、版本、各项注册名称和定位器优先级，不包含工厂对象和处理器参数。 |
| `snapshot.locator_registry()` | 为一次会话创建新的指令分派表。构造失败时丢弃未完成的表。 |
| `snapshot.convention(name)` | 返回内置模板，或调用已注册的无参工厂，生成一个 `CallingConvention` 实例。 |
| `snapshot.create_postprocessor(name, **options)` | 用关键字参数调用选定的工厂。返回值必须是 `PostProcessor` 实例。需要读取同一次调用的其他参数时，可以使用 `ContextProcessor`。 |
| `snapshot.build_from_config(request)` | 等价于 `build_from_config(request, extensions=snapshot)`。显式快照忽略旧的进程级处理器注册，包括对内置工厂的替换。 |

名称区分大小写，长度为 1 至 64 个 ASCII 字符，以字母开头，后续可以包含字母、数字、点、下划线和连字符。版本标记还可以用数字开头并包含加号。版本用于标识和检查。同名包升级时，先移除旧版本，再将新版本装入返回的快照。定位器、处理器和约定分别使用独立的命名空间，各自包含对应的内置名称。

`LocatorSpec(name, factory, priority=0)` 在每次创建会话时调用无参工厂，返回对象的 `Locator.name` 必须与声明一致。优先级使用 32 位有符号整数，值越大越先执行。同优先级保留注册顺序，内置项先注册。请严格匹配操作数形式及宽度。第一个匹配的定位器负责该条指令，`extract` 返回 `LocatorOutcome.not_applicable()` 不会转交下一个定位器。示例只实现了逆向取值。正向追踪时默认的 `apply_forward` 会保守地将被写入的寄存器标记为未知。若已明确指令语义，可另行实现正向处理。

## 信任边界、错误与迁移

- 启用追踪后，自定义定位器和自定义处理器在实际使用时会分别记入 `custom_locator` 和 `custom_processor` 假设。示例采用默认的均衡模式。在严格模式中，依赖这些步骤的值会被保留为未知。可通过 `arg.assumptions` 和 `arg.candidates` 查阅原始证据。
- 仅安装可信的 Python 工厂。数据文件可以选择已注册的名称并提供参数，解析器不会根据数据中的名称导入模块。显式使用快照时，配置中的 `extensions` 键会引发 `ValueError`。请在工厂内部校验参数类型和范围。
- 安装时检查声明，不执行自定义工厂。创建会话或解析配置时才会执行相应的构造器。请让工厂返回独立实例并避免外部副作用。注册表无法撤销外部操作，也无法隔离扩展自己通过闭包或单例共享的状态。
- 重名会引发 `ValueError`，查不到已声明的名称会引发 `KeyError`，构造器失败会引发标明所选名称的 `ValueError`，工厂返回错误类型会引发 `TypeError`。后处理器在执行过程中失败时，该参数变为未知，可通过追踪记录定位出错步骤。
- 原有 `registry=`、`ex.registry.register(...)` 和 `register_postprocessor(...)` 调用仍然可用。创建提取器时，`registry=` 和 `extensions=` 二选一。不传显式快照时，配置解析保留进程级处理器查找行为。直接使用旧的 `ArgTypeSpec.c_string`、`wide_string` 和 `integer` 也会访问全局注册表。需要会话隔离时，请使用快照及其配置构造接口。
- 类型输入和多参数处理器见[数据类型](types.zh-CN.md)，寄存器对和浮点参数见[传参布局](abi.zh-CN.md)。
