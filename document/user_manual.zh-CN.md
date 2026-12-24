<p align="right"><a href="user_manual.md">English</a></p>

# idanalysister —— 用户手册

3.0 新增[项目复核](project-v3.zh-CN.md)、[联合证据](engine-v3.zh-CN.md)、[插件工作流](workflow-v3.zh-CN.md)及[批处理命令](automation-v3.zh-CN.md)。下方继续说明各个独立查询接口。

本手册按照**你想做什么**来组织，而不是按照代码包的内部结构——请直接跳转到与你当前场景匹配的小节。文档末尾提供了一份简明的逐模块参考,供你在需要深入了解时查阅（例如编写扩展、解读诊断信息等）。关于框架**为什么**要这样设计，请参阅 [`architecture.md`](architecture.md)（英文）。

## 目录

1. [安装与配置](#1-安装与配置)
2. [五分钟了解核心概念](#2-五分钟了解核心概念)
3. 场景手册
   - [3.1 使用已知的调用约定提取参数](#31-使用已知的调用约定提取参数)
   - [3.2 让 IDA 自动推断调用约定](#32-让-ida-自动推断调用约定)
   - [3.3 描述一个自定义/非标准调用约定](#33-描述一个自定义非标准调用约定)
   - [3.4 获取带类型、可读的输出](#34-获取带类型可读的输出)
   - [3.5 编写你自己的后处理器（例如解密例程）](#35-编写你自己的后处理器例如解密例程)
   - [3.6 求出函数内部某一点的参数值（对应 requirement.md 的 3.3）](#36-求出函数内部某一点的参数值)
   - [3.7 处理框架尚不认识的指令形式](#37-处理框架尚不认识的指令形式)
   - [3.8 用声明式方式（dict / JSON / YAML）配置一切](#38-用声明式方式dict--json--yaml配置一切)
   - [3.9 开启可选的 Hex-Rays 兜底机制](#39-开启可选的-hex-rays-兜底机制)
   - [3.10 调整性能与解析预算](#310-调整性能与解析预算)
   - [3.11 读懂并诊断一个 `Unknown` 结果](#311-读懂并诊断一个-unknown-结果)
   - [3.12 复核单个调用点与导出证据](#312-复核单个调用点与导出证据)
   - [3.13 跟踪参数副本与派生值](#313-跟踪参数副本与派生值)
   - [3.14 批量分析与报告](#314-批量分析与报告)
   - [3.15 IDA 原生插件](#315-ida-原生插件)
   - [3.16 跨函数追溯参数和返回值](#316-跨函数追溯参数和返回值)
   - [3.17 类型解释与双引擎比较](#317-类型解释与双引擎比较)
   - [3.18 证据等级与分析策略](#318-证据等级与分析策略)
   - [3.19 从调用发现到复核交接](#319-从调用发现到复核交接)
4. [逐模块参考](#4-逐模块参考)
5. [为你自己的扩展编写测试](#5-为你自己的扩展编写测试)
6. [常见问题 / 故障排查](#6-常见问题--故障排查)
7. [运行测试套件](#7-运行测试套件)

---

## 1. 安装与配置

```sh
cd IDAnalysister
python3.13 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

在 IDA 内部（或者由 `idalib` 驱动的无界面脚本中），在导入之前先把 `src/` 加入路径：

```python
import sys
sys.path.insert(0, "/path/to/IDAnalysister/src")

from idanalysister import ParamExtractor, CDECL, STDCALL, FASTCALL, THISCALL, MS_X64, SYSV_X64
```

`import idanalysister` 本身在 IDA 之外也能正常工作（单元测试套件正是这样运行的）——只有在不传入显式 `port=` 参数就构造 `ParamExtractor()` 时才需要一个正在运行的 IDA/`idalib` 会话，因为这正是它构建真实适配器（`adapters.ida_port_impl.IdaPortImpl`）的时刻。

## 2. 五分钟了解核心概念

**`ParamExtractor`**（`idanalysister.ParamExtractor`）管理 IDA 适配器、指令缓存和定位器注册表，提供以下查询。

- `extract_call(call_ea, func_ea=None, convention=None, num_args=None, arg_types=None, *, trace=False)` 分析一个调用点或尾跳。
- `extract_calls(func_ea, convention=None, num_args=None, arg_types=None, *, trace=False, cancel=None, on_progress=None)` 解析目标的已知调用引用。
- `extract_batch(targets, ...)` 分析多个函数。用 `start_batch(targets, ...)` 手动调度，见 §3.14。
- `resolve_argument_at(func_ea, arg_index, target_ea, convention=None, num_args=None)` —— 对应需求文档 3.3：解析某个参数在 `func_ea` 函数体内某一具体位置处的值。
- `entry_layout(func_ea, convention=None, num_args=None)` 查询函数入口的寄存器视图和栈偏移。
- `track_argument(func_ea, arg_index, target_ea, convention=None, num_args=None)` 返回副本、派生值和访问记录，见 §3.13。
- `summarize_function`、`trace_origin` 和 `trace_return` 分别用于生成函数摘要、追溯实参来源和查询特定调用的返回值，见 §3.16。
- 使用 `DataType`、`ArgTypeSpec.buffer` 和 `engine_mode="compare"` 解释和核对参数，见 §3.17。

**每一个被解析出的值**都是以下五种形态之一（定义在 `idanalysister.core.values` 中），你会一直用类型判断来处理它们：

| 类型 | 含义 |
|---|---|
| `Concrete(value, kind)` | 完全已知——一个立即数、经过常量折叠的算术结果，或内存内容。 |
| `MemoryRef(addr, value)` | 一次解引用的结果：`addr` 是读取来源的地址，`value` 是那里存放的内容（如果 `value` 本身又是一个指针，可以继续链式解引用）。 |
| `Symbolic(expr)` | 通过数据流被精确跟踪，但不是编译期常量——例如 `"arg0"`（仍然是最初传入、未被修改过的参数）或 `"ret(0x4010a0)"`（某次具体调用的返回值）。 |
| `MutatedRegion(base_expr, via)` | 相对于某个被跟踪指针的内存被以非常量下标写入过（例如在循环内部）——指针本身可能依然被精确掌握，即便其指向的内容没有被当作标量状态跟踪。 |
| `Unknown(reason, detail)` | 无法被静态确定；`reason` 是一个 `core.diagnostics.UnknownReason` 枚举值——见 [§3.11](#311-读懂并诊断一个-unknown-结果)。 |

`Symbolic` 也可以表示某个值的**一部分**：`"(arg0 & 0xff)"` 就是原始参数的最低字节。

每一个 `ValueLattice` 都有一个 `.is_known` 属性（只有 `Unknown`，以及 `value` 为 `Unknown` 的 `MemoryRef`，才为 `False`）。`ArgumentResult`（你为每个参数拿到的结果对象）还额外携带 `.raw_value`、`.processed_value`（经过后处理之后的值，如果没有声明类型则与原始值相同）、`.label`，以及 `.source`（`"raw"` 或 `"hexrays_fallback"`）。

---

## 3.1 使用已知的调用约定提取参数

最常见的情形：你已经知道（或者愿意假设）调用约定。

```python
from idanalysister import ParamExtractor, CDECL

extractor = ParamExtractor()
report = extractor.extract_calls(func_ea=0x00401000, convention=CDECL, num_args=2)

print(f"{report.call_count} 个调用点")
for site in report.call_sites:
    print(hex(site.call_ea))
    for arg in site.arguments:
        print(f"  arg{arg.index} = {arg.raw_value!r}")
```

内置模板位于 `idanalysister.conventions.templates`（同时也在包顶层重新导出：`from idanalysister import CDECL, STDCALL, FASTCALL, THISCALL, MS_X64, SYSV_X64`）：

| 常量 | 调用约定 |
|---|---|
| `CDECL` | 所有参数从右到左依次 `push` 入栈；由调用者负责清栈。 |
| `STDCALL` | 从调用者视角看,栈布局与 cdecl 相同（清栈由被调用者负责，这一点对本框架而言无需关心）。 |
| `FASTCALL` | MSVC `__fastcall`：前两个参数分别在 `ecx`、`edx` 中；其余参数入栈。 |
| `THISCALL` | MSVC `__thiscall`：`this` 指针在 `ecx` 中；其余参数入栈。 |
| `MS_X64` | Microsoft x64 ABI：前四个参数分别在 `rcx`、`rdx`、`r8`、`r9` 中；其余参数依次位于 `[rsp+0x20]`、`[rsp+0x28]`…… |
| `SYSV_X64` | System V AMD64 ABI（Linux/macOS）：前六个参数分别在 `rdi`、`rsi`、`rdx`、`rcx`、`r8`、`r9` 中；其余参数依次位于 `[rsp+0]`、`[rsp+8]`…… |
| `AAPCS64` | 小端 AArch64 的整数和指针，前八个使用 `X0` 至 `X7`，其余从 `[SP]` 起每槽 8 字节。 |

这里必须提供 `num_args`——仅凭一个模板本身无法知道某次具体调用到底有多少个参数。

可以用函数名和内置模板名查询，例如 `extractor.extract_calls("CreateFileA", "stdcall", 7)`。路径、内存与函数摘要查询的 `func_ea`、`discover_calls` 的调用者以及普通和增量批次的目标都支持名称。单个字符串代表一个目标。`BatchTarget` 可以分别指定函数名和约定名。名称找不到或有歧义时会抛出 `ValueError`，并可能提供相近名称。多个修饰名匹配时，请使用完整修饰名或地址。指令地址和签名映射的键仍应使用整数。

经确认的跳转桩可以把调用归到最终目标，追踪中的 `jump_stub` 事件记录第一跳。即使同一目标还有其他跳转桩或直达调用，也会保留无人调用的桩自身的跳转。详见[审计案例](audit-2.0.1.zh-CN.md)。

这里的"`push` 入栈"描述的是参数最终所在的位置，而不是写入它的指令。`CDECL` 同样能找到用 `mov [esp+N], ...` 写入的参数（较旧版本的 mingw 和 gcc），以及在嵌套调用之前压入的参数，例如 `g(f(2), 1)`。

## 3.2 让 IDA 自动推断调用约定

如果 IDA 已经识别出了该函数的原型（通过签名匹配、用户手动设置的类型，或 IDA 自身的分析），你可以两个参数都不传：

```python
report = extractor.extract_calls(func_ea)  # 调用约定和参数个数都从 IDA 的原型中读取
```

这在内部会调用 `idanalysister.conventions.inference.infer(func_ea, port)`，它直接读取 `ida_typeinf.func_type_data_t`/`argloc_t`——因此能够正确处理寄存器与栈混合的调用约定（包括 x86-64，因为其 ABI 本身并没有编码在 `callcnv_t` 里），完全不需要猜测。如果 IDA 没有原型信息，则使用该平台惯用的调用约定，此时你需要自行提供 `num_args`（否则会抛出 `ConventionError`，让你立刻发现问题，而不是悄悄得到错误结果）：

| 数据库 | 没有原型时使用的调用约定 |
|---|---|
| 32 位 x86 | `CDECL` |
| x86-64 PE | `MS_X64` |
| x86-64 ELF、Mach-O | `SYSV_X64` |
| 其他 x86-64 文件 | 显式传入 `convention`。缺少约定时抛出 `ConventionError`。 |
| 小端 AArch64 | `AAPCS64` |

如果 IDA 的原型显示该函数没有参数，而你传入了非零的 `num_args`，则以你的为准，同样按上表选择调用约定。

如果原型中**已有**一些参数，而 `num_args` 要求得更多，则多出的参数会按该原型自身的调用约定所规定的位置去查找，每个参数按一个指针的大小计算。这适用于 `printf` 的可变参数部分，或者 IDA 猜出的参数个数偏少的情况。如果原型中参数的存放方式不符合任何内置调用约定，则多出的参数为 `Unknown`。

对于已声明类型的参数，提取器会按类型宽度读取。例如，单字节的栈参数只读取槽位的第一个字节。如果类型要求 8 字节，却只能确定其中 4 字节，结果就是 `Unknown`。

你也可以显式调用推断逻辑并检查结果：

```python
from idanalysister.conventions.inference import infer

convention = infer(func_ea, extractor.port)
if convention is not None:
    print(convention.name, convention.arg_count)
```

## 3.3 描述一个自定义/非标准调用约定

对于手写、经过混淆或其他非标准的调用约定，可以用声明式的方式组合各种参数定位策略——完全不需要新写解析器代码：

```python
from idanalysister.conventions.custom_builder import ConventionBuilder

convention = (
    ConventionBuilder("my_convention")
    .reg(0, "rcx")            # 参数 0 在调用时位于 rcx
    .reg(1, "rdx")            # 参数 1 位于 rdx
    .stack_offset(2, 0x28)    # 参数 2 是调用时 [rsp+0x28] 处的值
    .stack_push(3, 0)         # 参数 3 来自 push 序列；position 0 表示调用前最后一次 push
    .build()
)
report = extractor.extract_calls(func_ea, convention=convention, num_args=4)
```

传给 `.reg()` 的寄存器名决定读取宽度。例如，`.reg(0, "cx")` 读取 `ecx` 的低 16 位，`.reg(0, "ch")` 读取第 8 到第 15 位。

`.stack_push(index, position)` 中的 `position` 从调用时的**栈顶**开始计数。`0` 表示 `call` 之前最后一次 `push` 存放其值的位置，`1` 表示再往前一次 `push` 所对应的槽位，依此类推。

如果某个参数序号既没有声明 `.reg()`，也没有声明 `.stack_offset()` 或 `.stack_push()`，那么一旦 `slots()` 被求值就会抛出 `idanalysister.errors.ConventionError`——配置错误会被立刻捕获，而不是悄悄产生一个错误的结果。

## 3.4 获取带类型、可读的输出

声明每个参数**是什么类型**，就能在原始值之外同时拿到经过后处理的结果：

```python
from idanalysister.typespec.argtype import ArgTypeSpec

arg_types = {
    1: ArgTypeSpec.c_string(1, label="filename"),
    2: ArgTypeSpec.wide_string(2, label="message"),
    3: ArgTypeSpec.integer(3, hex_format=True, label="flags"),
}
report = extractor.extract_calls(func_ea, convention=CDECL, num_args=4, arg_types=arg_types)

for site in report.call_sites:
    filename = site.argument(1)
    print(filename.label, "=", filename.processed_value)
```

`arg.raw_value` 不受 `arg_types` 影响——它始终是直接解析出来的结果。`arg.processed_value` 则是 `raw_value` 经过声明的后处理链之后的结果（如果该序号没有声明类型，则与 `raw_value` 相同；如果 `raw_value` 本身已经是 `Unknown`，后处理会被完全跳过,而不会对一个无意义的值继续操作）。

内置的 `ArgTypeSpec` 构造方法：

| 构造方法 | 产生的结果 |
|---|---|
| `ArgTypeSpec.c_string(index, label=None, max_len=4096)` | 将一个指针形态的值解引用为窄字符（UTF-8/Latin-1）C 字符串。 |
| `ArgTypeSpec.wide_string(index, label=None, max_len=4096)` | 同上，但解码为 UTF-16LE。 |
| `ArgTypeSpec.integer(index, hex_format=False, label=None)` | 转换为普通整数；可选地格式化为十六进制字符串。 |
| `ArgTypeSpec.custom(index, *postprocessors, label=None)` | 运行任意一串 `PostProcessor` 实例——见 §3.5。 |

## 3.5 编写你自己的后处理器（例如解密例程）

继承 `idanalysister.postproc.base.PostProcessor`。`process(value, port)` 接收上一步产生的 `ValueLattice` 以及当前活跃的 `IdaPort`（用于读取内存），并且必须返回一个 `ValueLattice`——不要抛出异常（后处理链本身也会做防御性包装，但一个规范的后处理器应当在自己的失败路径上主动返回 `Unknown`）：

```python
from idanalysister.postproc.base import PostProcessor
from idanalysister.core.values import Concrete, MemoryRef, ValueKind, unknown
from idanalysister.core.diagnostics import UnknownReason

def _address_of(value):
    if isinstance(value, Concrete) and isinstance(value.value, int):
        return value.value
    if isinstance(value, MemoryRef) and isinstance(value.value, Concrete) and isinstance(value.value.value, int):
        return value.value.value
    return None

class XorDecrypt(PostProcessor):
    name = "xor_decrypt"

    def __init__(self, key: bytes, length: int):
        self.key = key
        self.length = length

    def process(self, value, port):
        addr = _address_of(value)
        if addr is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        raw = port.read_bytes(addr, self.length)
        if raw is None:
            return unknown(UnknownReason.MEMORY_READ_FAILED)
        decoded = bytes(b ^ self.key[i % len(self.key)] for i, b in enumerate(raw))
        return Concrete(decoded, ValueKind.BYTES)
```

直接使用：

```python
arg_types = {0: ArgTypeSpec.custom(0, XorDecrypt(key=b"\x5a", length=16))}
```

串联多个步骤——它们按顺序执行，一旦遇到 `Unknown` 就会短路：

```python
ArgTypeSpec.custom(0, XorDecrypt(key=b"\x5a", length=16), SomeOtherStep())
```

或者按名称注册它，这样就可以从声明式配置（§3.8）中引用它，而不必直接导入：

```python
from idanalysister.postproc.registry import register_postprocessor
register_postprocessor("xor_decrypt", XorDecrypt)
```

这里的 `port` 就是全框架统一使用的 `IdaPort` 接口——对后处理器有用的方法包括：`read_bytes(addr, size)`、`read_int(addr, size, signed=False)`、`read_cstring(addr, max_len)`、`read_wstring(addr, max_len)`、`is_mapped(addr)`。

## 3.6 求出函数内部某一点的参数值

这正是 requirement.md 明确点名的场景：某个参数是一个指向加密数据的指针，函数原地对其解密，而你想要的是**某个特定调用之前**、解密完成之后的那个值：

```python
value = extractor.resolve_argument_at(
    func_ea=0x00401000,
    arg_index=0,
    target_ea=0x00401050,   # 你关心的那条指令的地址
    convention=MS_X64,
    num_args=1,
)
```

返回结果的含义：

- 如果在所有到达 `target_ea` 的路径上，该参数所在的寄存器都从未被重新赋值（这是最常见的情形——一个缓冲区指针在解密循环中存活了下来，因为循环是通过一个可变下标去修改缓冲区内容，而不是修改指针本身），你会得到 `Symbolic("arg0")`，也就是"仍然完全是最初传入的那个参数"。
- 如果在所有到达该点的路径上，它都被重新赋值为同一个编译期常量，你会得到 `Concrete(...)`。
- 如果不同路径上的结果互相矛盾，或者某个循环内被跟踪的值始终无法收敛，你会得到 `Unknown(DIVERGENT_PATHS)` 或 `Unknown(LOOP_NON_CONVERGENT)`。
- 如果参数先被保存到某个局部变量，该局部变量的地址随后被传给了某次调用，之后又从中读回，你会得到 `Unknown`：被调用方可能已经修改了它（见 [§3.11](#311-读懂并诊断一个-unknown-结果)）。

从 0.3.0 起，参数入口可以是寄存器或栈槽。用 `entry_layout` 核对位置，原位置被覆盖后用 `track_argument` 查找其他副本。无法确定入口布局时返回 `Unknown(UNSUPPORTED_OPERAND_SHAPE)`。详见[§3.13](#313-跟踪参数副本与派生值)。

**该引擎解析的是指针本身的身份，而不是解密后的字节内容。** 如果你需要实际解密后的内容，先确认指针已经被解析为某个具体的、已知的值,然后使用一个自定义后处理器（§3.5）自行读取并解码该地址处的内存——引擎故意不会去猜测"这看起来像一个 XOR 循环"并凭空编造解密后的数据。

## 3.7 处理框架尚不认识的指令形式

如果 `extract_calls`/`resolve_argument_at` 针对目标二进制中使用的某条指令报告了 `Unknown(UNSUPPORTED_INSTRUCTION)`，添加一个 `Locator` 即可——不需要修改任何核心文件。参照
`src/idanalysister/locators/extension_points.py`（一个完整、可直接运行的示例：`not reg`，按位取反）：

```python
from idanalysister.locators.base import Locator, LocatorOutcome
from idanalysister.core.insn_model import OperandKind
from idanalysister.core.values import Concrete, ValueKind

class MyLocator(Locator):
    name = "my_form"

    def matches(self, instr):
        # 只需做低成本的形态判断：助记符 + 操作数类型
        return instr.mnem == "my_mnemonic" and instr.operand(0).kind is OperandKind.REG

    def extract(self, instr, dest_operand, ctx):
        # 对尚未解析的源操作数，可以调用
        # ctx.resolve_register(reg, before_ea) / ctx.resolve_memory(base_reg, disp, before_ea, size) 递归求解
        return LocatorOutcome.resolved(Concrete(0, ValueKind.INT))

extractor = ParamExtractor()
extractor.registry.register(MyLocator())
```

几点说明：

- `matches()` 只需要识别指令的**形态**——解析器在调用 `extract()` 之前，已经通过 IDA 自身的 `CF_CHG*` 操作数写标志确认了这条指令确实写入了被查询的寄存器/内存位置。你完全不需要判断"这是不是正确的定义点"，只需要判断"这条指令产生了什么值"。
- 对于你不处理的操作数形态,应返回 `LocatorOutcome.not_applicable()`——绝不要对不确定的形态猜一个值出来。
- 如果你还希望这条指令在**正向**解析（§3.6）过程中也被正确建模，请同时重写 `apply_forward(self, instr, state)`（可参考 `arithmetic_locators.py` 中 `AddSubRegImmLocator` 的完整示例）。如果不重写，安全的默认行为会在正向遍历时保守地把该指令写入的寄存器置为未知——正确但不够精确。
- 如果你的指令只是在寄存器与内存之间**搬运**一个值，请重写 `copied_value(self, instr, read)` 并返回 `read(源操作数)`。否则正向解析不会把这个值带过去，因为仅凭操作数标志无法区分"搬运"和"计算"。
- 读取寄存器时请传入操作数的大小（`ctx.resolve_register(op.reg, instr.ea, op.dtype_size)`）：`cx` 与 `ecx` 共用同一个寄存器编号。`locators._common.read_operand` 对任意类型的操作数都会这样处理。
- `extractor.registry` 是该 `ParamExtractor` 实例私有的；在一个 extractor 上注册的东西不会影响另一个,也完全不需要修改 `locators/base.py` 中的 `default_registry()`，除非你希望把自己的定位器作为内置组件提供给所有用户使用。

## 3.8 用声明式方式（dict / JSON / YAML）配置一切

对于绝大多数任务，完全不需要导入调用约定/类型规格相关的类，把整个请求表达成一个纯 `dict` 即可——这对配置文件、命令行工具，或构建在本包之上的 UI 都很方便：

```python
from idanalysister.config.schema import build_from_config

config = {
    "convention": "fastcall",
    "num_args": 3,
    "arg_types": {
        1: {"type": "c_string"},
        2: {"type": "integer", "hex": True},
    },
}
convention, num_args, arg_types = build_from_config(config)
report = extractor.extract_calls(func_ea, convention, num_args, arg_types)
```

以配置形式描述一个自定义调用约定：

```python
{"convention": {"custom": [
    {"index": 0, "reg": "rcx"},
    {"index": 1, "stack_offset": 0x28},
    {"index": 2, "stack_push": 0},
]}}
```

以配置形式引用一个（已在 §3.5 中注册过的）自定义后处理器：

```python
{"arg_types": {0: {"type": "custom", "postprocessors": [("xor_decrypt", {"key": b"\x5a", "length": 16})]}}}
```

参数个数和序号应为非负整数，JSON 键名可以使用十进制数字字符串。每个自定义槽位只能指定一个位置，`hex` 选项需要布尔值。如果位置冲突、参数类型的序号在转换后重复或参数个数无效，`build_from_config` 会抛出 `ValueError`。

框架没有内置 YAML 依赖。请自行加载 YAML 并把得到的 `dict` 传入 `build_from_config`。

## 3.9 开启可选的 Hex-Rays 兜底机制

如果本地针对目标架构有已授权的 Hex-Rays 反编译器，可以让它去填补原始引擎判定为 `Unknown` 的那些值：

```python
extractor = ParamExtractor(use_hexrays_fallback=True)
report = extractor.extract_calls(func_ea, convention=CDECL, num_args=2)
for arg in report.call_sites[0].arguments:
    print(arg.index, arg.raw_value, arg.source)  # source 取值为 "raw" 或 "hexrays_fallback"
```

这个选项永远是按需开启的，并且绝不会覆盖原始引擎已经成功解析出的值。它的结果按参数的传递位置（寄存器或栈偏移）对应，因此即使反编译器的原型与你指定的不同，也不会错位。`arg.source` 会明确告诉你每个值究竟是哪个引擎产出的，因此来自 Hex-Rays 的结果永远不会被悄悄混入、变得与原始结果无法区分。如果 Hex-Rays 未被授权或不可用，这个开关就是一个空操作（会记录日志，但不会报错），框架仍然可以仅凭原始引擎正常工作。关于为什么这是一个可选项而不是默认行为，见
[`architecture.md` 第 10 节](architecture.md#10-hex-rays-optional-never-primary-adaptershexrays_backendpy)。另外需要注意，目前 Hex-Rays 交叉验证只覆盖调用点提取（3.1），尚不覆盖函数内部正向解析（3.6 / 3.3）。

## 3.10 调整性能与解析预算

```python
extractor = ParamExtractor(
    max_steps=200,     # 每次查询的指令步数预算
    max_blocks=64,      # 每次反向查询的基本块数量预算
    cache_size=4096,     # 指令/交叉引用缓存大小（LRU），在同一个 extractor 的所有调用间共享
)
```

如果在一些规模合理但偏大的函数上遇到了 `Unknown(BUDGET_EXCEEDED)`，可以调高 `max_steps`/`max_blocks`；如果需要在超大二进制文件上获得更紧的最坏情况延迟，则可以调低它们。建议在多次 `extract_calls`/`resolve_argument_at` 调用之间复用同一个 `ParamExtractor`，而不是每次都重新构造一个,这样才能从 `cache_size` 中获益。

`resolve_argument_at` 会从函数开头一直模拟执行到目标位置，而不是反向寻找某一个定义。它的上限是 `max_steps` 的每一步对应 50 条指令：默认为 10,000 条，循环中的代码每模拟一次就计数一次。

两个引擎还会扫描整个函数以跟踪栈地址。这项扫描有独立的 20,000 条指令上限。如果扫描提前中止，依赖缺失栈信息的查询会返回带原因的 `Unknown`。

默认会在 IDB 变化后自动刷新缓存，见 §3.14。手动模式下修改单条指令后，可用该指令的起始地址调用 `extractor.cache.invalidate(ea)`。这也会刷新新旧调用目标的交叉引用。若修改涉及多条指令或改变了指令边界，请调用 `extractor.cache.invalidate()`。

## 3.11 读懂并诊断一个 `Unknown` 结果

```python
from idanalysister import MemoryRef, Unknown

value = arg.raw_value
while isinstance(value, MemoryRef):
    value = value.value
if isinstance(value, Unknown):
    print(value.reason, value.detail)
```

| `UnknownReason` | 含义 | 该怎么办 |
|---|---|---|
| `NO_DEFINITION_FOUND` | 一直回溯到函数入口（或正向分析的起点）都没有找到写入该位置的指令；或者回溯过程中跨越了一条 `call`，而被追踪的是调用者保存（volatile）寄存器，被调用方可以随意破坏它；或者被查询的是栈上的位置，而此后栈指针移动了未知的距离（`alloca`、`and esp, -16`）。 | 通常意味着这个值确实来自更上层的调用链，或者函数依赖调用者已经预先设置好的寄存器——在很多情况下这是符合预期的。若 `detail` 中提到了某条 call，说明该值是在这条调用之前写入某个 volatile 寄存器的，并不是被调用方返回后的实际内容。 |
| `DIVERGENT_PATHS` / `DIVERGENT_SYMBOLIC` | 两条控制流路径上的值互相矛盾。 | 这不是 bug——框架拒绝猜测。可以考虑改用 `resolve_argument_at`，把 `target_ea` 定在你关心的那一条具体路径上。 |
| `BUDGET_EXCEEDED` | 触发了步数/基本块数量上限。 | 调高 `max_steps`/`max_blocks`（见 §3.10）。 |
| `UNSUPPORTED_INSTRUCTION` | 没有任何 `Locator` 认得这条指令是一个"定义点"。 | 添加一个——见 §3.7。 |
| `UNSUPPORTED_OPERAND_SHAPE` | 某个定位器匹配上了助记符，但操作数的具体组合不匹配；某个参数槽位根本无法被解析为寄存器/偏移量；操作数带变址（`[base+index*scale]`）或是 `fs:`/`gs:` 段相对寻址，因而不对应唯一的静态地址；某次写入只覆盖了被追踪寄存器的一部分（对 `eax` 追踪时遇到 `mov al, 5`）或被查询内存的一部分；或者某个带变址、带 `rep` 前缀或经由未知指针的写入可能与被查询的位置重叠。 | 先看 `detail`，它会给出具体指令与具体原因。最常见的仍是调用约定不匹配，先检查 `convention`/`num_args`；否则需要扩展相应的定位器。 |
| `MEMORY_READ_FAILED` | 计算出的地址在 IDB 中没有数据。 | 对于没有本地写入定义的栈/堆地址,或者确实未映射的区域，这是预期行为。 |
| `INDIRECT_CONTROL_FLOW` | 预留给间接调用/跳转导致静态确定性被打破的情形。 | 仅供参考。 |
| `LOOP_NON_CONVERGENT` | 该值在循环的每次迭代中都会变化（循环计数器、不断移动的指针）。 | 说明该值在那个位置确实不是一个单一常量。 |
| `ADAPTER_ERROR` / `INTERNAL_ERROR` | 底层 IDA 调用失败，或者在某个安全边界处捕获到了一个意外的内部异常。 | 检查 IDA 自身对该地址的分析结果；如果看起来像是框架本身的缺陷，请提交 issue。 |
| `MUTATED_MEMORY_CONTENT` | 该值位于某个局部变量中，而这个变量的地址曾被取走，此后的某次调用可能已经修改了它。使用 Hex-Rays 兜底时：该值是某个可写全局变量的内容。 | 如果你确定被调用方只会改动传给它的那个变量，可在 IDA 的栈视图中为该变量声明类型——见下文。 |

**以地址形式传出的局部变量。** 在 `fill(&x)` 之后，框架不再相信此前看到的对 `x` 的写入。受影响的栈帧范围取决于 IDA 对 `x` 的了解程度：

- `x` 有已声明的类型（`int`、`char[16]`、结构体）：恰好就是 `x` 本身。
- `x` 没有类型，只有 IDA 自动生成的 `_BYTE`/`_DWORD` 占位：从 `x` 一直到返回地址之间的全部内容。二进制文件并不记录一个无类型对象在哪里结束，而且 IDA 会把结构体的每个字段显示为独立的变量。

如果 `Unknown(MUTATED_MEMORY_CONTENT)` 掩盖了你需要的值，请在 IDA 的栈视图中为该变量指定类型，然后重新运行查询。手动模式下请先调用 `extractor.cache.invalidate()`。

**哪些值仍有可能过时。** 框架假定全局内存和堆内存在调用前后保持不变，并假定两个取值未知的指针指向不同的位置。见 [`architecture.md` 第 6 节](architecture.md#what-is-still-assumed)。

---

## 3.12 复核单个调用点与导出证据

例如，两个分支分别写入 1 和 2，汇合后又给参数加 4。分析员想确认的是调用时可能传入的 5 和 6。开启 `trace=True` 后，框架保留原始 `Unknown(DIVERGENT_PATHS)`，另行列出两个候选及其定义地址。把下面的地址替换成当前 IDB 中一条直接调用指令的起始地址，并选用适用的调用约定。

```python
from idanalysister import CDECL, ParamExtractor

extractor = ParamExtractor(max_evidence=128, max_candidates=8)
site = extractor.extract_call(0x401050, convention=CDECL, num_args=1, trace=True)
arg = site.argument(0)
print(arg.raw_value, arg.processed_value, arg.source)
print(arg.assumptions, arg.is_complete, arg.is_unique, arg.trace.truncated)
for step in arg.evidence:
    print(step.kind, step.ea, step.detail, step.address, step.width, step.depth)
for candidate in arg.candidates:
    print(candidate.value, [hex(ea) for ea in candidate.origins])

report = extractor.extract_calls(site.func_ea, CDECL, 1, trace=True)
print(report.to_json(indent=None))
site.export_json("call-site.json")
```

### 选择查询入口

- `extract_call(call_ea, func_ea=None, convention=None, num_args=None, arg_types=None, *, trace=False)` 返回一个 `CallSiteResult`，无需枚举目标的其他引用。直接调用或直接尾跳可从指令读取目标。对于间接调用或间接尾跳，请用 `func_ea` 指定假设的被调函数，内存操作数的地址可能只存放指针。
- `extract_calls(func_ea, ..., trace=True)` 批量分析 IDA 已识别的引用，过滤能解码为条件跳转的引用。未识别的间接调用可能缺失。单点与批量共用同一套参数解析规则。
- 地址无效、单点不在有效指令起始处、目标冲突、缺少间接目标、函数内普通跳转或无效的追踪选项会引发 `ValueError`。调用约定配置错误使用 `ConventionError`。正常解析失败看 `Unknown.reason` 和 `detail`。正向查询 `resolve_argument_at` 的接口保持不变。

### 从结果回到指令

| 字段 | 读法 |
|---|---|
| `arg.trace` | 关闭追踪时为 `None`，`evidence`、`assumptions`、`candidates` 为空元组，`is_complete` 和 `is_unique` 为 `None` |
| `arg.evidence` | 按引擎查询顺序排列。先看 `convention` 和 `slot`，再查 `definition` 的地址和 `depth` 嵌套层数，沿 `computed` 查看各层定义的计算结果。宽度以字节计，`address` 是被读取的地址，`ea` 是关联的指令或基本块地址，两者均可为空 |
| `arg.assumptions` | 本次参数查询及其候选探索遇到的假设代码，按首次出现去重。它们提醒分析员检查上下文，无法换算为可信度百分比 |
| `arg.path_evidence` | 从证据中筛出合并、条件移动、路径选择、候选结果、循环及截断事件 |
| `arg.candidates` | 每项含原始候选 `value` 和参与推导的定义地址 `origins`。可能含符号值或内存引用。候选不执行后处理，也不会覆盖主结果 |
| `arg.is_complete` | 在模型和预算内是否已得到全部候选。路径未解析、缺失控制流信息、依赖未解析指针互不重叠的假设或超出候选预算时为假 |
| `arg.is_unique` | 仅在候选完整且去重后只有一项时为真。它与处理后结果的 `is_known` 含义不同 |
| `arg.trace.truncated` | 有事件、来源地址或候选因上限被省略。单独截断事件不影响候选完整性 |
| `steps_used / blocks_used` | 初次反查与候选重算累计的步数和前驱块访问计数，包含预算检查。它们不计量耗时 |

若值无法确定，先读 `raw`、`stop` 和 `error`，再查 `merge`、`path`、`alternative` 和 `limit`。例如 `merge@0x130=0x110` 指在 0x130 处选择来自 0x110 的前驱。条件移动的 0 表示原目标，1 表示源操作数。遇到 `MemoryRef` 还要查看内层 `value` 的失败原因。启用 Hex-Rays 兜底后，`raw_value` 可能来自兜底引擎，`source` 标明来源，证据中的 `raw` 和候选仍对应原始引擎。`postprocess` 记录实际执行的处理步骤。

### 哪些假设需要复核

- `platform_convention`、`guessed_prototype` 和 `prototype_extension` 分别表示使用平台默认约定、IDA 猜测原型、补全原型之外的参数。
- `explicit_indirect_target` 与 `indirect_xref_target` 分别依赖显式指定的目标和 IDA 的间接引用。
- `static_memory_snapshot` 表示读取数据库静态内容，包括内置字符串与结构体字段读取。可写数据可能在运行时变化。`nonstack_memory_survives_call` 假定非栈内存在跨调用后保持不变。`unresolved_pointers_distinct` 假定无法解析的指针没有别名关系。
- `argument_padding` 表示宽度未知的栈参数剩余字节被当成填充。`push_sequence_without_stack_delta`、`downward_stack_adjustment` 和 `linear_fallback` 分别提示检查缺少栈差值时的压栈序列、动态栈调整方向和缺少基本块时的直线扫描。

每个参数默认保留 128 项事件和 8 个不同候选，两个上限都必须是正整数。分支重算最多执行 `min(64, 4 * max_candidates)` 次，每次仍受原有步数和基本块预算约束。循环内不固定某一条入边或条件移动结果。候选表示静态分析中的可能值，框架不证明每条路径都能实际执行。自定义定位器可能被重复调用，请避免副作用。自定义后处理只在主结果上运行，内部读取需由扩展自行说明。

### JSON 报告与基准

`ArgumentResult`、`CallSiteResult` 和 `ExtractionReport` 均支持 `to_dict()`、`to_json(indent=2)` 和 `export_json(path, indent=2)`。根对象含 `schema_version=1` 与 `type`。地址、指针和绝对值大于 `2**53-1` 的整数以十六进制字符串表示，字节串用 `{"encoding":"hex","data":"00ff"}`，枚举保存成员名。缩进可为 `None` 或 0 到 32。超过 64 层的内存引用、非有限浮点数和不支持的扩展对象会被拒绝。

保存时先写同目录临时文件，再替换目标文件。请确认输出路径，报告可能含有地址、原始数据和字符串，分享前请复核。运行 `python -m benchmarks.run --iterations 500 --batch-size 32` 可对比冷热缓存、分支、单点和批量的追踪开销。详见[基准说明](../benchmarks/README.md)，这里的模拟适配器结果不能推断真实 IDA 会话的延迟。

## 3.13 跟踪参数副本与派生值

设一个 Microsoft x64 函数将第五个参数保存到 RBX，随后清空原来的参数槽，再计算一个偏移地址。

```asm
mov rbx, [rsp+28h]
mov qword [rsp+28h], 0
lea rax, [rbx+10h]
call example
```

在 `call` 之前，`resolve_argument_at` 读取第五个参数的入口槽，结果是 `Concrete(0)`。`track_argument` 还会告诉你 RBX 中仍有原参数 `arg4`，RAX 中有派生值 `(arg4 + 0x10)`。将示例地址替换为当前数据库中函数入口和目标指令的起始地址。参数序号从 0 开始。

```python
from idanalysister import MS_X64, ParamExtractor

extractor = ParamExtractor()
func_ea, target_ea = 0x401000, 0x401030
print(extractor.entry_layout(func_ea, MS_X64, 5)[4])

result = extractor.track_argument(func_ea, 4, target_ea, MS_X64, 5)
print(result.entry, result.value, result.failure)
for loc in (*result.live_locations, *result.derived_values):
    print(loc.reg, loc.bit_offset, loc.space, loc.stack_offset, loc.size, loc.value.expr)
for event in result.uses:
    print(hex(event.ea), event.mnemonic, event.role, event.location)
print(result.last_use, result.last_uses)
result.export_json("argument-4.json")
```

### 确认入口布局

`entry_layout(func_ea, convention=None, num_args=None)` 返回按参数序号排列的元组。每个 `EntrySlot` 记录 `index`、字节宽度 `size`，以及寄存器编号 `reg` 或相对**函数入口 SP** 的字节偏移 `stack_offset`。栈偏移已计入近调用的返回地址，函数序言改变 SP 后仍使用同一个入口坐标。以下是内置模板对普通整型参数的布局。

| 调用约定 | 首个栈参数序号 | 调用前偏移 | 入口偏移 |
|---|---:|---:|---:|
| x86 cdecl / stdcall | 0 | 0 | 4 |
| x86 fastcall | 2 | 0 | 4 |
| x86 thiscall | 1 | 0 | 4 |
| Microsoft x64 | 4 | 0x20 | 0x28 |
| System V AMD64 | 6 | 0 | 8 |

Microsoft x64 的 0x20 字节预留区已经包含在调用前偏移中。函数有可用的 IDA 原型时，省略约定和参数数量可使用原型给出的布局与宽度。缺失、拆分、重叠或无法确认的槽位为 `None`，后续序号保持不变。自定义栈参数需明确声明入口偏移。例如，以下 32 位函数的第二个参数占两个字节。

```python
from idanalysister.conventions.custom_builder import ConventionBuilder

custom = (ConventionBuilder("custom32")
          .reg(0, "ecx")
          .stack_push(1, 0, entry_stack_offset=4, size=2)
          .build())
print(extractor.entry_layout(func_ea, custom, 2))
```

`stack_push` 和 `stack_offset` 描述调用前的位置，`entry_stack_offset` 单独描述入口坐标。省略入口偏移仍可反向提取。配置字典中也可以写 `{"index":1,"stack_push":0,"entry_stack_offset":4,"size":2}`。宽度只支持 1、2、4、8 字节，压栈参数不得宽于一个机器字。自定义寄存器可用 `reg(0, "ecx", size=2)` 指定较窄视图。参数表默认最多分配 65,536 项，`ParamExtractor(max_arguments=...)` 可调整显式及推断的参数数量上限。

### 解读 ArgumentTrackingResult

| 字段 | 说明 |
|---|---|
| `entry`、`value` | 入口布局和目标指令执行前该位置的当前值，原位置被覆盖后可能是常量、其他符号值或未知值 |
| `live_locations` | 所有到达目标的已分析路径都能确认与入口参数相同的寄存器视图或栈槽 |
| `derived_values` | 可以证明与参数相关的变换，如固定偏移、位截断、零扩展或符号扩展。表达式 `zext32(...)` 中的 32 是源位宽，结果宽度看 `size` |
| `definitions` | 写入参数副本或派生值的指令，角色为 `write`。不把函数入口计为写入指令 |
| `uses` | 显式读取参数或派生值的指令，角色为 `read`、`base` 或 `index`。同一指令可产生多条使用记录。同寄存器异或清零不计读取 |
| `last_uses`、`last_use` | 按控制流回溯到的最后可确认使用地址集合。所有路径都存在使用且最后地址一致时，`last_use` 才有值 |
| `failure`、`stack_complete` | 整体分析失败时 `failure` 给出原因，位置和访问记录为空。寄存器分析成功但栈扫描不完整时 `stack_complete` 为假，栈信息不可依赖 |

`TrackedLocation.reg` 是父寄存器的编号，`bit_offset` 以位为单位。例如 AL 和 AH 的偏移分别为 0 和 8，两者可同时保留。栈位置由 `(space, stack_offset, size)` 唯一标识，只有 `space == "stack"` 的偏移才相对入口 SP。动态调整后的独立空间和未定位的帧指针空间不能混用。扩展后的寄存器可能同时出现在派生值列表及低位原始副本列表中。

`ArgumentAccess` 提供 `ea`、`mnemonic`、`operand_index`、`role` 和 `location`。记录按基本块地址及块内指令顺序展示，包含各分支中能确认的访问。目标指令在当前到达时尚未执行，循环中先前迭代的访问仍可能到达目标。分支合并后已失去身份的信息、隐式调用参数、任意堆内存和运行时可行性均不在保证范围。表达式派生链限制为 24 层。若查询超出整体预算，框架不会发布未收敛的副本。结果支持与 §3.12 相同的 JSON 导出方式。

## 3.14 批量分析与报告

假设要同时检查两个函数，一个接收字符串，另一个使用不同的调用约定。为每个目标创建 `BatchTarget`，再筛选第一个参数无法解析为字符串的调用。下例中的地址和约定需替换为当前 IDB 中的实际值。三个报告文件写入当前工作目录。

```python
from idanalysister import ArgTypeSpec, BatchTarget, CDECL, FASTCALL, ParamExtractor

requests = [
    BatchTarget(0x401000, CDECL, 2, {0: ArgTypeSpec.c_string(0, label="name")}),
    BatchTarget(0x402000, FASTCALL, 1),
]
with ParamExtractor() as extractor:
    report = extractor.extract_batch(requests, trace=True)

print(report.requested_targets, report.complete, report.cancelled, report.failures)
for group in report.group_by_argument(0):
    print(group.value, group.count)
print(report.group_by_caller().keys(), report.unique_values(1))
print(report.statistics(), report.statistics(raw=True))
review = report.filter(arg_index=0, type_name="c_string", kind="unknown")
review.export_html("strings.html")
report.deduplicate().export_csv("distinct.csv")
report.export_json("batch.json")
```

### 批次和取消

- 相同配置可简写为 `extractor.extract_batch([ea1, ea2], CDECL, 2)`。公共约定、数量和类型只应用于整数地址。`BatchTarget(func_ea, convention=None, num_args=None, arg_types=None)` 使用自身设置。省略约定和数量时需要可用原型。
- 目标按首次出现顺序处理，同一目标下的调用按地址升序排列。重复的相同请求只执行一次。冲突配置会抛出 `ValueError`。独立构造的后处理链可能不同，重复请求请复用同一个配置对象。
- `BatchReport.reports` 是各目标的 `ExtractionReport`，`call_sites` 是平铺的调用点。各目标的原型、约定或准备失败会记录在 `failures`，其余目标继续执行。无调用点的成功目标仍有一份空报告。`complete` 表示请求都执行完且没有目标失败，某个参数为 `Unknown` 不影响这一标记。
- `extract_calls` 和 `extract_batch` 都接受关键字回调 `cancel` 和 `on_progress`。每步开始前调用无参的 `cancel()`，返回真则停止。每步后调用 `on_progress(p)`。回调异常会传回调用方。单目标配置错误仍会抛出 `ConventionError`。
- `start_batch` 用于手动调度。每次 `step()` 准备一个目标或检查一个引用。返回真表示还有工作。也可用 `job.run(cancel=..., on_progress=...)` 完成剩余任务。`progress` 中的 `completed_targets` 计入已处理的失败目标，`processed_refs` 和 `total_refs` 针对当前目标，`completed_sites` 是累计得到的调用数。条件跳转和目标不符的直接跳转会被跳过。

```python
from idanalysister import CDECL, ParamExtractor

def progress(p):
    print(p.completed_targets, p.total_targets, p.completed_sites, p.func_ea)

with ParamExtractor() as extractor:
    job = extractor.start_batch([0x401000, 0x402000], CDECL, 2)
    while job.step():
        progress(job.progress)
        if job.progress.completed_sites >= 100:
            job.cancel()
    partial = job.result()

print(partial.cancelled, partial.complete, partial.call_count)
```

取消在调用点之间生效。单次解析或后处理可能仍需时间。请在 IDA 主线程推进任务。任务结束前读取 `result()` 会抛出 `RuntimeError`。已取消的批次只发布已完成的调用点，正在处理的目标会标记为 `cancelled`。若准备尚未完成，可能没有对应报告。可对照 `requested_targets`、`reports` 和 `failures` 检查遗漏。取消后请重新发起任务以获得完整结果。

### 筛选、统计和比较

单目标和多目标报告都支持下表的查询。筛选创建新报告，保留命中调用的所有参数及原批次覆盖情况。默认按后处理值查询，传 `raw=True` 改用原始值。统计只覆盖当前报告中 IDA 已识别的引用，可能遗漏未建立引用的间接调用。

| 操作 | 说明 |
|---|---|
| `filter(caller_ea=..., start_ea=..., end_ea=..., status=...)` | 按调用者入口、调用指令的半开地址区间和整条调用的状态筛选，均可省略 |
| `filter(arg_index=..., type_name=..., kind=..., reason=..., text=...)` | 同一个参数必须满足全部指定条件。类型是声明的 `c_string`、`wide_string`、`integer` 或 `custom`，原因接受 `UnknownReason` 或枚举名。文本在标签、声明类型、来源和值中匹配，忽略大小写 |
| `filter_known()`、`filter_unknown()` | 前者保留非空且全部已知的调用，符号表达式也算已知。后者保留有未知值的调用。传入序号可只检查一个参数 |
| `statistics()` | `total` 是调用数。全为常量、全未知、其他非空、零参数分别计入 `fully_resolved`、`unresolved`、`partially_resolved`、`empty`。参数按 `concrete`、`symbolic`、`unknown` 计数，`reasons` 按原因计数。单个符号参数也归入部分确定 |
| `group_by_caller()` | 调用者入口到调用点元组的字典。无法确定调用者时键为 `None` |
| `group_by_argument(i)`、`unique_values(i)` | 按首次出现顺序返回 `ValueGroup(value, sites)` 或值的元组。跳过缺少该参数的调用。按解引用后的值分组，区分数据类型、常量种类和未知原因及详情 |
| `deduplicate()` | 相同目标与相同参数值只保留首次出现的调用。含未知值或零参数的调用单独保留 |
| `before.diff(after)` | 按目标及调用地址匹配，返回 `added`、`removed` 和由前后调用组成的 `changed`。比较调用者、原始值、处理值、读取地址、类型、标签和来源，忽略证据长度等差别。重复地址对会报错 |

比较前应确认两份报告的筛选条件和完整性。取消或目标失败也会造成表面上的新增和删除。自定义容器值分组与比较最多遍历 32 层、4,096 个节点，其他不透明对象仅按对象身份区分。

### 导出与缓存

- `export_json` 保留结构化结果和大整数，仍使用第 1 版 JSON 格式。调用点可含 `caller_ea`，参数可含 `type_name`。`export_html` 生成离线、无脚本报告，可展开证据和候选值。需要证据时分析前请传 `trace=True`。
- `export_csv` 输出带 BOM 的 UTF-8。每个参数一行，`record` 还可为 `call`（零参数）、`target`（无匹配调用）、`error`、`pending` 或 `batch`（空批次）。地址和长整数按十六进制呈现。可能被电子表格解释为公式的字段加前导单引号。候选、假设和证据列使用 JSON。
- 导出使用临时文件，成功后才替换目标。导出的字符串、地址和证据可能包含敏感数据，分享前应复核。
- 默认在查询和批次步骤边界检查 IDB 计数及变更通知。指令补丁、引用、函数、栈帧及类型变化会使缓存失效。批次中检测到数据库或定位器注册表变动时会停止并报告原因，请重新分析。Hex-Rays 在当前调用中自动补充其他地址的类型时只刷新缓存。若观察器无法注册，查询间不复用缓存。
- 推荐用 `with ParamExtractor() as extractor`，或在会话结束时调用 `close()` 释放监听器。关闭后请新建实例。手动模式 `auto_invalidate=False` 及不提供变更通知的第三方适配器需要自行调用 `extractor.cache.invalidate()`。

## 3.15 IDA 原生插件

1. 先将项目安装到 IDA 使用的 Python 3.13 或更高版本环境，确认 IDA 控制台中可以 `import idanalysister`。在源码根目录用同一解释器运行 `python -m pip install .` 即可。插件启动时必须能导入此包。
2. 将 [idanalysister_plugin.py](../plugins/idanalysister_plugin.py) 复制到 IDA 用户目录下的 `plugins` 子目录，重启 IDA。可在控制台运行 `import ida_diskio` 后用 `print(ida_diskio.get_user_idadir())` 查找用户目录。无界面使用无需安装插件。
3. 在反汇编视图右键打开 **IDAnalysister**。选择 **Analyze this call** 分析当前调用，间接调用需提供目标。选择 **Find callers of this function** 分析当前函数的调用者，或用 **Analyze multiple targets** 输入逗号分隔的函数入口。地址按十六进制输入，序号和数量按十进制输入。使用显式调用约定时填写数量。类型可写 `0:c_string, 1:wide_string, 2:int, 3:hex`。
4. 参数窗口按参数显示调用者、目标、状态、原始值和处理值。双击跳转。右键 **Evidence and alternatives** 查看来源、失败原因、假设和候选，**Branch evidence** 专门查看路径。双击带地址的证据可定位到对应指令或数据。用 **Analyze again** 更换约定或数量。**Preview call comment** 只预览，不写入 IDB。
5. **Filter calls** 从原始报告筛选，**Statistics** 和 **Export call results** 使用筛选后的调用报告。按扩展名选择 `.json`、`.csv` 或 `.html`。IDA 自带的快速过滤只影响窗口显示。**Clear filter** 恢复完整选择，**Show last results** 重新打开最近的调用报告。
6. 在函数内的目标指令上选择 **Track a parameter to cursor**，输入从 0 开始的参数序号，查看入口、原始副本、派生值、定义和使用地址。跟踪结果与调用报告分开保存。在跟踪窗口右键选择 **Export tracking JSON** 即可单独导出本次跟踪结果。

批量任务通过 IDA 主线程计时器分步执行，进度框可取消。检测到 IDB 变更后，插件会阻止跳转、导出和沿用旧地址重跑。导出时还会检查目标路径，防止覆盖当前 IDB 或输入文件。请按新地址重新运行。关闭数据库会释放会话、计时器和窗口。

## 3.16 跨函数追溯参数和返回值

### 先确定要回答的问题

| 查询 | 传入的地址 | 结果 |
|---|---|---|
| `summarize_function(func_ea)` | 函数入口 | `FunctionSummary`，描述入口参数、内部调用、返回值和可能的写入 |
| `trace_origin(call_ea, arg_index, max_depth=3)` | 直接调用或尾跳转指令 | `OriginResult`，追溯该次调用的一个实参，序号从 0 开始 |
| `trace_return(call_ea, max_depth=3)` | 直接调用或尾跳转指令 | `OriginResult`，追溯这次调用返回的标量值 |

这三项查询按需执行，原有的提取、跟踪和批量接口保持原来的分析范围。地址使用指令起始地址。请先核对函数边界、原型和调用指令。使用插件时，在函数内右键选择 **Summarize this function**，或在调用点选择 **Trace argument origin**、**Trace return value**。选择自动推断，或填写调用约定和参数数量。深度按十进制填写，可选调用链由逗号分隔的十六进制调用指令地址组成，顺序从近到远。双击带地址的行可跳转。在对应窗口右键用 **Export summary JSON**、**Export origin JSON** 或 **Export return JSON** 保存独立快照。

### 两个调用者共用一个包装函数

假设有两个 x86 fastcall 调用点。左侧 `0x401005` 调用 `wrapper(41)`，右侧 `0x401105` 调用 `wrapper(72)`。`wrapper` 的第一条指令就在入口 `0x402000`，它直接调用 `leaf(x)` 并返回其结果。`leaf` 位于 `0x403000`，返回 `x + 1`。请根据当前数据库替换地址和原型，选择可写的导出目录。

```python
from idanalysister import FASTCALL, FunctionSpec, ParamExtractor

wrapper, leaf = 0x402000, 0x403000
inner_call, left_call = 0x402000, 0x401005
specs = {ea: FunctionSpec(FASTCALL, 1, 4) for ea in (wrapper, leaf)}

with ParamExtractor() as extractor:
    summary = extractor.summarize_function(wrapper, signatures=specs)
    origin = extractor.trace_origin(inner_call, 0, max_depth=3, signatures=specs)
    left = extractor.trace_origin(inner_call, 0, caller_chain=(left_call,), signatures=specs)
    returned = extractor.trace_return(left_call, signatures=specs)

site = summary.call(inner_call)
print(summary.wrapper_target, site.forwarding if site else summary.failure)
print(origin.candidates, origin.complete, origin.is_unique)
print(left.value, returned.value)
origin.export_json("origin.json")
```

- `summary.wrapper_target` 指向 `leaf`。`site.forwarding == ((0, 0),)` 表示入口参数 0 原样传给目标参数 0。调序、重复传入和固定常量可以同时出现。用 `site.argument(i)` 查看目标参数，常量存放在关系的 `value` 中。
- `origin.candidates` 包含 41 和 72。两个上下文均可解析，因此 `complete=True`。两者不一致，故 `is_unique=False`，汇总值为 `Unknown(DIVERGENT_PATHS)`。
- `caller_chain=(left_call,)` 将内层查询限定到左侧调用点，得到 41。查询左侧调用的返回值会自动绑定到同一次调用，得到 42。右侧的 72 不会混入。

### 签名、输入与返回关系

原型可靠时可省略 `signatures`。该映射以**函数入口地址**为键，每个值为 `FunctionSpec(convention=None, num_args=None, return_size=None)`。直接传入的同名选项覆盖初始目标的相应字段。对摘要，目标是待分析函数。对两种追溯，目标是光标处调用指令的被调函数。用映射单独指定其他函数的签名。插件中的手动设置也只应用于初始目标。

- 缺少原型时优先显式指定约定和数量。仅有数量时尝试数据库默认约定。无原型的初始实参查询可以用 `arg_index + 1` 作为参数数量下界，其他层不会继承这一假设。每个函数最多 256 个参数，`ParamExtractor(max_arguments=...)` 可进一步收紧限制。64 位数据库请按 ABI 选择 `MS_X64` 或 `SYSV_X64`。
- 两种返回宽度设置途径是 `FunctionSpec.return_size` 和摘要或返回查询的 `return_size=`。单位为字节，支持 1、2、4、8，且不超过机器字长。0 表示 `void`。缺少显式或已声明的返回类型时，假设整数返回寄存器的宽度为机器字长。请核实 IDA 猜测的原型，必要时补充签名。浮点、分散在多个寄存器中的返回值和已知的 `void` 均无法得到标量答案。
- `summary.entries` 按参数序号排列，无法确定的入口为 `None`。`calls` 列出可达调用，`is_tail` 标记尾跳转。`return_sites` 列出出口，`return_value` 合并各出口的关系。依赖入口的关系带 `arg_index`，依赖先前调用结果的关系带 `return_call_ea`。`transforms` 按顺序记录位截取、符号扩展、零扩展和常量加减。`apply(Concrete(41))` 可代入已知值，运算按位宽回绕。
- `modified_arguments` 记录观察到的入口栈槽写入和通过参数派生地址的写入。重新使用参数寄存器不代表修改了调用者的数据。`unknown_effects=True` 提示包括其他调用在内的副作用尚未穷尽。`is_wrapper` 标识可识别的简单包装模式或纯跳转，不能据此断言没有副作用。
- `failure` 表示整个摘要失败。`layout_failure` 表示缺少可靠入口布局，此时独立常量可能仍可用。各调用也有自己的 `failure`。分析期间检测到数据库或定位器注册表变更时，丢弃本次结果并返回 `ANALYSIS_CHANGED`，请重新执行查询。

### 限制范围并检查证据

两种追溯接受以下限制。无效的选项会引发 `ValueError` 或 `TypeError`。

| 选项 | 默认值 | 范围及语义 |
|---|---|---|
| `max_depth` | 3 | 0–16。读取当前实参从 0 开始，进入被调函数查询返回值或向外查找一层调用者各消耗 1。回到已绑定调用点代入实参不额外计费 |
| `max_paths` | 64 | 1–4096。最多保留的调用上下文路径数 |
| `max_functions` | 128 | 1–1024。单次查询最多生成的函数摘要数 |
| `caller_chain` | `None` | 最多 16 个外层调用指令地址组成的列表或元组，从当前函数的直接调用者开始。逐条校验，超出指定前缀后继续按引用查找 |

沿 `result.paths` 查看每个上下文的最终 `value`。其中的 `steps` 从查询点指向来源，每一步的 `value` 均为代入前的局部值，`arg_index=None` 表示返回值。结果对象及其中的关系、路径和步骤均可用 `to_dict()`、`to_json()`、`export_json(path)` 保存，沿用版本 1 的 JSON 格式。地址采用十六进制字符串。

`complete` 只覆盖选定范围内可验证的直接调用，受 IDB 交叉引用和原型质量影响。间接调用、递归依赖、无法确定的内存影响或不支持的表达式可能使结果不完整。深度、路径、函数或内部工作量超限会返回 `BUDGET_EXCEEDED` 并设置 `truncated=True`。已完成路径的候选值可供复核，即使只剩一个也应先检查 `is_unique`。

## 3.17 类型解释与双引擎比较

### 按长度读取缓冲区

以下 x86 fastcall 示例中，ECX 指向缓冲区，EDX 保存字节数。请将地址换成当前 IDB 中的调用指令地址。示例在当前目录写入 `verified.json`。

```python
from idanalysister import FASTCALL, ArgTypeSpec, DataType, ParamExtractor

specs = {
    0: ArgTypeSpec.buffer(0, length_from_arg=1, max_length=64),
    1: ArgTypeSpec.typed(1, DataType.integer(4)),
}
with ParamExtractor(engine_mode="compare") as extractor:
    site = extractor.extract_call(0x40100A, convention=FASTCALL, num_args=2, arg_types=specs, trace=True)

arg = site.argument(0)
print(arg.comparison.status if arg.comparison else arg.raw_value, arg.processed_value)
site.export_json("verified.json")
```

若长度为 4，就读取完整的 4 字节，保留其中的零字节。长度超过 64、非空数据的地址未知或读取不完整时，解释结果为未知。`raw_value` 仍保留原始指针。读出的字节来自 IDB 快照，需核实程序在调用前是否可能改写这些内容。

提取器先确定同一调用的所有参数，再逐个解释。支持上下文的处理器可以通过 `CallContext.raw_values` 读取本次调用选定的、未经后处理的实参元组。即使长度参数的显示格式改为十六进制，也不会改变读取字节数。旧处理器可继续使用。

- [数据类型与配置](types.zh-CN.md)介绍有符号整数、浮点数、枚举、位标志、字符串、数组、结构体、多级指针、缓冲区和 IDA 本地类型。顶层结构体从地址读取。请按字节填写字段偏移和包含填充的结构体大小。`ArgTypeSpec.typed` 单次解释默认最多读取 65,536 字节，处理 1,024 个元素，深度上限为 8。确认结果类型后，可用 `arg.processed_value.value["samples"].value[0]` 获取嵌套数组的首个元素。
- [拆分参数和浮点参数](abi.zh-CN.md)说明如何使用函数原型、`ConventionBuilder.reg_pair`、`split` 或 `floating=True` 指定取值位置。仅设置解释类型并不会让引擎转向 XMM0 取值。支持有限的 binary32、binary64 标量和总长不超过 16 字节的连续分片。入口追踪和跨函数摘要暂不追踪分片与浮点位置。

### 选择证据

可在 `ParamExtractor` 构造时设置 `engine_mode`，也可在单次 `extract_call`、`extract_calls`、`start_batch` 或 `extract_batch` 中覆盖。默认的 `raw` 只使用指令引擎。`fallback` 只填补未知值，替换后标记为 `hexrays_fallback`，见 §3.9。旧构造选项 `use_hexrays_fallback=True` 仍可开启兜底。构造时为它指定不一致的模式会引发 `ValueError`。

在 `compare` 模式中，每个调用点向 Hex-Rays 一次请求所有位置。即使没有开启追踪，也能通过 `arg.comparison.raw` 和 `arg.comparison.hexrays` 查看后处理前的双方结果。比较时会解开内存引用并保留证据中的读取地址，允许整数和指针字面值按数值相等，区分浮点数的正负零。反编译器不可用时，其结果为未知。用反编译结果填补未知值前，会检查它是否符合已声明的宽度和浮点类型。

| `arg.comparison.status` | 选定的 `raw_value` | `source` |
|---|---|---|
| `agreement` | 双方一致，保留指令结果 | `raw` |
| `raw_only` | 仅指令引擎获得已知值 | `raw` |
| `hexrays_only` | 仅反编译器获得已知值 | `hexrays` |
| `conflict` | 双方均有结果但不一致，返回 `Unknown(ENGINE_CONFLICT)`，跳过解释 | `conflict` |
| `unresolved` | 双方均未知，保留指令引擎的诊断 | `raw` |

长度参数有冲突时不会读取缓冲区。双方结论一致时仍需核实函数原型和分析假设。若提取期间检测到编辑，比较结果失效。请检查 `ANALYSIS_CHANGED`，等数据库稳定后再运行。未启用比较或提取失败时，`comparison` 可能为 `None`。

调用报告支持 `report.filter_conflicts(index=0)`、`report.filter(comparison="agreement")` 和 `report.statistics().comparisons`。差异比较和去重会保留任一引擎的结果差异。JSON 增加可选的 `comparison` 对象，聚合值使用 `kind` 和 `items`。CSV 末尾追加 `comparison`、`instruction_value` 和 `hexrays_value`。HTML 包含双方结果和状态统计。

在 IDA 的单调用、函数或批次对话框中选择 **Engine mode**。五参数调用的 **Argument types** 可填 `0:buffer@1, 1:u32, 2:f64, 3:utf8, 4:named=Item`。有符号和无符号整数支持 8、16、32、64、128 位，浮点支持 `f32`、`f64`，字符串支持 `utf8`、`utf16` 和 `utf32`。选择 **Evidence and alternatives** 查看双方结果，或使用 **Filter calls… → Engine comparison** 筛选。

### 评估准确率

在源码根目录运行 `python -m benchmarks.accuracy --json > baseline.json`，改动后执行 `python -m benchmarks.accuracy --baseline baseline.json --fail-on-regression`。有 IDA 环境时可加 `--suite compiled` 比较编译器配置。[评测指南](../benchmarks/README.zh-CN.md)说明各项分母、缺失构建、错误常量、未知值、符号值和候选覆盖率的含义。当前样本只对原始整数参数评分。

## 3.18 证据等级与分析策略

以下示例针对有两个参数的 x86 fastcall 函数。请替换入口地址。提取器关闭后仍可查询报告，导出的 JSON 保留所有已观察到的调用。

```python
from idanalysister import FASTCALL, EvidenceLevel, ParamExtractor

with ParamExtractor(analysis_mode="exploratory", engine_mode="compare") as ex:
    report = ex.extract_calls(0x402000, convention=FASTCALL, num_args=2)

print(report.statistics().evidence_levels)
for site in report.filter(evidence_level=EvidenceLevel.MULTIPLE).call_sites:
    for arg in site.arguments:
        if arg.evidence_level is EvidenceLevel.MULTIPLE:
            print(hex(site.call_ea), arg.index, arg.comparison, arg.candidates)
report.export_json("review.json")
```

### 选择策略

构造提取器时，可为 `analysis_mode` 传入 `AnalysisMode` 成员或对应的小写字符串。策略作用于单调用、调用者列表和批次。函数内正向追踪、摘要和来源追溯仍使用各自的完整性规则。

| 模式 | 行为 |
|---|---|
| `balanced` | 沿用 0.6 默认行为。传入 `trace=True` 才收集证据和候选。未追踪的具体值归为 `PARTIAL`。 |
| `exploratory` | 自动追踪并在预算内收集候选。候选不会覆盖主分析结果。 |
| `strict` | 自动追踪。已知输入必须有完整、未截断、只有一个候选且无已记录假设的证据。解释完成后再次检查。 |

严格模式拒绝采信的答案带有 `UnknownReason.UNVERIFIED_EVIDENCE`，追踪仍保留候选。若只有解释过程依赖假设，仍可查看原始值。例如已知指针可以保留，从静态字节读取的字符串会被标为未知。长度参数未通过检查时不会据此读取缓冲区。引擎冲突优先保留为 `ENGINE_CONFLICT`。

`engine_mode` 独立控制引擎选择，见 §3.17。若只有 Hex-Rays 给出答案，追踪记录 `decompiler_only`。未解码的引用、推测的调用约定、不完整的别名信息、静态快照读取、自定义定位器或处理器也可能引入假设。查看 `arg.assumptions` 可获取具体代码。缓冲区解释会继承长度参数原始值所依赖的假设。

### 解读证据等级

| EvidenceLevel | 含义 |
|---|---|
| `MULTIPLE` | 两个引擎结论冲突，或恢复出多个候选。请检查双方结果和相关路径。 |
| `SYMBOLIC` | 结果描述符号关系或发生改动的内存区域。 |
| `ASSUMPTION_BASED` | 结果依赖已记录的假设或仅有反编译器给出答案。严格模式可能已将其标为未知。 |
| `PARTIAL` | 覆盖不完整、未启用追踪，或解释失败但仍有原始值或部分候选。 |
| `UNKNOWN` | 未能得到可用答案或候选，需检查诊断信息。 |
| `PROVEN` | 在当前模型内，具体答案具备完整、唯一、未截断的指令证据，且无已记录的假设。 |

即使标为 `PROVEN`，结论仍受所给调用约定、数据库可见的代码与控制流、已实现指令语义的约束。证据等级不代表统计置信度。可用 `arg.is_known` 判断是否有已知的处理结果。即使筛选原始值，证据等级仍描述整个参数的分析结果。

用 `report.filter(func_ea=0x402000, arg_index=0, evidence_level="PARTIAL")` 筛选调用，用 `report.statistics().evidence_levels` 按参数统计。JSON 和 CSV 均提供 `evidence_level`，HTML 在来源旁显示等级。在[原生界面](ui.zh-CN.md)中，选择 **Review arguments** 可查看需要复核的参数，选择 **Show call overview** 可对照多个调用点。

另见[运行环境与 API 兼容性](compatibility.zh-CN.md)、[按会话使用扩展包](extensions.zh-CN.md)及[评测复现指南](../benchmarks/README.zh-CN.md)。

## 3.19 从调用发现到复核交接

在 x86-64 System V 数据库中，把下面的地址分别替换为调用者、接收两个整数的目标函数和返回整数的辅助函数入口。示例假定两个函数都接收两个 8 字节整数并返回 8 字节标量。保存文件前请切换到私有工作目录。

```python
from idanalysister import FunctionSpec, ParamExtractor, ReturnPolicy, ReviewSession, SYSV_X64

caller = 0x401000
target = 0x402000
helper = 0x403000
signature = FunctionSpec(SYSV_X64, 2, 8)
policy = ReturnPolicy({helper: signature}, max_depth=3, max_paths=32)
book = ReviewSession("sample-r1", architecture="x86_64")
with ParamExtractor(return_policy=policy) as ex:
    outgoing = ex.discover_calls(caller, signatures={target: signature}, analyze=True)
    print(outgoing.target_count, outgoing.unresolved_count)
    report = ex.extract_calls(target, SYSV_X64, 2, trace=True)
    book.record(report)
    for site in report.call_sites:
        first = site.argument(0)
        if first and first.return_trace:
            print(first.return_trace.original, first.return_trace.steps)
        if first and len(first.candidates) > 1:
            paths = ex.extract_paths(site.call_ea, target, SYSV_X64, 2)
            print(paths.complete, [item.values for item in paths.combinations])
book.save("review-local.json")
```

1. [从调用者发现目标](discovery.zh-CN.md)时先看未解析路径、来源与逐目标签名。`extract_calls` 单独枚举已知引用。两者覆盖范围不同，不能用一个结果推断另一个结果已经完整。
2. [检查返回值](returns.zh-CN.md)的实参替换、原始表达式和停止原因。需要解释指针时用[对象内存回放](memory.zh-CN.md)核实字节来源。多个参数有备选值时，使用[同路径组合](paths.zh-CN.md)检查它们能否配对。
3. 使用[证据比较、复核和脱敏](review.zh-CN.md)记录人工判断。可通过[原生插件](ui.zh-CN.md)保存当前视图、恢复父报告和选择移动后的调用点。保存原始会话前请考虑文件中可能包含的敏感内容。
4. 千级以上批次可参考[进度恢复与跨构建复核](builds.zh-CN.md)。先核实模块与构建身份，再确认需要保留的配对。查阅[评测](../benchmarks/README.zh-CN.md)时区分实参、组合和发现率的分母。
5. [小端 AArch64](aarch64.zh-CN.md) 采用 `AAPCS64`，应核对实际宽度与原型。移植现有脚本前参阅[升级与并行验证](migration.zh-CN.md)和[兼容性矩阵](compatibility.zh-CN.md)。

---

## 4. 逐模块参考

绝大多数用户只需要用到 `api`、`conventions`、`typespec`、`postproc` 和 `config`。其余部分（`core`、`locators`、`adapters`）在你需要扩展框架或调试其行为时才会用到。

### `api` —— 你实际调用的部分

- **`api.facade.ParamExtractor`** 每次分析会话构造一个实例，使用 `extract_call`、`extract_calls`、`extract_batch`、`start_batch`、`entry_layout`、`track_argument` 或 `resolve_argument_at` 查询。`registry` 和 `port` 是公开属性。
- **`api.batch`**、**`api.analysis`** 和 **`api.exports`** 分别提供批量任务、报告查询和导出功能，见 §3.14。**`ui`** 提供可选原生插件，见 §3.15。
- **`api.comparison`** 提供可从包顶层导入的 `EngineComparison` 和 `ComparisonStatus`，取值规则和报告用法见 §3.17。
- **`interproc`** 提供 §3.16 的签名配置和关系模型。通过 `ParamExtractor.summarize_function`、`trace_origin` 和 `trace_return` 查询，从包顶层导入 `FunctionSpec`、`FunctionSummary`、`CallRelation`、`ValueRelation`、`Transform`、`OriginResult`、`OriginPath` 和 `OriginStep`。
- **`core.tracking`** 记录 `TrackedLocation` 和 `ArgumentAccess`，用于构造 §3.13 中的 `ArgumentTrackingResult`。
- **`core.evidence`** 提供 `EvidenceStep`、`Candidate` 和冻结的 `ArgumentTrace`。查询结果属性和 JSON 格式见 §3.12。
- **`api.results`** —— `CallSiteResult`（一个调用点：`.call_ea`、`.func_ea`、`.arguments`、`.argument(index)`）、`ArgumentResult`（一个参数：`.index`、`.raw_value`、`.processed_value`、`.label`、`.source`、`.is_known`）、`ExtractionReport`（`.func_ea`、`.call_sites`、`.call_count`）。

### `core` —— 分析引擎本体（这个包里任何文件都不导入 `ida_*`）

- **`core.values`** —— 值类型体系（见第 2 节）。
- **`core.diagnostics`** —— `UnknownReason`（见 §3.11）。
- **`core.insn_model`** —— `Instruction`/`Operand`，每个 `Locator` 所使用的、已解码指令的规范化表示。
- **`core.insn_cache`** —— `InstructionCache`，对解码结果和交叉引用查询的 LRU 缓存。
- **`core.cfg_model`** —— `CfgModel`/`build_cfg`，可查询的控制流图封装。
- **`core.engine_backward`** —— `BackwardResolver`，支撑 3.1 的引擎。只有在高级用法中才需要直接接触它（例如自己调用 `resolve_register`/`resolve_memory`/`resolve_at_instruction`/`collect_push_sequence`，而不是通过 `ParamExtractor`）。
- **`core.stack_positions`** —— `StackPositions`，函数中每一点上各寄存器指向栈的哪个位置。
- **`core.frame_model`** —— `FrameModel`，描述一个函数的栈帧：一个栈操作数对应哪个单元，以及被调用方能够触及哪些局部变量。
- **`core.bitslice`** —— 取出一个值的一部分（例如从 `eax` 中取 `al`）以及符号扩展。
- **`core.engine_forward`** —— `ForwardSymbolicEngine`，支撑 3.3 的引擎（见 §3.6）。
- **`core.merge`** —— `join`/`join_all`，控制流合并规则。
- **`core.state`** —— `AbstractState`，正向引擎为每个跟踪位置维护的值快照。

### `locators` —— 扩展机制

- **`locators.base`** —— `Locator`（接口）、`LocatorRegistry`、`ResolutionContext`（`extract()` 接收到的上下文对象）、`default_registry()`（构建一个包含全部内置定位器的注册表）。
- **`locators.register_locators`** —— `mov reg,reg`/`mov reg,imm`/`lea reg,[global]`/`xchg`/`cmov`。
- **`locators.arithmetic_locators`** —— `lea reg,[base+disp]`/`add`、`sub reg,imm`（常量折叠，反向与正向均支持），以及用 `xor`/`sub reg,reg` 清零。
- **`locators.memory_locators`** —— `mov reg,[mem]` 中能确定唯一静态地址的各种寻址形态（全局变量、`[reg+off]`）。带变址的 `[base+index*scale]` 与 `fs:`/`gs:` 段相对操作数会解析为 `Unknown(UNSUPPORTED_OPERAND_SHAPE)`：前者对应的是一族地址而非单个单元，后者的段基址在数据库中无从得知。
- **`locators.immediate_locators`** —— `mov [mem],imm`。
- **`locators.stack_locators`** —— `push`（任意操作数形态）、`mov [mem],reg`。
- **`locators.call_return_locators`** —— 前一次调用的返回寄存器被用作参数。
- **`locators.extension_points`** —— §3.7 中的完整示例。

### `conventions` —— 参数存放在哪里

- **`conventions.base`** —— `ArgSlot`、`SlotKind`、`CallingConvention`（接口）。
- **`conventions.templates`** —— `CDECL`、`STDCALL`、`FASTCALL`、`THISCALL`、`MS_X64`、`SYSV_X64`、`by_name(name)`。
- **`conventions.inference`** —— `infer(func_ea, port)`、`PrototypeConvention`。
- **`conventions.custom_builder`** —— `ConventionBuilder`（见 §3.3）。

### `postproc` / `typespec` —— 把一个值变成你真正想要的东西

- **`postproc.base`** —— `PostProcessor`（接口）、`PostProcessorChain`。
- **`postproc.builtins`** —— `CStringDeref`、`WideStringDeref`、`HexFormat`、`IntCast`、`StructFieldDeref`。
- **`postproc.registry`** —— `register_postprocessor(name, factory)`、`create(name, **kwargs)`（见 §3.5、§3.8）。
- **`typespec.argtype`** —— `ArgTypeSpec`（见 §3.4）。

### `config` —— 声明式配置

- **`config.schema`** —— `build_from_config(config: dict)`（见 §3.8）。

### `adapters` —— IDA 边界（只有在扩展 IDA 支持本身时才需要接触）

- **`adapters.ida_port.IdaPort`** —— 上层所有代码所依赖的接口。
- **`adapters.ida_port_impl.IdaPortImpl`** —— 真实实现；这是 `ParamExtractor()` 在 IDA 内部默认构建出的对象。
- **`adapters.fake_port.FakeIdaPort`** —— 供测试使用的内存态实现（见第 5 节）——手动构造指令/内存/函数,完全不需要 IDA。
- **`adapters.ida_operand_decode`**、**`adapters.x86_implicit`** —— 补全 IDA 操作数所缺信息的纯函数：SIB 字节中真正的基址与变址，以及指令在未写明的情况下修改的内容。
- **`adapters.hexrays_backend`** —— `HexraysBackend`、`available()`（见 §3.9）。

---

## 5. 为你自己的扩展编写测试

自定义的 `Locator`、`CallingConvention` 或 `PostProcessor` 都是纯 Python 代码，可以借助
`adapters.fake_port.FakeIdaPort` 在没有 IDA 的情况下进行单元测试：

```python
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister import ParamExtractor

port = FakeIdaPort(pointer_size=4)
port.add_instruction(
    Instruction(
        ea=0x401000, mnem="my_mnemonic", itype=1, size=3,
        operands=(Operand(kind=OperandKind.REG, number=0, reg=0, dtype_size=4),),
        operand_written=(True,),
        operand_read=(False,),   # CF_USE 位：读改写操作数才置 True
    )
)
port.set_function(0x401000, 0x401100, blocks=(BasicBlockInfo(0x401000, 0x401100, (), ()),))

extractor = ParamExtractor(port=port)
extractor.registry.register(MyLocator())
# ... 调用 extractor.extract_calls / resolve_argument_at 并对结果做断言
```

可以参考 `tests/unit/conftest.py` 中提供的一些小型辅助构造函数（`reg`、`imm`、`mem_direct`、`mem_displ`、`insn`），它们能让构造测试用的指令序列不那么繁琐；也可以参考
`tests/unit/locators/test_extension_points.py`，那里有一个完整的"注册前/注册后"对比示例。

## 6. 常见问题 / 故障排查

**"`ConventionError: num_args must be specified...`"** —— 你使用了一个基于模板的调用约定（或者根本没传 `convention`，而 IDA 又没有识别出原型），却没有提供 `num_args`。请显式提供它。

**"`ConventionError: no recognized prototype...`"** —— 64 位裸二进制文件无法表明它遵循的是 Microsoft 还是 System V 调用约定。请传入 `convention=MS_X64` 或 `convention=SYSV_X64`。

**所有参数都返回 `Unknown(NO_DEFINITION_FOUND)`** —— 请确认 `func_ea` 确实是你想分析其**调用点**的那个函数（而不是调用方本身），并确认 `convention`/`num_args` 与实际情况相符；如果某个槽位的寄存器/偏移量指定错了，解析过程会在无关代码中一直回溯却始终一无所获。

**值中显示 `from_memory=0x...`** —— 它是根据文件在该地址处的内容计算得出的。如果程序在调用之前修改了这个变量，实际参数就会不同。`MemoryRef` 的含义相同。

**"`WrongThreadError: IDA can only be used from its main thread`"** —— 请用 `ida_kernwin.execute_sync(...)` 包装这次调用。

**我不在 IDA 里，只是想先试验一下** —— 除了 `ParamExtractor()` 默认构建适配器这一步之外，其余一切在 IDA 之外都能正常工作；显式传入 `port=FakeIdaPort(...)` 即可（见第 5 节）。

**可以从无界面 / idalib 脚本中调用吗？** —— 可以；完整示例见 `tests/integration/conftest.py`，其中展示了 `idapro.open_database(...)` 与 `ParamExtractor()` 的配合使用方式。

## 7. 运行测试套件

```sh
pytest tests/unit                          # 不需要安装 IDA
pytest tests/integration -m requires_ida   # 需要本地已安装 IDA Pro 及 idalib
```
