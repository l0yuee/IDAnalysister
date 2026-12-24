<p align="right"><a href="README.md">English</a></p>

# idanalysister

`idanalysister` 是运行在 IDA Pro（IDAPython）中的 Python 框架。它可以定位调用点、提取实参、跟踪参数在函数内的变化，并沿直接调用追溯参数和返回值的来源。框架仅使用 IDA 公开的 API。无法确定的值会附带诊断信息，配置错误会引发明确的异常。

完整设计说明见 [`document/architecture.md`](document/architecture.md)（英文），逐场景使用指南见
[`document/user_manual.md`](document/user_manual.md)（英文）/
[`document/user_manual.zh-CN.md`](document/user_manual.zh-CN.md)（中文）。

## 3.0.0 · 复核整个项目

现在可以沿同一条路径核对调用目标、实参、标量返回值和对象字节，把依据与判断一起保存，在没有 IDA 的环境里重新打开，并排查看独立意见。插件、Python 接口和本地命令行共用项目格式。

| 入口 | 可以完成的工作 |
|---|---|
| [项目复核示例](document/project-v3.zh-CN.md) | 保存证据，交换同一快照的判断，比对构建，生成本地 HTML 复核页。 |
| [分析引擎](document/engine-v3.zh-CN.md) | 核对联合路径、字段变化和有界循环，声明 AAPCS64 整数及浮点混合传参。 |
| [IDA 工作流](document/workflow-v3.zh-CN.md) | 预览名称，归并未决原因，试用签名，恢复未完成的构建配对。 |
| [命令与检查点](document/automation-v3.zh-CN.md) | 校验任务，在本地副本上批量分析，分块续跑，核查复用原因。 |

安装后，在源码目录执行以下命令，选择一个尚不存在的输出目录。示例使用自建数据。完整档案与 HTML 含未脱敏证据。

```sh
python examples/project_offline.py review-v3
python -m idanalysister validate review-v3/case.json
python -m idanalysister overview review-v3/case.json
```

打开 `review-v3/review.zh-CN.html`。样例中只有 `(0x3000, 4)` 和 `(0x4000, 8)` 两组参数。两组都找到了，分支输入仍然未知。详见[评测方法](benchmarks/README.zh-CN.md)和[迁移说明](document/migration.zh-CN.md)。当前 API 为 `(3, 0)`，继续读取旧调用报告、第二版会话和配置。原有检查点需重算。

## 2.0.1 修复

现有调用方式仍受支持。请参阅[与 2.0.0 的差异](document/migration.zh-CN.md#从-200-升级到-201)及 [2.0.1 审计与回归案例](document/audit-2.0.1.zh-CN.md)。更新后请重新生成批次检查点。

- **减少过时的值。** 系统调用、AVX 写入、`__finally` 块、多个函数共用的代码以及指针副本，都曾可能导致把旧值当作确定结果报告。根据变量在文件中的内容计算出的值，现在会注明来源。
- **找到更多调用点。** 经由跳转桩的调用计为对其背后函数的调用。
- **支持名称。** 可以直接使用 `extract_calls("CreateFileA", "stdcall", 7)`，名称拼写有误时会给出建议。

## 2.0.0 新功能

可以从单次调用、目标函数或调用者开始分析，核对原始证据和同一路径上的参数组合，将判断保存在本地，再与下次运行比较。指令引擎覆盖 x86、x86-64 和小端 AArch64 的部分指令，Hex-Rays 为可选组件。

| 里程碑 | 分析员可以完成的工作 |
|---|---|
| 1.1 | [筛查证据变化](document/review.zh-CN.md)，即使显示值相同也能定位变化，分别核对覆盖、假设与类型解释。 |
| 1.2 | [按路径查看参数组合](document/paths.zh-CN.md)，区分排除、未验证和未覆盖的路径。 |
| 1.3 | [解释标量返回值](document/returns.zh-CN.md)，按需配置签名与预算，追踪直接调用和包装层。 |
| 1.4 | [追踪对象内存](document/memory.zh-CN.md)，核对重叠写入、对象边界和已声明的调用效果。 |
| 1.5 | [恢复本地复核](document/ui.zh-CN.md)，保留备注、签名预设、筛选和选中位置，预览后再导出脱敏内容。 |
| 1.6 | [发现调用目标](document/discovery.zh-CN.md)，追踪跳板、寄存器和只读表槽，同时列出未解析部分。 |
| 1.7 | [跨构建比较与批次续跑](document/builds.zh-CN.md)，核实候选配对后再转入备注。 |
| 2.0 | [分析 AAPCS64 整数参数](document/aarch64.zh-CN.md)，[迁移第一版数据](document/migration.zh-CN.md)。 |

以上里程碑在 2.0.0 中合并交付，当时 API 为 `(2, 0)`，调用报告为第 1 版，复核会话和可移植配置均为第 2 版。

[2.0 实测与复现方法](benchmarks/README.zh-CN.md)中，原编译矩阵各位置候选均准确的调用从 46/72 提高至默认模式的 62/72，启用辅助函数签名和返回值替换后为 71/72。使用另一份源码的留出组为 68/72。这些数字只覆盖自建样例。

在打开的 AArch64 数据库中，把地址替换为一次传递两个整数的直接调用，选择私有输出位置。保存的会话包含完整证据，预览中只展示类别和计数。

```python
from idanalysister import AAPCS64, ParamExtractor, ReviewSession, redacted_preview

with ParamExtractor() as ex:
    report = ex.extract_call_report(0x401050, convention=AAPCS64, num_args=2, trace=True)
    paths = ex.extract_paths(0x401050, convention=AAPCS64, num_args=2)

for group in paths.combinations:
    print(group.values, [p.path_id for p in group.paths])
print(paths.complete, paths.truncated)

book = ReviewSession("example-build", architecture="aarch64")
book.record(report)
book.save("local-review.json")
preview = redacted_preview(report, session=book)
print(preview.to_dict())
```

[评测说明](benchmarks/README.zh-CN.md)分别统计唯一答案、多答案完整性、整条调用、目标发现、内存和中断恢复。历史编译样例与独立留出样例分开计分。

### 离线体验复核流程

安装本包后，在源码目录使用 Python 3.13 或更高版本运行[离线示例](examples/review_offline.py)。请选择新目录。示例使用模拟的 x86 调用者，无需安装 IDA 或准备输入文件。

```sh
python examples/review_offline.py review-demo
```

打开 `report.html` 并与 `redacted.html` 比较。`paths.json` 中只有 `(0x3000, 4)` 和 `(0x4000, 8)` 两组组合，`memory.json` 显示两段不同的内容。`history.json` 保留原判断。`changes.json` 展示显式调用约定改为依赖平台假设后，参数值未变仍需重审的原因。此处报告和历史均使用模拟数据。

## 1.0.0 引入的证据复核

**哪些参数还需要复核？** 在打开的 x86 数据库中，将下面的目标地址、调用约定和参数个数换成实际值。示例自动收集证据，在反编译器可用时比较两个引擎，并列出有多个候选或引擎结论冲突的参数。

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

- [查看证据并选择分析策略](document/user_manual.zh-CN.md#318-证据等级与分析策略)。默认沿用均衡模式，关闭追踪。严格模式会将依赖未验证假设的答案标记为未知。
- [检查公开 API 和运行环境](document/compatibility.zh-CN.md)。包顶层与 `idanalysister.extensions` 保留第一版公开接口的原有用法，报告沿用第 1 版数据格式。
- [复用扩展包](document/extensions.zh-CN.md)，按会话组合指令定位器、参数处理器和调用约定。
- [打开 IDA 复核列表](document/ui.zh-CN.md)，从总览比较调用点，展开单次调用并单独导出。
- [复现准确率和性能评测](benchmarks/README.zh-CN.md)。1.0.0 版自建编译器样本的 216 个参数中，179 个正确常量、27 个未知值、10 个符号值，未出现错误常量。该结果只覆盖本次整数样本。

## 0.6.0 类型与结果验证

现在可以逐个参数比较指令引擎和 Hex-Rays 的结果，解释复杂类型，还能用一个参数决定另一个参数的读取长度。下面的 x86 fastcall 示例中，ECX 指向缓冲区，EDX 保存字节数。请将调用地址替换为当前数据库中的实际地址。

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

若长度为 4，解释器会读取完整的 4 字节，包括内嵌的零字节。若两个引擎给出的长度冲突，解释器会放弃读取。没有反编译器时，指令引擎已解析出的值会标为 `raw_only`。查看双方证据的方法见[双引擎比较指南](document/user_manual.zh-CN.md#317-类型解释与双引擎比较)。

- 通过[类型声明](document/types.zh-CN.md)解释数组、结构体、指针、枚举、位标志、字符串和 IDA 本地类型。
- 用原型或自定义调用约定描述[寄存器对、分散参数和标量浮点数](document/abi.zh-CN.md)。
- 运行[准确率评测](benchmarks/README.zh-CN.md)，比较回归基线，或构建多编译器测试样本。

## 0.5.0 跨函数分析

现在可以生成函数摘要、识别简单包装函数和尾跳转，并跨函数追溯实参和返回值。以下 x86 fastcall 示例中，两个调用者分别向包装函数传入 41 和 72。包装函数的第一条指令调用 `leaf(x)`，后者返回 `x + 1`。请将示例地址和函数签名替换为当前数据库中的实际值。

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

内层调用有两个候选值。限定到左侧调用点后，可以确认该次调用传入 41，返回 42。使用候选值前请检查 `is_unique`。插件也可在反汇编窗口右键执行这三项查询。详见[跨函数追溯参数和返回值](document/user_manual.zh-CN.md#316-跨函数追溯参数和返回值)。

## 0.4.0 批量分析

现在可以批量分析多个函数，按调用者或参数分组，筛选后导出 CSV、离线 HTML 或 JSON。以下示例使用两个各有两个参数的 x86 cdecl 函数。请替换为当前数据库中的函数入口地址。HTML 仅列出至少有一个未知值的调用点。

```python
from idanalysister import CDECL, ParamExtractor

with ParamExtractor() as extractor:
    report = extractor.extract_batch([0x401000, 0x402000], CDECL, 2, trace=True)

print(report.statistics(), report.complete, report.failures)
review = report.filter_unknown()
review.export_html("review.html")
report.export_csv("calls.csv")
```

可选的 [IDA 原生插件](plugins/idanalysister_plugin.py)支持在反汇编窗口查看参数、跳转到证据、跟踪副本和取消批量任务。IDB 修改后会自动刷新缓存。详见[批量分析与报告](document/user_manual.zh-CN.md#314-批量分析与报告)及[插件安装与使用](document/user_manual.zh-CN.md#315-ida-原生插件)。

## 0.3.0 参数追踪

现在可以正向跟踪寄存器和栈传入的参数。当入口位置被覆盖时，`track_argument` 仍能列出其他位置保留的原始副本、派生表达式、定义指令和可确认的使用位置。以下示例跟踪 Microsoft x64 的第五个参数，其入口位置为 RSP + 0x28。请用当前 IDB 的函数入口和目标指令地址替换示例地址。

```python
from idanalysister import MS_X64, ParamExtractor

extractor = ParamExtractor()
result = extractor.track_argument(0x401000, 4, 0x401030, MS_X64, 5)
print(result.entry, result.value, result.failure)
print(result.live_locations, result.derived_values)
print(result.definitions, result.uses, result.last_uses)
```

详见[跟踪参数副本与派生值](document/user_manual.zh-CN.md#313-跟踪参数副本与派生值)，包括 `entry_layout`、自定义入口栈偏移、失败诊断、最后使用位置和 JSON 导出。`resolve_argument_at` 仍读取目标指令执行前入口位置的当前值。

## 0.2.0 的调用点证据功能

使用 `extract_call` 单独复核一条指令。在单点或批量查询中传入 `trace=True`，即可查看定义指令、分析假设、失败详情和多分支候选。追踪默认关闭，候选不会覆盖原始结论。

```python
from idanalysister import CDECL, ParamExtractor

# 请替换为当前 IDB 中直接调用的指令地址和对应的调用约定。
site = ParamExtractor().extract_call(0x401050, convention=CDECL, num_args=1, trace=True)
arg = site.argument(0)
print(arg.raw_value, arg.candidates, arg.is_complete, arg.assumptions)
print(site.to_json())
```

详见[复核单个调用点与导出证据](document/user_manual.zh-CN.md#312-复核单个调用点与导出证据)和[离线性能基准](benchmarks/README.md)。

## 这个项目解决了什么问题

逆向一份软件——尤其是恶意样本——几乎总是会反复遇到同一类问题：*"调用者在这个调用点给函数的第 N 个参数传了什么值？"* 或者 *"这个参数的值执行到某一点时已经变成了什么？"* 手工回答这个问题通常意味着：

- 从每一个调用点开始，手动往回阅读反汇编代码，追踪寄存器赋值、`push` 入栈、内存解引用等一连串数据流。
- 每次都要重新判断调用约定（是 cdecl 吗？还是 fastcall？IDA 自动识别的结果是否可信？）。
- 几乎每个样本都要重新写一个一次性的 IDAPython 脚本，因为参数可能是立即数、全局变量、栈变量、通过指针访问的结构体字段，也可能是前一次调用的返回值——而编译器往往在同一个函数里混用这些形式。
- 手动把指针解引用成字符串、格式化整数，或者在脚本里现写一段一次性的解密代码。
- 当问题从"调用点的值是什么"变成"执行到函数内部某一点、也就是解密完成、即将调用某函数之前，这个值变成了什么"时，还要再重复一遍上述全部工作，而且做法还不太一样。

`idanalysister` 把这件事从**"重新写一个脚本"**变成**"描述你想要什么"**：指定一个函数，告诉它调用约定（或者让它自动推断），可选地声明每个参数的类型，然后直接拿到已经完全解析好的结果——无论参数是寄存器、立即数、需要解引用的全局变量、栈槽位、通过指针访问的结构体字段、前一次调用的返回值，还是循环修改了指向内容之后依然存活的指针本身，调用方式都是同一套声明式接口。

## 核心能力

- **提取参数**。从支持的寄存器赋值、栈写入、压栈和内存访问中恢复实参，检查定义位置、分支歧义和未解析读取。
- **选择调用约定**。可使用 IDA 原型、自定义布局或内置模板。模板包括 x86 的 cdecl、stdcall、fastcall、thiscall，以及 Microsoft x64、System V AMD64 和 AAPCS64 整数布局。
- **追踪数据流**。在函数内部和有界的直接调用链中查看数据的来源、被覆盖的字节、标量返回值和原符号表达式。
- **解释类型**。支持字符串、数组、结构体、不同宽度的整数、标志位和已注册的处理器，分开展示地址、内容与证据。
- **检查不确定性**。查看 `Unknown` 原因、候选、假设和预算限制。参见[分析边界](document/architecture.md#what-is-still-assumed)和[ABI 说明](document/abi.zh-CN.md)。
- **对照双引擎**。可选用 Hex-Rays 兜底或比较模式，默认使用指令分析。

## 项目结构与模块职责

```
src/idanalysister/
  api/            大多数用户直接接触的公开入口
  core/           分析引擎本体——这个包里的任何文件都不导入 ida_*
  locators/       每种指令形式一个小文件——框架的扩展点
  conventions/    调用约定模板、自动推断，以及自定义构建器
  postproc/       后处理器（字符串/十六进制/整数/结构体字段提取）及名称注册表
  typespec/       把一条后处理链绑定到某个参数序号
  config/         从一个纯 dict（用于声明式/JSON 配置）构建以上所有对象
  adapters/       IDA 分析接口、IDB 变更通知和模拟适配器
  interproc/      函数摘要和有限深度的参数、返回值追溯
  ui/             可选的 IDA 原生表单、列表和菜单
```

| 模块 | 职责 |
|---|---|
| `api.facade` | `ParamExtractor`——组合根,也是你实际构造并调用的主类。持有一个适配器、一个指令缓存、一个定位器注册表，并负责编排每一次提取/解析请求。 |
| `api.results` | 返回给你的结果类型：`CallSiteResult`、`ArgumentResult`（原始值、后处理后的值、标签、以及由哪个引擎产出）、`ExtractionReport`。 |
| `core.values` | 所有结果所使用的值类型体系：`Concrete`、`MemoryRef`、`Symbolic`、`MutatedRegion`、`Unknown`。 |
| `core.diagnostics` | `UnknownReason`——一个值为何无法解析的、可枚举、可检查的原因列表。 |
| `core.insn_model` | 由 IDA 解码结果一次性构建出的、与具体架构无关的规范化指令/操作数表示。 |
| `core.insn_cache` | 在一次会话生命周期内缓存指令解码和交叉引用查询结果（用于满足"单次提取 <100ms"的性能要求）。 |
| `core.cfg_model` | 供两个解析引擎共用的、可查询的控制流图封装。 |
| `core.stack_positions` | 函数中每一点上各寄存器指向栈的哪个位置：`[ebp-8]`、`[esp+18h]` 与 `[esi+4]` 是否为同一个单元。 |
| `core.frame_model` | 描述一个函数的栈帧：一个栈操作数对应哪个单元，以及被调用方能够修改哪些局部变量。 |
| `core.bitslice` | 取出一个值的一部分（从 `eax` 中取 `al`，从已存储的双字中取一个字节）并做符号扩展。 |
| `core.engine_backward` | 支撑调用点参数提取的反向定义-使用（def-use）解析器，驱动上面列出的每一种参数形式。 |
| `core.engine_forward` | 支撑函数内部值解析的、能感知循环的正向符号传播引擎。 |
| `core.merge` | "绝不猜测"这条规则的具体实现：两条控制流路径的值该如何合并（一致则保留，不一致则归为 `Unknown`）。 |
| `core.state` | 正向引擎在遍历函数时,针对每个寄存器/每个栈槽位所维护的状态快照。 |
| `locators.base` | `Locator` 接口与按会话隔离的 `LocatorRegistry`——整个框架的扩展机制。 |
| `locators.register_locators` / `.memory_locators` / `.immediate_locators` / `.stack_locators` / `.arithmetic_locators` / `.call_return_locators` | 内置的各类指令形式处理器,每个文件对应一个家族。 |
| `locators.extension_points` | 一个完整、可直接运行的示例，演示如何自行添加一种新的指令形式。 |
| `conventions.templates` | 内置调用约定常量：`CDECL`、`STDCALL`、`FASTCALL`、`THISCALL`、`MS_X64`、`SYSV_X64`、`AAPCS64`。 |
| `conventions.inference` | 从 IDA 已识别的函数原型自动构建调用约定。 |
| `conventions.custom_builder` | `ConventionBuilder`——以链式声明方式描述任意非标准调用约定的 API。 |
| `postproc.base` / `.builtins` / `.registry` | 后处理器接口、内置后处理器（C 字符串、宽字符串、十六进制、整数转换、结构体字段读取），以及供自定义后处理器使用的按名称注册表。 |
| `typespec.argtype` | `ArgTypeSpec`——"第 N 个参数是这种类型/需要这样后处理"，即你实际传入的对象。 |
| `config.schema` | 把一个纯 `dict`（例如从 JSON/YAML 加载而来）转换为调用约定 + 参数类型配置。 |
| `adapters.ida_port` | 负责分析所需的数据库访问和变更通知。 |
| `api.batch`、`api.analysis`、`api.exports` | 批量任务、报告查询、CSV 和 HTML 导出。 |
| `api.paths`、`interproc.substitution`、`memory`、`discovery` | 同路径组合、跨函数返回值、对象内存回放和候选调用目标。 |
| `api.review`、`api.workbench`、`api.sharing`、`api.reading` | 证据比较、复核历史、脱敏摘要和离线读取。 |
| `api.builds`、`api.incremental`、`adapters.aarch64` | 调用点匹配、批次进度保存和 AArch64 解码。 |
| `ui.plugin` | 反汇编窗口菜单、参数列表与证据跳转。 |
| `adapters.ida_port_impl` | 基于 `ida_ua`、`idautils`、`ida_gdl`、`ida_bytes`、`ida_funcs`、`ida_frame`、`ida_typeinf`、`ida_nalt`、`ida_idp` 的真实实现。 |
| `adapters.ida_operand_decode` / `.x86_implicit` | 补全 IDA 操作数所缺信息的纯函数：SIB 字节中真正的基址与变址，以及指令在未写明的情况下修改的内容。 |
| `adapters.fake_port` | 测试套件使用的内存态替身实现，使分析核心可以在没有真实 IDA 实例的情况下被测试。 |
| `adapters.hexrays_backend` | 可选的、默认关闭的 Hex-Rays 微码交叉验证后端。 |

## 安装

```sh
cd IDAnalysister
python3.13 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

然后在 IDA 内部（或由 `idalib` 驱动的脚本中）：

```python
import sys
sys.path.insert(0, "/path/to/IDAnalysister/src")

from idanalysister import ParamExtractor, CDECL

extractor = ParamExtractor()
report = extractor.extract_calls(func_ea=0x00401000, convention=CDECL, num_args=2)
for site in report.call_sites:
    print(hex(site.call_ea), [a.raw_value for a in site.arguments])
```

关于每个模块、每种使用场景的完整说明（自定义调用约定、带类型/后处理的输出、函数内部值解析、通过新增指令形式进行扩展、声明式配置、可选的 Hex-Rays 兜底机制等），请参阅
[`document/user_manual.zh-CN.md`](document/user_manual.zh-CN.md)。

## 运行测试

```sh
pytest tests/unit                          # 不需要安装 IDA
pytest tests/integration -m requires_ida   # 需要本地已安装 IDA Pro 及 idalib
```

`tests/unit` 通过内存中的模拟 IDA 适配器测试分析核心。`tests/integration` 用无界面 IDA 会话分析手写的 NASM 样例，每个会话都在独立的临时目录中创建数据库。编译 ELF 样例需要 `nasm` 和 `ld` 或 `ld.lld`。AArch64 测试使用 Clang 集成汇编器。少数测试需要 Hex-Rays 授权，可用 `-m "requires_ida and not requires_hexrays"` 排除。

## 环境要求

- IDA Pro ≥ 9.3
- Python ≥ 3.13（IDAPython）
- 仅使用 IDA 公开的 `ida_*` 模块——不使用任何私有或未公开的接口
