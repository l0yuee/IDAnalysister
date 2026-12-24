[English](README.md)

# 调用点分析评测

在源码仓库根目录用 Python 3.13 或更高版本执行。命令直接导入当前仓库的 `src`，评测模块不随 wheel 分发。默认评测使用 `FakeIdaPort`，可以离线运行。

## 3.0.0 实测结果

本次使用 Windows x64、Python 3.13.9 和 IDA 9.4。每组自建 C 样例包含 4 个源码场景，分别使用 GCC、Clang、MSVC，覆盖 x86、x64 及三种编译配置。前两组共用源码，配置不同。合计 90 次测量，涉及 72 种不同的源码与构建组合。各组应单独解读。

| 记录 | 唯一答案正确 | 多答案完整 | 各位置候选均正确 | 分支调用组合完全正确 |
|---|---:|---:|---:|---:|
| [默认](baselines/v3/compiled.json) | 188/198 | 18/18 | 62/72 | 18/18 |
| [辅助函数签名与返回值替换](baselines/v3/returns.json) | 198/198 | 18/18 | 72/72 | 18/18 |
| [原留出组](baselines/v3/holdout.json) | 162/162 | 54/54 | 72/72 | 36/36 |
| [重复条件](baselines/v3/layout.json) | 162/162 | 54/54 | 72/72 | 36/36 |
| [新验证组](baselines/v3/warehouse.json) | 160/162 | 54/54 | 70/72 | 36/36 |

五组均未出现错误确定值、额外整数候选和错误组合。默认模式保留 10 个符号输入。启用明确的辅助函数签名后，GCC x64 保留帧指针的 `pass_call` 能跨过常量叶函数恢复其他实参。MSVC 的 `select_format` 能恢复两种候选。开发中，[layout.c](layout.c) 的 `grid` 暴露了重复检查同一栈输入时产生 12 条多余组合的问题，该组已转作回归样例。另用 [warehouse.c](warehouse.c) 独立验证，MSVC 两种位数下 `cartons` 的第二个参数在调试构建中仍未知，计入分母。

五组分别有 36、36、72、72、72 条未验证路径。组合与源码答案相符不能证明运行时可达。这些小样本不足以推算任意程序的准确率。

```sh
python -m benchmarks.accuracy --suite layout --baseline benchmarks/baselines/v3/layout.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.accuracy --suite warehouse --baseline benchmarks/baselines/v3/warehouse.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.build_review
python -m benchmarks.automation
python -m pytest -q tests/unit/test_v3_measurements.py
```

复测前三组时同时更换套件名和基线文件名。工具链版本应与 JSON 记录相同。无需 IDA 即可通过单测核对每份固定记录。跨构建实验用 Clang 19.1.7 将 [build_review.c](build_review.c) 编译为两个 x86 对象。25 个配对候选中包含全部 4 个正确对应关系和 21 个错误候选，自动配对 0 个。用源码中的调用者身份模拟复核后，确认 4 对匹配、1 处新增和 1 处删除，并验证撤销。高度相似的代码仍会带来较多筛查工作。另见[续跑成本](../document/automation-v3.zh-CN.md)及[尚未取得真人数据的配对实验](../document/review_study.zh-CN.md)。

## 2.0.0 实测结果

### 整数实参与同路径组合

实测使用 Windows x64、CPython 3.13.9、IDA 9.4、GCC 13.4.0、Clang 19.1.7 和 MSVC 19.52.37032。每组均完成 18 种编译器、位数与优化配置。每行的 72 次调用均来自 4 个源码场景的重复构建。前三行使用同一份 [callers.c](callers.c)。独立留出组将 [holdout.c](holdout.c) 的所有构建变体归在一起。结果仅适用于这些样例，不能合并推算任意数据库的准确率。

| 参考结果 | 唯一答案正确 | 多答案完整 | 各参数候选均正确的调用 | 组合完全正确的分支调用 | 覆盖的组合 |
|---|---:|---:|---:|---:|---:|
| [1.0 冻结基线](baselines/compiled.json) | 179/198 | 8/18 | 46/72 | 未采集 | 未采集 |
| [2.0 默认](baselines/v2/compiled.json) | 186/198 | 18/18 | 62/72 | 18/18 | 36/36 |
| [2.0 指定辅助函数签名](baselines/v2/returns.json) | 196/198 | 18/18 | 71/72 | 18/18 | 36/36 |
| [2.0 独立留出组](baselines/v2/holdout.json) | 162/162 | 50/54 | 68/72 | 32/36 | 64/72 |

- `analyst.unique_recovered` 计算仅有一个合法答案时正确返回确定值的数量。`multiple_exact` 要求全部合法候选且无多余候选。`calls_exact` 要求每个实参的候选集合都恰好正确。每行的 `calls_observed` 均为 72/72，只衡量该样例的已知调用。
- `joint_paths` 单独比较 `extract_paths` 的实际组合与源码允许的组合。存在截断或未解析部分时不能算作完全正确。三组 2.0 实测中分别有 36、36 和 64 条路径的可行性尚未验证。组合符合这些样例的真值仍不能证明一般路径的可行性。三组均无错误确定值、额外整数候选或错误组合。
- 默认模式恢复了原有的 17 条不支持指令记录。`pass_call` 的 10 条第一参数仍为符号。`--suite returns` 提供辅助函数签名并启用标量返回值替换后，这 10 条均得到 13。GCC x64 `frame` 仍有两个位置找不到定义。独立留出组中，MSVC 两种位数的 `frame` 与 `release` 共 4 条 `select_format` 观察未能恢复完整候选，缺失部分保留在分母中。

使用下文列出的编译器环境，在独立进程中运行各组命令。工具链有变化时请另建基线。`--fail-on-extra-candidate` 无需基线，发现额外整数候选或错误组合时即返回失败。参考文件包含组合数据时，`--fail-on-regression` 还会核对已覆盖的组合以及完整性。

```sh
python -m benchmarks.accuracy --suite compiled --baseline benchmarks/baselines/v2/compiled.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.accuracy --suite returns --baseline benchmarks/baselines/v2/returns.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.accuracy --suite holdout --baseline benchmarks/baselines/v2/holdout.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
```

### 独立离线检查

```sh
python -m pytest -q tests/unit/test_v2_baselines.py tests/unit/test_joint_scoring.py
python -m benchmarks.interpretation --fail-on-regression --fail-on-false-concrete
python -m benchmarks.discovery
python -m benchmarks.matching
python -m benchmarks.scale --sites 32
```

- [内存解释](../document/interpretation_metrics.zh-CN.md)分开计算地址、完整字节和类型结果。14 个场景中，三层已知答案分别恢复 13/13、8/8 和 6/6，应当未知的 1、6 和 8 项均保持未知。
- [调用发现](../document/discovery_metrics.zh-CN.md)识别 11/11 个参考调用点、9/12 条目标边，无额外目标边。4 个调用点仍有部分或全部目标未解析。
- [跨构建匹配](../document/matching.zh-CN.md)在纯重定位下自动正确匹配 4/4 条。二进制发生变化时，16 条候选覆盖 14 个真实配对中的 13 个，并含 3 条错误候选，仍需人工确认。
- [配对复核实验](../document/review_study.zh-CN.md)提供首次定位证据时间、完成时间、重复操作和复核错误的记录与计分方法。本版尚无人工计时数据。

### 用 idalib 实测生成的批次

```sh
python -m benchmarks.scale --sites 1000 --native --hexrays
python -m benchmarks.scale --sites 10000 --native --hexrays
```

[六次原始记录](baselines/v2/scale.json)使用上述 Windows 环境、Intel Core Ultra 9 285K、NASM 2.16.03 和 LLD 22.1.2。每次都在新进程中生成临时的 x64 ELF，每次调用含一个整数实参，每个调用者至多包含 32 次调用。测量前在临时数据库声明已知的 `marker` 原型。千次和万次调用下，打开数据库、自动分析和设置原型合计耗时的中位数分别为 950.85 和 1,209.02 毫秒，单列于批次耗时之外。

每个模式都先新建提取器测冷缓存，再用同一提取器测热缓存。整个过程共享已打开的数据库，系统和反编译器内部缓存可能保留。`compare` 含 Hex-Rays 对照，本组所有调用的两套引擎结果一致。总耗时包含引用枚举，表中列出三轮中位数和范围。成对的列按冷缓存 / 热缓存排列，时间单位为毫秒。

| 调用数 | 模式 | 冷缓存总耗时（范围） | 热缓存总耗时（范围） | 单步 P95 | Python 峰值 MiB | 取消耗时 |
|---:|---|---:|---:|---:|---:|---:|
| 1,000 | raw | 72.22 (69.82–74.77) | 18.92 (18.62–19.03) | 0.104 / 0.021 | 2.03 / 0.43 | 0.010 / 0.005 |
| 1,000 | raw + trace | 85.49 (82.43–86.08) | 33.21 (33.03–33.97) | 0.121 / 0.041 | 3.19 / 1.63 | 0.009 / 0.006 |
| 1,000 | compare + trace | 332.29 (329.44–334.40) | 136.99 (134.86–137.12) | 0.296 / 0.178 | 3.97 / 2.21 | 0.009 / 0.009 |
| 10,000 | raw | 697.84 (693.83–710.33) | 188.68 (187.60–196.06) | 0.102 / 0.021 | 20.51 / 4.24 | 0.044 / 0.024 |
| 10,000 | raw + trace | 870.90 (855.70–878.25) | 342.99 (340.42–344.40) | 0.124 / 0.042 | 34.17 / 17.80 | 0.033 / 0.025 |
| 10,000 | compare + trace | 3,362.11 (3,348.05–3,455.81) | 1,445.86 (1,380.29–1,529.04) | 0.291 / 0.203 | 37.80 / 21.16 | 0.035 / 0.029 |

峰值由单独的 `tracemalloc` 测量给出，只统计额外的 Python 内存分配，不含 IDA 原生分配。取消耗时从两步之间发出取消请求算到取得部分报告。耗时较长的一步可能延后这个时机，全部测量中最长单步为 35.91 毫秒。这里未测量桌面事件调度。

六次带追踪的原始分析均在中途取消，恢复结果与完整重算一致。千次与万次调用分别复用 500 和 5,000 项，保存耗时中位数为 14.39 和 154.83 毫秒，含加载和校验的恢复耗时中位数为 115.95 和 933.61 毫秒。此项验证恢复正确性，对于分析成本很低的调用，恢复未必更快。

### 单调用时延与离线对照

在相同的 Windows 环境复测[原生单调用](baselines/v2/ida_latency.json)，每种模式 200 次。x86 样例的冷缓存、冷缓存加追踪、热缓存、热缓存加追踪 P95 依次为 0.5313、0.5543、0.0824 和 0.1102 毫秒，x64 样例依次为 0.7057、0.8053、0.1666 和 0.2181 毫秒。

[离线性能记录](baselines/v2/performance.json)每行运行 500 次，批次大小为 32。与 [1.0 固定基线](baselines/performance.json)相比，最终一轮 12 行均符合 20% 相对增幅和 100 毫秒绝对限制，最大增幅为 5.33%。前两轮中的第二轮，带追踪的分支查询在冷、热缓存下都曾超过相对限制。

[配对记录](baselines/v2/paired.json)按顺序保留上述前两轮 P95，以及优化批次和原始查询前后各五组对照。每组都在同一台机器上用独立进程运行 1.0 与工作区版本，逐轮交换先后顺序。最后五轮 2.0 均符合历史限制。与同期实测的 1.0 相比，无追踪的单次冷查询 P95 中位数由 28.0 增至 35.5 微秒（+26.8%），五组中有两组的增幅超过 20%。同一场景的 P50 中位数由 25.6 增至 25.9 微秒。系统负载会影响尾部时延，请在自己的工作负载上复测。

```sh
python -m benchmarks.ida_latency --iterations 200 --max-p95-ms 100 --json
python -m benchmarks.run --iterations 500 --batch-size 32 --baseline benchmarks/baselines/performance.json --max-slowdown-pct 20 --fail-on-regression --max-p95-ms 100
```

## 1.0.0 参考结果

修改分析引擎后，先运行两组可离线复核的检查。命令逐个参数与版本库中的参考结果比较，能发现旧候选丢失和新增错误候选。测试改动时请保留原文件，逐项审阅差异后再决定是否更新基线。

```sh
python -m benchmarks.accuracy --baseline benchmarks/baselines/synthetic.json --fail-on-regression --fail-on-false-concrete
python -m benchmarks.accuracy --suite extended --baseline benchmarks/baselines/extended.json --fail-on-regression --fail-on-false-concrete
```

| 参考结果 | 参数 | 正确常量 | 错误常量 | 未知 | 符号 | 缺失 | 候选覆盖 |
|---|---:|---:|---:|---:|---:|---:|---:|
| [原始合成样例](baselines/synthetic.json) | 11 | 10 | 0 | 1 | 0 | 0 | 12/12 |
| [扩展合成样例](baselines/extended.json) | 13 | 12 | 0 | 1 | 0 | 0 | 14/14 |
| [编译器矩阵](baselines/compiled.json) | 216 | 179 | 0 | 27 | 10 | 0 | 195/234 |

参考环境为 Windows x64、CPython 3.13.9。编译器矩阵使用 IDA 9.4、GCC 13.4.0、Clang 19.1.7 和 MSVC 19.52.37032，全部 18 种配置均完成实测。确定值精确率为 179/179，解析率为 179/216（82.87%）。这批小型样本仅针对原始整数参数，无法推断任意数据库、浮点结果或解码后结构体的准确率。两组合成样例各包含一个有两个合法候选的分支参数，若将其中任一个候选报告为确定值，就会计为错误。

## 准确率与回归检查

```sh
python -m benchmarks.accuracy
python -m benchmarks.accuracy --json > baseline.json
python -m benchmarks.accuracy --baseline baseline.json --fail-on-regression
```

请以 UTF-8 保存基线。修改代码后保持样例集、构建选项和工具链一致，再运行最后一条命令。保存新结果时应使用不同的文件名。基线只用作对照数据，不能指定编译器、源码或数据库。

每个样本对应一个静态调用点的一个原始整数参数。评测通过 `extract_calls(..., trace=True)` 提取结果，按独立编写的标准答案集合打分。离线样例覆盖 x86 cdecl 压栈、Microsoft x64 寄存器与栈传参、System V x64 尾跳转、定宽运算回绕、符号扩展、内存读取及两个分支汇合的情况。

`--suite extended` 独立计分，保留原始样例集的键和分母。它覆盖寄存器别名写入、以 SP 为基址的 POP 目的操作数、宽栈参数、混合分片、寄存器对、栈传参尾跳转、经 XMM 寄存器搬运的整数，以及高低两半必须来自同一分支的参数。

| JSON 指标 | 计算方式 |
|---|---|
| `precision` 精确率 | 正确的确定值数 / 全部确定值数 |
| `resolution_rate` 解析率 | 全部确定值数（含错误值）/ 全部预期样本数 |
| `false_concrete_rate` 错误确定值率 | 错误的确定值数 / 全部预期样本数 |
| `unknown_rate` 未知率 | 明确返回未知和缺失的样本数之和 / 全部预期样本数 |
| `candidate_coverage` 候选覆盖率 | 证据链中命中的不同标准候选数 / 全部标准候选数，按参数分别去重计数 |
| `regression_count` 回归数 | 对比基线后发生退化的不同样本键数量 |

只有标准答案允许唯一整数且原始确定值与之相等时，才算正确。若参数可能为 29 或 31，将 29 报告为确定值会记一次错误确定。返回未知且同时列出两个候选则覆盖两个标准候选。对 `MemoryRef` 使用解引用后的内容评分。符号结果单独计数，后处理结果不参与评分。这些指标只描述所选样本集，不能用作某个具体结果的置信度。

准确率报告的 JSON 格式版本为 1。数值比率范围为 0 到 1。分母为 0 时比率为 `null`，未提供基线时回归数为 `null`，表格中显示 `n/a`。`samples` 记录稳定的样本键、状态、原始整数、标准候选、实际候选和未知原因。样本值以十六进制字符串保存，以免丢失精度。

`regressions` 列出样本被移除、观测缺失、新增错误确定值、丢失原先正确的确定值、丢失标准候选或新增错误候选的情况。若原先可追踪的符号关系变成未知值，即使从未列出整数候选也会标记为 `lost_symbolic`。观测缺失单独标记为 `missing`。同一键出现多种退化只计一次。即使候选覆盖率达到 100%，也应检查 `unexpected_candidates`，额外候选有可能拼接了互斥分支上的两段数据。固定样例集会拒绝遗漏当前样本键或修改标准答案的基线。JSON 字段不得重复，数值必须有限。

启用 `--fail-on-regression` 且检测到回归，或启用 `--fail-on-false-concrete` 且出现任何错误常量时，命令退出码为 1。后者无需基线即可使用。触发上述条件时优先返回 1。参数、基线无效、样本缺失或构建不可用时返回 2。正常完成且未触发检查时返回 0。

### 可选的编译器矩阵

```sh
python -m benchmarks.accuracy --suite compiled --compiler gcc --bits 64 --profile release --json
python -m benchmarks.accuracy --suite compiled --compiler msvc
python -m benchmarks.accuracy --suite compiled
python -m benchmarks.accuracy --suite compiled --json > matrix.json
python -m benchmarks.accuracy --suite compiled --baseline matrix.json --fail-on-regression --fail-on-false-concrete
```

本机需配置 IDA Pro 的 `idapro` 和 idalib，并将编译器加入 `PATH`。使用 MSVC 时请在能找到 `cl.exe` 的 Visual Studio 开发人员命令行中运行。Windows 上的 GCC 优先使用相应的 MinGW 交叉编译器。请使用独立的 Python 进程。每种配置均将对应的 `benchmarks/callers.c` 或 `benchmarks/holdout.c` 编译为临时目标文件，在独立的无界面 IDA 数据库中评测 12 个参数位置，然后丢弃数据库。整个过程不链接或执行样例程序。

| 选项 | 取值 |
|---|---|
| `--compiler` | `gcc`、`clang`、`msvc` |
| `--bits` | `32` 对应 x86 cdecl，`64` 对应 Microsoft 或 System V x64 |
| `--profile` | `debug` 关闭优化，`frame` 开启优化并在可用时保留帧指针、禁用内联，`release` 开启常规优化 |

上述选项均默认为 `all`。被调用函数有三个 32 位无符号参数，x64 下宽度相同。源码覆盖直接常量、局部运算、可内联的辅助函数、条件值和可优化为尾调用的表达式。具体指令形态由编译器决定。例如 MSVC x64 不提供 x86 的 `/Oy` 选项。JSON 的 `configurations` 列出可获取的编译器版本、实际传入的选项、各配置状态及评分。

编译矩阵要求操作系统、规范化换行后的 C 源码指纹、配置集合及编译参数相同。两次均完成实测的配置还要求编译器和 IDA 版本可识别且相同。标记为未实测的配置中，所有样本必须为缺失。更换工具链，或旧报告缺少这些字段时，应重新采集本地基线。仓库内的矩阵数据仅供相应环境参考。编译参数、可执行程序路径和输入样本始终由当前源码和本地环境决定。

未识别或无法唯一对应到样例的调用点按缺失计数。编译器缺失、构建失败、IDA 不可用或目标文件不受支持时，该配置仍有 12 个缺失样本进入总分母。只比较引擎结果时，请限定到本机可用且配置相同的构建。

例如，若 `PATH` 中只有 MSVC 和 GCC 可用，完整矩阵可以实测 12 种配置（144 个参数位置），并保留 6 个标为 `no_compiler` 的 Clang 配置（72 个缺失位置）。此时命令会生成 JSON 并以状态码 2 退出。顶层统计保留全部计划配置。`measured.counts` 和 `measured.metrics` 只统计实测配置，同时保留这些配置中缺失的调用。回归比较始终覆盖全部请求。

### 评测其他固定样本集

将本地包加入 Python 搜索路径，使用包含全部预期样本的标准答案和实际 `ArgumentResult` 对象映射。跨版本应保持参数键稳定。

```python
from benchmarks.scoring import evaluate
from idanalysister import ArgumentResult, Concrete

expected = {"caller/0": (17,), "caller/1": (29, 31)}
value = Concrete(17)
observed = {"caller/0": ArgumentResult(0, value, value)}
report = evaluate(expected, observed)
print(report["counts"], report["metrics"])
```

多余的观测键、非整数或重复的标准候选以及空答案集合会报错。示例中缺失的第二个参数仍计入分母。

## 真实 IDA 耗时

请准备开发依赖、idalib、NASM 及 ld 或 ld.lld，在源码目录另起独立进程执行。命令只使用随附汇编源码构建的临时数据库，不接受外部样本路径。

```sh
python -m benchmarks.ida_latency --iterations 200 --max-p95-ms 100 --json
```

[原生实测记录](baselines/ida_latency.json)来自 Windows x64、Python 3.13.9 和 IDA 9.4。每格单独测量 200 次单调用提取，下表为按最近秩计算的 P95，单位为毫秒。

| 场景 | 冷缓存 | 冷缓存追踪 | 热缓存 | 热缓存追踪 |
|---|---:|---:|---:|---:|
| x86 写入低字节后压栈传参 | 0.9706 | 0.9218 | 0.1053 | 0.1475 |
| x64 两个 XMM 标量与一个整数 | 0.7755 | 0.8510 | 0.1978 | 0.2818 |

冷缓存每次新建提取器，热缓存复用同一提取器，原生库始终保持加载。每格排除一次预热，逐次检查答案，只对 `extract_call` 计时。汇编、打开数据库、自动分析、构造会话及核验结果均在计时之外。数据不含 Hex-Rays 和界面耗时。两个小样例无法代表任意函数的耗时上限。

全部场景符合 P95 限制时退出码为 0，至少一项超限时为 1，设置无效、样例不可用或答案校验失败时为 2。

## 性能基准

```sh
python -m benchmarks.run
python -m benchmarks.run --iterations 500 --batch-size 32 --json > perf.json
python -m benchmarks.run --iterations 500 --batch-size 32 --baseline perf.json --max-slowdown-pct 20 --fail-on-regression --max-p95-ms 100
```

每行默认计时 100 次查询。样例使用模拟的 Microsoft x64 调用方，通过 ECX 传入一个参数。每个场景分别开启和关闭追踪，每次查询都在计时结束后校验结果。

| 场景 | 计时范围 | 预期结果 |
|---|---|---|
| `single` | 直线赋值后的 `extract_call` | 1 |
| `branch` | 两个分支汇合后的 `extract_call` | `Unknown(DIVERGENT_PATHS)`，开启追踪后有候选值 1 和 2 |
| `batch` | 默认 32 个调用点的 `extract_calls` | 各调用点的值从 1 到批量大小依次递增 |

预热一次后，热缓存 `warm` 复用提取器，冷缓存 `cold` 在每次计时开始前新建提取器。整个过程使用同一个 Python 进程。平均耗时、P50、P95 和 P99 都以**整次查询**为单位，耗时以毫秒表示，百分位数采用最近秩法。吞吐量等于处理的调用点总数除以总计时秒数。`decodes` 和 `xrefs` 统计每次计时查询调用底层适配器的平均指令解码和传入交叉引用查询次数。

另一次不计时的查询记录指令缓存查找次数和无需解码的命中比率。`peak_python_bytes` 为该次查询中 `tracemalloc` 追踪到的 Python 分配峰值，包含测量工具自身开销。如果已有其他工具跟踪内存，此项为 `null`。该值不涵盖原生库分配或整个进程的内存占用。

比较时应固定机器、Python 版本、查询次数和批量大小。性能基准包含内存适配器的开销，不包括 IDA 和 Hex-Rays 的开销。

### 解读性能检查

[版本库中的性能参考数据](baselines/performance.json)来自 Windows x64 和 CPython 3.13.9，每行采集 500 次。下表展示整次查询的 P95 毫秒数，批量查询一行包含 32 个调用点。

| 场景 | 冷缓存 | 冷缓存带追踪 | 热缓存 | 热缓存带追踪 |
|---|---:|---:|---:|---:|
| 单次 | 0.0359 | 0.0501 | 0.0295 | 0.0495 |
| 分支 | 0.0616 | 0.1559 | 0.0476 | 0.1440 |
| 批量 | 0.9475 | 1.4238 | 0.8863 | 1.3712 |

请在同一机器采集本地基线。工具核对报告版本、工作负载、适配器、操作系统、解释器、架构、运行设置、计时次数和批量大小。运行设置包括 Python 开发模式及解释器允许读取的 `PYTHONMALLOC` 分配器选项。场景、缓存模式及追踪开关的 12 种组合各需有且仅有一条有效记录。这些字段无法确认处理器速度、系统负载和电源设置。若出现性能下降，请先在低负载环境中复测。

各行按未取整的 P95 与基线逐行比较。`--max-slowdown-pct` 默认允许增加 20%，启用 `--fail-on-regression` 后超过阈值返回 1。`--max-p95-ms` 为每一行设置独立的绝对耗时上限，即使没有基线，超限也返回 1。等于上限时通过。JSON 的 `comparison` 列出逐行变化和两项超限计数。报告或选项不兼容时返回 2。示例阈值可以调整，离线结果无法保证真实 IDA 会话中的耗时。
