[English](README.md)

# 调用点分析评测

在源码仓库根目录用 Python 3.13 或更高版本执行。命令直接导入当前仓库的 `src`，评测模块不随 wheel 分发。默认评测使用 `FakeIdaPort`，可以离线运行。

## 准确率与回归检查

```sh
python -m benchmarks.accuracy
python -m benchmarks.accuracy --json > baseline.json
python -m benchmarks.accuracy --baseline baseline.json --fail-on-regression
```

请以 UTF-8 保存基线。修改代码后保持样例集、构建选项和工具链一致，再运行最后一条命令。保存新结果时应使用不同的文件名。基线只用作对照数据，不能指定编译器、源码或数据库。

每个样本对应一个静态调用点的一个原始整数参数。评测通过 `extract_calls(..., trace=True)` 提取结果，按独立编写的标准答案集合打分。离线样例覆盖 x86 cdecl 压栈、Microsoft x64 寄存器与栈传参、System V x64 尾跳转、定宽运算回绕、符号扩展、内存读取及两个分支汇合的情况。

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

`regressions` 列出样本被移除、观测缺失、新增错误确定值、丢失原先正确的确定值或丢失标准候选的情况。同一键出现多种退化只计一次。若既有键的标准答案改变，请重新建立基线。启用 `--fail-on-regression` 且检测到回归时，命令退出码为 1。参数、基线无效或构建不可用时返回 2。正常完成且未触发回归检查时返回 0。回归与未完成构建同时出现时，回归退出码优先。

### 可选的编译器矩阵

```sh
python -m benchmarks.accuracy --suite compiled --compiler gcc --bits 64 --profile release --json
python -m benchmarks.accuracy --suite compiled --compiler msvc
python -m benchmarks.accuracy --suite compiled
python -m benchmarks.accuracy --suite compiled --json > matrix.json
```

本机需配置 IDA Pro 的 `idapro` 和 idalib，并将编译器加入 `PATH`。使用 MSVC 时请在能找到 `cl.exe` 的 Visual Studio 开发人员命令行中运行。Windows 上的 GCC 优先使用相应的 MinGW 交叉编译器。请使用独立的 Python 进程。每种配置均将仓库内的 `benchmarks/callers.c` 编译为临时目标文件，在独立的无界面 IDA 数据库中评测 12 个参数位置，然后丢弃数据库。整个过程不链接或执行样例程序。

| 选项 | 取值 |
|---|---|
| `--compiler` | `gcc`、`clang`、`msvc` |
| `--bits` | `32` 对应 x86 cdecl，`64` 对应 Microsoft 或 System V x64 |
| `--profile` | `debug` 关闭优化，`frame` 开启优化并在可用时保留帧指针、禁用内联，`release` 开启常规优化 |

上述选项均默认为 `all`。被调用函数有三个 32 位无符号参数，x64 下宽度相同。源码覆盖直接常量、局部运算、可内联的辅助函数、条件值和可优化为尾调用的表达式。具体指令形态由编译器决定。例如 MSVC x64 不提供 x86 的 `/Oy` 选项。JSON 的 `configurations` 列出可获取的编译器版本、实际传入的选项、各配置状态及评分。比较数据前应核对这些字段。

未识别或无法唯一对应到样例的调用点按缺失计数。编译器缺失、构建失败、IDA 不可用或目标文件不受支持时，该配置仍有 12 个缺失样本进入总分母。只比较引擎结果时，请限定到本机可用且配置相同的构建。

例如，若 `PATH` 中只有 MSVC 和 GCC 可用，完整矩阵可以实测 12 种配置（144 个参数位置），并保留 6 个标为 `no_compiler` 的 Clang 配置（72 个缺失位置）。此时命令会生成 JSON 并以状态码 2 退出。比较已实测的配置时，请先累加各配置的计数，再计算比率。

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

## 性能基准

```sh
python -m benchmarks.run
python -m benchmarks.run --iterations 500 --batch-size 32 --json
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
