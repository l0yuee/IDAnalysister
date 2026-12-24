# 本地批量任务与中断恢复

[English](automation-v3.md) · [调用报告与迁移](migration.zh-CN.md) · [数据库改动](builds.zh-CN.md)

安装 wheel，或在源码目录运行 `python -m pip install .`。要求 Python 3.13 或更高版本。`idanalysister` 和 `python -m idanalysister` 两个入口执行相同的命令。使用 `python -m idanalysister --help` 查看命令。离线操作无需 IDA。请为 UTF-8 数据选择新的 `.json` 文件名，为私有离线复核页面选择新的 `.html` 文件名。检查点索引会随任务进度持续更新。

## 在没有 IDA 的机器上复核

安装包后，在源码目录运行以下示例。请选择尚未使用的示例目录。

```sh
python examples/review_offline.py my-review
python -m idanalysister diagnose
python -m idanalysister validate my-review/report.json
python -m idanalysister validate my-review/paths.json
python -m idanalysister filter my-review/report.json --arg-index 0 --raw --kind concrete -o my-review/subset.json
python -m idanalysister diff my-review/report.json my-review/subset.json -o my-review/delta.json
python -m idanalysister project my-review/history.json -o my-review/project.json
python -m idanalysister overview my-review/project.json
python -m idanalysister html my-review/project.json --language zh-CN -o my-review/private.html
python -m idanalysister causes my-review/project.json -o my-review/causes.json
python -m idanalysister queue my-review/project.json -o my-review/tasks.json
python -m idanalysister redact my-review/project.json -o my-review/public-counts.json
```

- `diagnose` 检查当前解释器可用的接口。在独立 Python 中看到 `ida_unavailable` 属于正常情况。仅在兼容环境下显式指定 `--probe-hexrays` 才会尝试初始化反编译器。
- `validate` 校验调用报告、复核会话、项目档案、专项证据、带版本的分析配置、任务和两种检查点。检查分块索引时会读入**全部**引用块。校验涵盖文件结构与内部一致性。请只使用可信的本地文件和检查点目录。
- `filter` 支持 `report.filter` 的筛选条件。`--func-ea 3000` 等地址采用十六进制，参数序号用十进制，从零开始。常用条件有 `--coverage truncated`、`--evidence-level UNKNOWN` 和 `--reason NO_DEFINITION_FOUND`。`diff` 对照相同地址上的证据，区分未覆盖与删除。地址变化请先使用[跨构建复核](builds.zh-CN.md)。
- `project` 可将报告或会话导入新档案。单独的调用报告默认使用 `offline-import` 作为标识，可用 `--database-id` 指定。已有会话保留原有标识。`migrate report` 和 `migrate config` 沿用[旧版迁移命令](migration.zh-CN.md)。
- 对会话或档案执行这些命令时，按当前快照的完整范围处理。`queue` 默认列出待办项。`--status all --tag checked` 会包含带指定标签的已审项。`causes` 按共同的停止原因和位置列出受影响的调用。两类文件均含私有地址。`overview` 输出汇总数量。
- `redact` 对报告或会话生成分类预览，对项目生成计数摘要。请在分享前核对内容。数量和顺序仍可能透露信息。其他文件、检查点、输入标识、预览的名称和终端日志均应妥善保管。

## 使用 IDA 运行批量分析

将示例另存为 `job.json`，替换为同一个可信 x86 数据库中的名称和地址。每个任务采用一份通用查询声明。调用约定或签名不同时请分开运行。

```json
{
  "type": "AnalysisTask",
  "schema_version": 1,
  "architecture": "x86",
  "targets": ["name:Face", "0x3000"],
  "query": {"convention": "fastcall", "num_args": 2},
  "analysis_mode": "balanced",
  "engine_mode": "raw",
  "trace": true,
  "budgets": {"max_steps": 200, "max_evidence": 128}
}
```

```sh
python -m idanalysister validate job.json
python -m idanalysister preview job.json --database sample.i64
python -m idanalysister run job.json --database sample.i64 --checkpoint progress.json --every 256 --chunk-size 128 --strategy auto -o calls.json
```

只有 `preview` 和 `run` 会启动需要授权的 idalib。请在匹配的 Python 环境下从主线程运行。复制前应关闭已打包的数据库。执行器只打开一个本地输入文件的临时副本，完成后丢弃。独立的辅助文件不在复制范围内。程序计算输入内容和任务设置的指纹。执行摘要给出软件版本、标识、设置、完成状态、按解析顺序排列的失败目标序号、耗时和复用数量。请保留原始任务和报告。

名称解析与 IDA 插件共用一套规则。`name:Face` 明确指符号，`0xFace` 明确指地址。重复输入只计算一次。无效、找不到或有歧义的目标会在求值前阻止整批执行。`preview` 显示逐项选择与提示。合法任务执行中的目标准备错误会与成功结果一起保存。

`query` 使用[可移植配置](migration.zh-CN.md)。架构默认为 `auto`，分析策略默认为 `balanced`，引擎默认为 `raw`，默认开启追踪。分析策略另有 `strict`、`exploratory`，引擎模式另有 `compare`、`fallback`。可以增加 `returns` 对象开启有界标量返回值推导，例如 `{"signatures":{"0x2000":{"convention":"fastcall","num_args":2,"return_size":4}},"max_depth":2}` 声明一个辅助函数。签名映射的键使用规范的小写十六进制地址。文件可以选择内置处理器，不能注册或载入代码。

成功退出码为 `0`，输入或文件错误为 `2`，原生环境不可用为 `3`，已产生部分报告但执行未完成为 `4`，中断为 `130`。已完成的报告可以含有未知参数。`validate job.json` 可查看实际使用的预算。命令行对 `max_arguments` 设置 65,536 的上限，其他整数预算上限为 1,000,000。

## 恢复进度

复用相同任务和检查点，选择新的输出文件名执行。请将索引与同目录下的 `progress.json.parts` 文件夹一并保留。使用专用的本地路径，同时只允许一个任务写入。每个分块默认至多记录同一目标的 128 个调用点。所有新块关闭后才原子替换索引。默认每完成 256 个调用点保存一次，任务完成和协作取消时也会保存剩余进度。强制退出可能丢失尚未发布的进度。写入中断后上次完整索引仍可读取。旧任务或中断遗留的分块会占用磁盘，核实最终结果后可一并清理专用的检查点和分块目录。

```python
from idanalysister import CheckpointPolicy, ParamExtractor, resume_job, run_incremental

policy = CheckpointPolicy("progress.json", every=256, chunk_size=128, strategy="reuse")
with ParamExtractor() as ex:
    job = resume_job(ex, [0x3000], "fastcall", 2, database_id="sample-v1",
                     profile_id="two-args", policy=policy, trace=True)
    report, stats = run_incremental(job)
print(report.complete, stats.reuse_status, stats.reuse_reasons)
```

请为确切的数据库和配置选择可靠的标识。如需自己安排进度，可在界面事件之间调用 `job.step()`。`run_incremental` 支持在步与步之间执行取消和进度回调。耗时较长的单步或保存操作会推迟取消。访问 IDA 须在主线程进行。原有 `start_incremental` 和单文档 `save_checkpoint` 仍可使用。请为新索引选择独立路径。

`reuse` 按需读取分块并尝试复用通过检查的调用点。`recompute` 校验索引后跳过旧块，重新分析。`auto` 对每个目标按行计算读入与校验的累计平均耗时，与先前实际求值的平均耗时比较。读取成本不低于求值时，该目标的后续调用将重新计算。这项估计不含未来的写入成本，无法保证总耗时最短。

每个已完成的调用点计入一个原因。常见原因有 `reused`、`not_saved`、`invalid_part`、`plan_changed`、`retry_failure`、`affected_or_incomplete`、`cheaper_to_recompute`。损坏的块会重算。索引损坏会停止任务。修订与[依赖检查](builds.zh-CN.md)仍有效。若不知道自上次保存以来发生的全部改动，请省略 `changed_addresses`。仅地址一致不足以复用结果。命令行保守地将输入文件内容变化视为数据库变更。

## 本地测量

运行 `python -m benchmarks.automation --sites 128 --repeats 3`。自建 x64 模拟场景每次传入一个整数。较长场景每个调用增加两次有依赖关系的加法和 30 次对另一寄存器的写入。每个任务完成 64 次调用时取消，保存间隔为 33 次，每个分块最多 16 项。恢复结果与全量结果逐项核对，包括来源证据。下表是 Windows x64、Python 3.13.9 离线环境下的三轮中位数，时间单位为毫秒。Python 分配峰值由 `tracemalloc` 单独测量，单位为 KiB。

| 场景 | 策略 | 复用 | 恢复总耗时 | 读取 | 校验 | 求值 | 保存 | 取消 | 峰值 KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 轻量 | reuse | 64 | 25.91 | 1.87 | 2.75 | 2.51 | 14.17 | 4.33 | 503 |
| 轻量 | auto | 0 | 31.79 | 0.58 | 0.65 | 4.63 | 22.11 | 4.83 | 453 |
| 轻量 | recompute | 0 | 31.33 | 0.20 | 0.13 | 4.89 | 22.60 | 4.25 | 415 |
| 较长 | reuse | 64 | 34.00 | 2.12 | 3.39 | 9.04 | 14.44 | 4.70 | 852 |
| 较长 | auto | 64 | 33.60 | 2.07 | 3.33 | 9.29 | 14.19 | 4.86 | 923 |
| 较长 | recompute | 0 | 43.72 | 0.19 | 0.13 | 18.25 | 21.58 | 4.43 | 948 |

省略周期保存时，全量运行分别耗时 7.19 和 21.56 毫秒。读取时间包含 JSON 解析，恢复总耗时还包含分析准备和重新枚举引用。取消耗时从第一次运行中两步之间发出请求开始，含剩余进度保存。这组样例仅测量模拟环境中的恢复成本，不能用于推断 IDA 实际提速或桌面响应。
