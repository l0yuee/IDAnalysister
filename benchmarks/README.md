# Call-site benchmarks / 调用点性能基准

Run from the checkout root with Python 3.13 or later. The command imports the
local `src` tree and needs no installation, IDA session, or external data.

在仓库根目录用 Python 3.13 或更高版本运行。命令直接加载当前仓库的
`src`，无需安装软件包、启动 IDA 或提供外部样例。

```sh
python -m benchmarks.run
python -m benchmarks.run --iterations 500 --batch-size 32 --json
```

## English

Each row measures 100 queries by default. Each fixture uses a synthetic
Microsoft x64 caller and one argument in ECX. All results are checked outside
the timer. An incorrect value, missing definition evidence or incomplete
branch candidates stops the run.

| Case | Timed query | Expected result |
|---|---|---|
| `single` | `extract_call` after a single assignment | 1 |
| `branch` | `extract_call` after two branches merge | `Unknown(DIVERGENT_PATHS)`, candidates 1 and 2 with tracing |
| `batch` | `extract_calls` for 32 sites by default | One distinct value per site, from 1 through the batch size |

Each case runs with tracing on and off. After one untimed warm-up, `warm`
reuses the extractor and `cold` constructs a new one **before** each timer
starts. Fixture creation, extractor construction, result checks and output
are excluded. The Python process stays alive throughout.

Mean and nearest-rank P50, P95 and P99 measure **whole queries** in
milliseconds. Throughput divides total sites by total timed seconds.
`decodes` and `xrefs` count adapter calls per query for instruction decoding
and incoming references. They help check cache reuse and do not measure a
hit ratio. For comparisons, use the same machine, Python release, iteration
count and batch size, then compare matching rows across repeated runs.

`FakeIdaPort` uses in-memory lookups and linear scans. Results include
these costs but exclude IDA and Hex-Rays. This benchmark cannot establish
latency or accuracy for real databases.

## 中文

每行默认计时 100 次查询。样例使用模拟的 Microsoft x64 调用方，通过 ECX
传入一个参数。每次查询都在计时结束后校验结果。参数取值错误、开启追踪后
缺少定义证据或分支候选不全都会中止基准。

| 场景 | 计时范围 | 预期结果 |
|---|---|---|
| `single` | 直线赋值后的 `extract_call` | 1 |
| `branch` | 两个分支汇合后的 `extract_call` | `Unknown(DIVERGENT_PATHS)`，开启追踪后有候选值 1 和 2 |
| `batch` | `extract_calls`，默认 32 个调用点 | 各调用点的值从 1 到批量大小依次递增 |

每个场景分别开启和关闭追踪。预热一次后，热缓存 `warm` 复用提取器，冷缓存
`cold` 在每次计时开始前新建提取器。整个过程使用同一个 Python 进程。
样例构建、提取器初始化、结果校验和输出均不计时。

平均耗时、P50、P95 和 P99 都以**整次查询**为单位，耗时以毫秒表示，
百分位数采用最近秩法。吞吐量等于处理的调用点总数除以总计时秒数。
`decodes` 和 `xrefs` 表示每次查询平均调用底层适配器的指令解码、传入交叉引用
查询次数，可用于检查缓存复用情况，不能直接当作缓存命中率。比较不同版本时，
应固定机器、Python 版本、查询次数和批量大小，多次运行后对比相同场景。

`FakeIdaPort` 的内存查找和线性扫描开销包含在计时中。基准未运行 IDA 或
Hex-Rays，无法据此推断真实数据库的延迟或准确率。
