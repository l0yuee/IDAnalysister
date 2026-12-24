# 从 1.x 或 2.x 迁移至 3.0

[English](migration.md) · [兼容性](compatibility.zh-CN.md) · [复核工作流](review.zh-CN.md)

## 升级 2.0.1 的复核数据

将新版安装到 IDAPython 使用的解释器，用 `python -m idanalysister --version` 核对环境，重启插件。先备份旧会话与配置。软件包 API 为 `(3, 0)`，调用报告、会话和配置的版本分别保持 1、2、2。新增的意见修改和预设历史字段可选，用旧版重新保存可能丢失这些新字段。

```sh
python -m idanalysister validate session.json
python -m idanalysister project session.json -o project.json
python -m idanalysister overview project.json
python -m idanalysister html project.json --language zh-CN -o review.html
```

请选择新文件名。核实快照、备注数量、参数值、假设与范围后再使用副本。项目保留原会话身份，单独的调用报告缺少实时修订号，未指定身份时按离线导入处理。迁移无法推断缺失的历史或路径关联。如需回退，用原版本打开原文件。旧进度文件单独保留，升级后为新批次选择新的检查点路径。

`load_evidence` 可以单独校验各类专项证据文件。脱敏摘要不能作为完整报告导入。权限检查、选择性交换及上限见[项目指南](project-v3.zh-CN.md)。

## 选择对应的读取方式

| 输入 | Python 接口 | 版本与内容 |
|---|---|---|
| 单调用、单目标或批次 JSON | `load_report(path)` 或 `read_report(data)` | 调用报告第 1 版。独立的 `CallSiteResult` 会包装为仅覆盖一个调用点的 `ExtractionReport`。 |
| 本地复核历史 | `ReviewSession.open(path, database_id=...)` | 会话第 2 版，包含原始快照、选中行、预设、人工备注和可选构建信息。 |
| 分析配置 | `migrate_config(data, architecture=...)` | 将无版本的旧查询或第 1 版字典转换为第 2 版 `AnalysisConfig`，字段为 `type`、`schema_version`、`architecture`、`query`。 |
| 批次进度 | `ex.start_incremental(..., checkpoint=path)` | 独立的可信本地文件。复用前会校验设置及数据是否已发生变化。 |

处理器支持和复核 API 已升级至 2.0。用 `API_VERSION` 选择 Python 功能，用 `REPORT_SCHEMA_VERSION` 判断调用文档。并行验证期间继续提供第 1 版调用报告，新增证据与范围字段。CSV 请按列名读取。CSV、HTML、脱敏摘要、路径、内存和调用发现等专项导出均无法用作调用报告输入。

## 离线迁移

保留原文件，选择新的目标路径。迁移无需安装 IDA、访问数据库或根据文件内容动态导入代码。请把标识和架构替换成实际值。插件使用自己的数据库指纹，因此使用离线标识迁移的历史在插件中通常以只读方式打开。

```sh
python -m idanalysister.migrate report calls-v1.json review-v2.json --database-id demo-r1 --architecture x86
python -m idanalysister.migrate config settings-v1.json settings-v2.json --architecture x86
```

命令行以独占方式创建新文件，拒绝覆盖已有文件。输入采用 UTF-8 JSON，上限 128 MiB。重复键、记录格式错误、数量不一致及未知版本会被拒绝。可选架构为 `x86`、`x86_64`、`aarch64`，默认为 `auto`。迁移历史时，未指定的架构记录为 `unknown`。运行中的提取器会按数据库架构检查可移植配置。自定义名称需要在 Python 中显式安装[扩展](extensions.zh-CN.md)，配置文件无法自行加载插件。

```python
from idanalysister import CDECL, ReviewSession, build_from_config, load_report, migrate_config
from idanalysister import migrate_report

old = load_report("calls-v1.json")
book = ReviewSession.open("review-v2.json", database_id="demo-r1")
assert book.current.report == old
assert migrate_report(old.to_dict()).current.report == old

query = {"convention": "cdecl", "num_args": 2, "arg_types": {"1": {"type": "integer"}}}
settings = migrate_config(query, architecture="x86")
assert build_from_config(settings)[:2] == (CDECL, 2)
```

`read_report` 根据数据重新计算派生状态。旧报告缺少证据等级时不会据此判为已证实，缺少查询范围时无法确认删除。旧聚合字段缺少标量类型信息时会保留原有载荷，类型标为未知。旧格式无法在所有情况下区分格式化字符串与标准十六进制大整数，新报告会额外记录类型提示。内部一致性检查无法验证文件来源。

## 并行验证再切换

1. 使用两个独立的 Python 环境，固定样例、地址、签名、引擎和预算。在编辑数据库前保存第一版基线。
2. 先用 2.0 执行相同的默认查询。检查 `before.diff(after)`、`before.diff_evidence(after)` 和[评测门槛](../benchmarks/README.zh-CN.md)，重点核对候选丢失和由未知变成常量的结果。旧范围缺失时单独检查假设。
3. 按需开启返回值分析、路径组合、内存回放或目标发现。遇到差异时核对原指令。映像移动后先[比较构建信息](builds.zh-CN.md)，再转入备注。
4. 验证结束前保留原 JSON 和旧环境。如需回退，用旧副本配合 1.x。旧读取器不能读取新版会话、配置和进度文件。

## 从 2.0.0 升级到 2.0.1

脚本无需修改。对同一个数据库，以下结果可能不同：

- 部分值现在是 `Unknown`，原因是 2.0.0 没有发现某次写入，或者存在 IDA 流程图未列出的入口路径。
- `extract_calls` 列出跳转桩的调用者，而不是桩自身的跳转。如果没有代码调用该桩，仍会列出这个跳转。
- 计算生成的 `Concrete` 用 `from_memory` 保存第一个读取地址，用 `memory_origins` 保存其余地址。完整 JSON 新增可选的 `memory_origins` 列表，以十六进制记录**全部**来源。值相等和默认差异比较沿用原行为，`diff_evidence` 可以发现来源变化。旧报告无法还原当时未记录的来源。
- Hex-Rays 的结果按寄存器或栈偏移对应，不再按序号对应。
- 没有参数的原型（例如 `int __fastcall f()`）在你传入 `num_args` 时决定调用约定。
- 只有确认相关代码段全部为 32 位时，才将 64 位 x86 数据库按 32 位处理。混合位宽分析仍有限制。
- 在 IDA 主线程以外的线程中调用时抛出 `WrongThreadError`，不再返回空报告。

2.0.0 和最初的 2.0.1 构建保存的检查点缺少本次依赖检查，恢复时会重新计算。报告和复核历史仍可读取。请妥善保管完整 JSON，并在对照新旧结果前阅读[审计与回归案例](audit-2.0.1.zh-CN.md)。
