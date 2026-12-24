# 跨构建复核和增量批处理

[English](builds.md) · [复核会话](review.zh-CN.md) · [匹配实测](matching.zh-CN.md) · [评测指南](../benchmarks/README.zh-CN.md)

跨构建复核对齐两份报告中的调用点，可为已接受的匹配复制备注。增量批处理在**同一个数据库**上恢复工作，先核对当前引用再决定能否复用实参结果。两种流程对数据库均只读。

## 比较两个构建

分别打开每个构建的数据库，采集对应报告和特征。已有的 `ExtractionReport` 或 `BatchReport` 可以直接使用。下例地址来自一个小型 x86 样例。

```python
from idanalysister import FASTCALL, ParamExtractor

def capture(target, caller):
    with ParamExtractor() as ex:
        report = ex.extract_calls(target, convention=FASTCALL, num_args=1, trace=True)
        hints = ex.fingerprint_calls(report, window=5, names={target: "consume", caller: "display"})
    return report, hints
```

稳定名称由分析员选填。调用上下文包含转移指令和同一基本块中之前最多 64 条指令，遇到更早的控制转移会截断。它记录操作数形态、宽度和读写方式，省略地址、寄存器编号和立即数。结构特征包含架构和调用者各基本块的出入度。每个调用者只扫描一次，最多处理 20,000 个基本块、100,000 条指令。缺失特征留空。采集时会核对调用指令和所属函数，并确认期间数据库版本保持稳定。

将报告和特征保存在一起时，可在可写的 `ReviewSession` 上依次调用 `session.record(report)`、`session.set_build(image, hints)` 和 `session.save(path)`。`image` 为下例中对应的 `BuildIdentity`。通过 `ReviewSession.open(path)` 分别打开两个会话，切换到对应快照，再调用 `new_session.compare_build(old_session)`，就能得到与独立接口同类的比较对象。

分文件保存时，用 `report.export_json(path)` 保存本地完整报告，再用 `idanalysister.api.reading` 中的 `read_report(load_document(path))` 读取。特征可另存为一系列 `[hex(func_ea), hex(call_ea), hint.to_dict()]`，用 `int(text, 16)` 和 `SiteFingerprint.from_dict(row[2])` 恢复键与特征。两份文件均应与原始映像一一对应。

```python
from idanalysister import BuildIdentity, compare_builds

# 在原数据库中调用 earlier, old_hints = capture(0x3000, 0x1000)
# 在新数据库中调用 current, new_hints = capture(0x7000, 0x5300)
review = compare_builds(
    earlier, current,
    before_build=BuildIdentity("demo", "image-1", 0x1000, 0x3000),
    after_build=BuildIdentity("demo", "image-2", 0x5000, 0x3000),
    before_fingerprints=old_hints, after_fingerprints=new_hints,
)
for suggestion in review.candidates:
    print(suggestion.before, suggestion.after, suggestion.reasons)
print(review.ambiguous_before, review.truncated_before)
```

使用稳定的模块标识和**已核实的精确映像标识**，例如本地文件摘要。同一发行版本可能对应多份不同的二进制文件。最后两个参数填写报告所用的映像基址和映像字节数。应提供映像大小以排除其他模块的地址。省略大小会把所有大于或等于该基址的有效地址视为映像内地址。

- 模块和映像标识都相同时，只有目标函数和调用点的相对地址在指定范围内均一致，才会自动匹配。两份已知大小不一致时停用自动匹配。比较证据前会对齐有明确类型的指针、内存引用及结构化来源。普通整数即使看起来像地址，仍按数值比较。
- 同一模块的不同构建根据至少两项相同特征生成候选，按一致特征数排序。即使只有一个候选也需复核。重复代码、函数重排和内联可能产生多个候选或找不到候选。每个旧调用点默认最多保留 16 个候选，可设至 256，总计最多 100,000 个。被截断的行可能遗漏更好的匹配。
- 调用点键为 `(target_ea, call_ea)`。独立核实对应关系后调用 `review.confirm(old_key, new_key)`，也可确认候选之外的匹配。`review.reject(old_key, new_key)` 拒绝候选或撤回已接受的匹配。`review.undo()` 撤销最近一次人工操作。已接受的匹配保持一一对应。
- `review.mapping` 只包含已接受的对应关系。两个复核会话都切换至对应快照后，调用 `new_session.transfer_notes(old_session, review.mapping)`。迁移的备注会标记为待重审，已有备注受到保护。应先完成匹配再迁移，撤销比较中的操作不会删除另一个会话中已经复制的备注。
- `changed` 比较已匹配调用点的实参和调用者证据。另查 `configuration_changed` 了解配置差异。原报告保留各自地址。不同构建间即使匹配正确，地址和来源位置也可能变化。
- `added` 和 `removed` 要求对侧目标的已知引用完整覆盖。同一映像的覆盖缺口记录在 `uncovered`。不同构建中未匹配的行保留在 `unmatched_before` 和 `unmatched_after`。核查对应目标和调用者后，可通过 `mark_removed(old_key, after_target=...)` 或 `mark_added(new_key, before_target=...)` 标记经核实的增删。内联后的调用可能没有一一对应项。
- `review.export_json(path)` 保存复核摘要，包括未解决和已拒绝的匹配。`review.score({old_key: new_key, deleted_key: None})` 按独立真值统计匹配正确、匹配错误、未匹配和预期无对应项的数量。仅凭未匹配无法确定调用已被删除。

## 恢复大型批次

选择能唯一标识当前数据库及其修订历史的本地 `database_id`。克隆、回退数据库或重置计数器后应更换该标识。用 `profile_id` 标识会影响结果的额外设置，例如适配器配置。两个标识都应避免写入路径和机密信息。

```python
from pathlib import Path
from idanalysister import FASTCALL, ParamExtractor

path = Path("local-batch.json")
options = dict(database_id="demo-db-1", profile_id="analysis-1",
               convention=FASTCALL, num_args=1, trace=True)
with ParamExtractor() as ex:
    job = ex.start_incremental([0x3000, 0x4000],
                               checkpoint=path if path.exists() else None, **options)
    chunks = 0
    while job.step_many(128):
        chunks += 1
        if chunks % 8 == 0:
            job.save_checkpoint(path)
    job.save_checkpoint(path)
    report = job.result()
    print(job.reuse_status, job.reused_sites, job.analyzed_sites, report.complete)
```

每一步准备一个目标或检查一个引用。执行完毕可提前结束当前分段。需要界面响应时，从 IDA 所在线程的定时器回调调用 `step()`。任务采用协作取消，单次耗时操作可能推迟响应。步骤之间调用 `job.cancel()` 可以保留已完成部分。`job.checkpoint()` 返回可传给下次 `checkpoint=` 的字典。`save_checkpoint(path)` 以原子替换方式写入相同数据，包含当前目标已完成的调用点。大型任务若每行都保存一次，写入成本可能超过分析成本。直接调用 `job.run()` 可以完成余下全部步骤。

### 失效规则

选择性恢复时应包含被修改的辅助函数地址。例如，获取程序计数器的跳板或栈探针发生变化，即使调用者的字节不变，调用指令的解释也可能不同。任务会检查被修改函数的入向引用，重新计算受影响的调用者。改动涉及超过 4,096 个所属函数时会重算整批任务。若无法确认改动列表或交叉引用是否完整，请省略 `changed_addresses`。

运行期间请保持分析设置不变。普通批次和增量批次一旦检测到返回值策略、预算、分析模式或可识别的后处理声明发生变化，就会取消任务。部分报告保留原查询范围和已完成的调用点。修改后请新建任务。自定义扩展可能包含框架无法识别的内部状态，任务运行期间也应保持不变。

- 每次恢复都重新枚举当前引用、生成分析方案，检查调用指令、所属函数、目标原型、实参布局、后处理配置和查询范围。之前失败的目标会重试。仅有标识相同不足以复用结果。
- 即使修订号未变，暂时性的适配器、内存读取或分析失败也会触发重试。检查覆盖嵌套读取、两侧引擎结果以及返回值证据。回退可能掩盖早前的故障，因此曾需要回退的调用点会重算。
- 数据库、配置标识、软件版本、架构、分析模式、预算、追踪、引擎、返回值策略或定位器变化都可能禁用复用。无法识别的扩展设置和不可用的版本计数器会触发重算。分析中发生数据库编辑时，任务会取消。编辑前应先保存检查点，编辑后再启动新任务。
- 数据库版本不同通常会全部重算。只有掌握自检查点以来**完整**的代码及数据改动地址列表时才传入 `changed_addresses`。移动或删除代码时应包括旧、新所属函数起始地址，并覆盖元数据改动影响的地址范围。无法确定时省略这个选项。
- 选择性复用仅限未启用返回值追踪的原始指令分析。调用者、目标、显式依赖或已记录读取范围内的改动都会使相关调用点失效。证据截断和命名类型布局也会阻止选择性复用。对于未追踪的实参，需在两次运行中都为每个允许复用的调用点声明全部额外依赖，例如 `dependencies={(0x3000, 0x1005): (0x9000, 0x9001)}`。每项代表一个地址。空元组表示明确声明没有外部依赖。
- `reuse_status` 表示整体复用条件，`reused_sites` 和 `analyzed_sites` 分别记录实际复用和分析的调用点数。验证新适配器时，可将 `job.result().to_dict()` 与同一快照上的全量运行结果比较。

检查点是本地 UTF-8 JSON 文档，包含 `IncrementalCheckpoint` 标签、格式版本、身份与配置摘要、修订信息、目标和调用点校验数据、依赖、完整批量报告以及用于识别意外损坏的校验和。文件上限为 128 MiB，更大的任务可按目标拆分。仅加载受信任的项目文件。报告、特征和检查点可能包含地址、符号、解码数据或分析员备注。分享前请检查，本地分析产物请勿纳入版本控制。

运行 `python -m pytest -q tests/unit/test_builds.py tests/unit/test_incremental.py` 可离线验证重定位、复核操作、依赖失效、取消和万级调用点样例的恢复。
