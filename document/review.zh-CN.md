# 分析证据、人工判断与本地复核历史

[English](review.md) · [插件操作](ui.zh-CN.md) · [数据迁移](migration.zh-CN.md)

## 哪些结果需要重看

一条指令可以确定指针，但指针指向的字符串仍可能无法读取。复核时请分三个层面查看。

| 需要回答的问题 | 检查内容 | 例子 |
|---|---|---|
| 查询任务完成了吗 | `report.complete`、`cancelled`、批次的 `requested_targets`、`failures` 和各目标的 `scope` | 批次取消后某个调用者缺席，不能据此判断调用已经被删除。 |
| 指令分析覆盖了哪些候选 | `arg.review.coverage`、`unique`、`raw_reason`、`arg.candidates` 和定义来源 | 两个候选均已找全，覆盖完整，结果仍有多个。 |
| 类型解释是否成功 | `arg.review.interpretation`、`reason`、`arg.processed_value`、`arg.has_conflict` 和 `arg.assumptions` | 原始指针唯一，读取字符串失败，最终解释仍为未知。 |

`uncollected` 表示未开启追踪，`partial` 表示尚有未覆盖结果，`truncated` 包括事件记录容量不足。即使原始候选唯一，事件被截断也不能标记为 `PROVEN`。可进一步查看 `limits`、`last_definition`、`stop_ea` 与 `suggestion`。部分诊断没有对应的停止地址。符号值也可能满足 `is_known`。要判断多个参数能否在同一条路径上共存，请使用[路径组合](paths.zh-CN.md)。

## 在 IDA 外比较证据

下面的示例可用普通 Python 运行。两次分析都给出 25，第二次依赖了一项额外假设。

```python
from dataclasses import replace
from idanalysister import (ArgumentResult, ArgumentTrace, CallSiteResult, Candidate,
                           Concrete, ExtractionReport, QueryScope)

value = Concrete(25)
trace = ArgumentTrace(candidates=(Candidate(value, (0x1000,)),), is_complete=True)
arg = ArgumentResult(0, value, value, trace=trace)
call = CallSiteResult(0x1005, 0x2000, (arg,), 0x1000)
old = ExtractionReport(0x2000, (call,), scope=QueryScope(num_args=1, tracing=True))
weaker = replace(arg, trace=replace(trace, assumptions=("platform_convention",)))
new = replace(old, call_sites=(replace(call, arguments=(weaker,)),))

assert not old.diff(new).changed
delta = old.diff_evidence(new)
assert set(delta.changed[0].arguments[0].fields) == {"level", "assumptions"}
assert new.filter_changes(old, field="level").call_count == 1
assert new.filter(assumption="platform_convention").call_count == 1
assert old.diff_evidence(new.filter(start_ea=0x3000)).uncovered
```

`diff` 保留第一版按值比较的规则。`diff_evidence` 按目标地址和调用地址匹配，比较原始值、处理结果、候选、定义位置、覆盖、假设、双引擎结果、返回值替换和关键事件。仅改变追踪事件的先后顺序不会告警。`configuration_changed`、`scope_changed` 分别列出配置或范围变化的目标，`unknown_scope` 列出缺少范围信息的目标。只有另一侧完整、未筛选的已知引用枚举才能支持增删判断。这表示引用集合有变化，程序本身是否变化仍需确认。地址已移动时请使用[跨构建匹配](builds.zh-CN.md)。

可用 `filter(coverage="partial")`、`filter(truncated=True)`、`filter(limit="path")` 和 `filter(stop_ea=0x1000)` 筛选调用。多个实参条件要在同一位置同时成立，结果保留整条调用。`group_by_argument(0, evidence=True)` 和 `deduplicate(evidence=True)` 会分开处理证据不同的值。省略该开关时沿用原有行为。需要带完整查询设置的单调用报告时使用 `extract_call_report`，原有 `extract_call` 仍返回 `CallSiteResult`。

## 单独保存人工判断

在私有目录继续运行上例。为同一数据库选用稳定标识，避免使用路径或秘密信息。该标识用于关联会话，无法验证文件真伪。

```python
from idanalysister import ReviewSession, SignaturePreset, redacted_preview

book = ReviewSession("example-r1", architecture="x86")
book.record(old)
book.set_preset(SignaturePreset(0x2000, "cdecl", 1, "0:u32", return_size=4))
book.select(old.filter(arg_index=0), filters={"arg_index": "0"}, position=(0x2000, 0x1005, 0))
book.annotate(0x2000, 0x1005, 0, decision="confirmed", comment="checked manually")
book.record(new)
assert book.status(0x2000, 0x1005, 0) == "needs_review"
book.save("history.json")

again = ReviewSession.open("history.json", database_id="example-r1")
assert again.compare().changed
assert again.back().position == (0x2000, 0x1005, 0)
preview = redacted_preview(again.current.selection, session=again)
print(preview.to_dict())
preview.export("summary.csv")
```

- `annotate(target, call, ...)` 记录整条调用的判断，增加从零开始的参数下标即可记录单个参数。状态有 `pending`、`confirmed`、`rejected`、`needs_review`。原备注会保留。当前快照缺少该调用或下标时，`status` 返回 `uncovered`。配置无法核实、配置变化、证据变化和转入的旧备注均需重审。
- `record` 在当前快照下创建子快照，`visit(i)` 选择历史快照，`back()` 返回父快照。`select` 按原顺序保存选中的调用、界面筛选条件和位置。筛选和分享请以当前快照中的报告为准。重新打开后，调用子集仍带有范围限制。
- `book.targets(entries, convention=..., num_args=...)` 先应用逐目标签名，再使用共享默认值。`preset.as_spec()` 可为[返回值分析](returns.zh-CN.md)提供返回宽度。签名预设使用内置调用约定或 `Auto`。
- 在对应数据库打开时执行 `book.set_build(identity, ex.fingerprint_calls(book.current.report))` 保存构建上下文。以后通过 `matches = book.compare_build(previous)` 比较两个会话。核对候选并用 `confirm`、`reject` 或 `undo` 处理，最后显式调用 `book.transfer_notes(previous, matches.mapping)`。已有判断不会被覆盖。需要留存匹配决定时单独导出比较结果。
- 调用 `ReviewSession.open(path)` 时不提供相同的标识，会话只能用于查阅和脱敏预览。原始报告、会话、进度文件和构建比较结果均应保密。会话包含原始分析数据，可能暴露输入文件信息。JSON 读取上限为 128 MiB。

需要区分修订时，通过 `book.record(report, revision_id="r1")` 保存本地修订标识。调用 `ReviewSession.open` 时同时提供 `database_id` 与当前 `revision_id`。缺少修订标识或不匹配时，该快照只读。同一数据库上重新查询可以追加新修订，原先确认的备注需要重审。转移备注时只处理参与匹配的源快照所覆盖的调用和参数。

单独的 `CallSiteResult` 缺少签名，导入后配置视为无法核实。需要在重跑时复用判断，请使用 `extract_call_report`。自定义定位器的行为也视为无法核实。返回值替换失败时，原始符号值的覆盖仍可能完整。可分别检查 `arg.return_trace.failure` 和 `arg.review.limits`，或使用 `report.filter(limit="return step")` 筛选。

## 预览后分享

`redacted_preview` 为 JSON、CSV 和静态 HTML 生成同一组列。目标和调用地址会替换为文档内序号，省略数值、定义地址、任意字符串、符号、文件名、备注、标签、诊断原文和嵌套证据。预览保留计数、参数下标、固定原因码、调用级判断和参数级判断，并列出未完成、待处理和失败目标。之后即使判断发生变化，导出的仍是预览时的内容。

`truncated` 表示事件记录是否截断。`return_status` 单列返回值替换结果，未记录替换过程时留空。原始符号参数可以覆盖完整，同时返回值推导因预算耗尽而截断（`truncated`），或因其他原因未解出（`unresolved`）。成功替换显示 `complete`。`limit_count` 只统计去重后的限制项数量，省略诊断原文。没有事件追踪且未记录任何限制项时，数量留空。

请核对剩余结构本身是否敏感。数量、顺序和判断类别也可能泄露信息。常规 `export_json`、`export_csv` 和 `export_html` 保留原始内容。工具不会自动上传或加密文件。
