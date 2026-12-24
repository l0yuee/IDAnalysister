# IDA 项目复核工作流

[English](workflow-v3.md) · [原生插件安装](ui.zh-CN.md) · [复核判断](review.zh-CN.md) · [跨构建](builds.zh-CN.md)

本页适用于 v3.0。插件沿用 IDA 原生表单和反汇编右键菜单。以下操作都保留原始分析结果，不改 IDB 的符号、类型或指令。关闭数据库前请把要保留的内容保存到私有位置。

## 1. 用同一组目标对照脚本和界面

在 **Analyze multiple targets…** 里选择 **Preview only**。输入逗号分隔的名称和十六进制地址。`0xFace` 强制表示地址，`name:Face` 强制表示名称。未加前缀的纯十六进制文本在没有同名符号时按地址读取。若可能是符号也可能是地址，必须补前缀。批次预览列出原输入、解析结果和候选。`duplicate` 复用第一次出现的位置。`missing`、`ambiguous` 或 `invalid` 会阻止整批启动。`_Work@4` 和 `_Work@8` 都存在时，请提供确切名称或地址。定位失败时，相似拼写只供参考。

```python
from idanalysister import ParamExtractor, preview_targets

with ParamExtractor(analysis_mode="strict") as ex:
    plan = preview_targets(ex, ["receiver", "0x2000", "name:Face"])
    for choice in plan.choices:
        print(choice.status, choice.address, choice.matches)
    if plan.valid:
        result = ex.extract_batch(plan.require(), "cdecl", 2, trace=True)
```

将示例目标、调用约定和参数个数换成当前数据库中的实际值。界面将目标列表切换到 **Run** 后执行批次。分析策略 `balanced`、`strict`、`exploratory` 控制证据处理。引擎模式 `raw`、`fallback`、`compare` 独立决定是否使用 Hex-Rays。直接调用已有 Python 函数时，字符串参数仍按符号名解释。混合列表先使用 `preview_targets`。

## 2. 处理一项判断

- 在 **Arguments** 或 **Call overview** 选择 **Review arguments**。待办按冲突、需重审、未知等证据状态排序。**Next pending review** 打开下一个位置，末尾回到第一个。确认或否决后该项退出默认队列。调用和参数分别记录。引擎证据等级不受人工判断影响。
- 在 **Analysis and review tools…** 中选择 **Filter by decision and tag**，可找回已审项。**Shared diagnostics** 将共同停止位置、预算、签名和辅助函数分组。双击一组查看受影响的位置。一次调用可能有多个问题，每组按目标与调用地址去重，各组数字不能相加推算总数。
- **Review decision…** 编辑判断、备注和标签。**Decision history** 保留历次编辑与迁入来源，**Undo last decision** 撤销会话中最近一次决定。重跑后，证据、设置或修订发生变化时显示 `needs_review`。当前报告未覆盖的旧位置单独显示。`book.queue()`、`book.causes()`、`book.next_pending()` 和 `book.undo_note()` 可离线使用，默认使用当前筛选。
- **Try helper signature** 在同一调用执行两次标量返回值分析。两次都启用替换，使用相同的预算和调用布局，比较新增或更改的辅助函数声明。试算面向原始实参，不复用调用类型处理器。检查旧声明来自缺失、猜测、数据库还是显式配置，及受影响的参数。`partial` 仍有部分配置依赖原型。**Apply previewed preset** 用于后续查询，**Discard preview** 放弃试验，**Undo last signature preset** 可撤回最近一次签名保存。脚本可用 `preview_signature(ex, call_ea, SignaturePreset(helper, "fastcall", 2, return_size=4), convention="fastcall", num_args=1)` 查看 `before`、`after` 及 `difference`。已有提取器的策略保持原样。

## 3. 将一次调用的证据放在一起

对于指针参数和对应长度，选择 **Inspect joint call…**，清空固定字节数并输入长度参数序号与元素宽度。选择对象类型，必要时指定 IDA 命名类型。仅查看实参时，在工具菜单选择 **Inspect joint call without memory**。每条路径分别展示调用目标、条件、原始值、解释结果、定义位置、返回值与写入来源。分别检查 `complete`、`verified` 和 `evidence_complete`。A 配 4，B 配 8 的样例只有两种组合。不同查询的路径编号不能配对。

**Inspect pointer memory…** 可以选择调用前或调用后。**Compare pointer memory…** 还需提供同一函数中较早的指令地址，按当前直接调用选定的对象范围比较前后字节。查看整块和各字段的状态、已知范围和写入指令。来源变化时即使字节相同也需复核。未知写入、无法证明的别名与截断不会补成确定字节。

需要描述一个已核实的直接调用时，在工具菜单选择 **Preview memory summary**。可选内置复制、移动、填充规则，或用 **Custom effects** 输入按顺序应用的 JSON 数组。以下示例表示从参数 0 指向的位置读取两字节，随后从偏移 2 开始写入两字节。`data` 是十六进制字节。省略 `data` 表示写入内容未知。

```json
[{"kind":"read","argument":0,"size":2},{"kind":"write","argument":0,"offset":2,"size":2,"data":"1234"}]
```

检查参数数量、调用约定、可能的返回参数、栈清理字节数和完整副作用后再应用。只有下次明确选择 **Use declared effects** 才会使用已保存的摘要。**Remove preset** 可移除。声明不完整可能导致错误结果。保留 `declared_call_summary` 假设供复核。

## 4. 保存和恢复

- 路径组合、对象内存、字段比较及联合查询会附在当前快照。**Discover calls from this function** 在当前快照中已有该调用者且修订相符时，也会附上本次发现结果。否则只打开独立窗口。普通调用报告与 **Save review session…** 仍可使用。保存附件、导入意见和构建副本请用 **Save review project…**。
- 在反汇编菜单用 **Open review session or project…** 重开。**Project overview** 汇总完整快照，双击快照、待办、变更、历史缺口、附件或调用。旧地址只显示文本。数据库或修订不符时，查看只读内容并停用地址跳转和重分析。早期会话没有的附件仍显示缺失。保留原文件，另存项目副本。
- **Periodic updates** 使用私有索引及相邻的 `.parts` 目录。选择间隔、分块大小和复用策略。同一路径可在恢复后继续保存。一次只运行一个写入者。原有 **Save** 和 **Resume** 使用独立单文件格式。输出窗口列出复用数量和原因。保存进度有额外成本，轻量任务有时全量重算更快。

## 5. 比较构建并保留分歧

先为两份完整报告分别执行 **Capture build context…**，再用 **Compare saved build…** 打开旧会话或项目。候选行并列显示支持、相反及缺少的特征。**Compare pair evidence** 展开两侧信息。即使只有一个候选也要核实。代码形态变化不能证明语义已变，缺失证据不能推出删除。

用 **Confirm an independently verified pair…** 补配，**Mark verified addition…** 和 **Mark verified removal…** 要求对侧目标覆盖完整。用 **Defer this match** 暂缓，**Undo last match decision** 撤回操作。**Save matching progress…** 保存决定日志，重开相同的比较后用 **Resume matching progress…** 恢复。报告、构建、指纹和候选上限都需相符。**Export build comparison JSON…** 另存结果摘要。**Archive build and decisions in project…** 可保存旧构建的只读副本和当前日志，随后保存项目。工具菜单的 **Compare an archived build** 恢复归档时的进度。

**Preview matched notes** 同时显示来源和现有备注。确认无冲突后再用 **Transfer matched notes and close**。出现冲突或缺项时整个迁移停止，已有判断保留。成功迁入的判断一律需要重审。

同一快照上不同人员的意见可通过 **Export decisions in this selection**、**Preview independent decisions** 和 **Keep both opinions** 并列保存。重复导入不会增加副本，**Undo last opinion import** 撤销最近一次导入。完整项目、意见、决定日志和普通报告都可能包含地址、备注或原始字节。**Preview project counts** 只预览固定指标和附件类型的计数，保存前仍需确认计数适合分享。

## 验证

在安装开发依赖的源码目录执行 `python -m pytest -q tests/unit/api/test_v3_workflow.py tests/unit/ui/test_project_view.py`。离线回调覆盖名称冲突、三种策略、撤销、来源、对象比较、项目恢复、意见分歧、配对日志与重算。真实 IDA 表单编译检查见 [test_batch.py](../tests/integration/test_batch.py)，桌面交互和人工计时需另行验证。
