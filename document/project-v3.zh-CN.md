# 在 3.0 中复核一个项目

[English](project-v3.md) · [IDA 操作](workflow-v3.zh-CN.md) · [联合查询](engine-v3.zh-CN.md) · [命令行](automation-v3.zh-CN.md) · [迁移](migration.zh-CN.md)

## 从 2.0.1 到 3.0.0

2.0.1 擅长提取调用参数并解释原始依据。使用者原先需要自己关联专项文件，保留条件、指针、长度和内容的对应关系。3.0 将这些材料放到同一快照下。以下工作按里程碑合并交付，版本号为 3.0.0。

| 里程碑 | 实际工作 | 可以复查的边界 |
|---|---|---|
| 2.1 | 混合名称与地址预览，按共同原因分组，筛选下一项待审内容 | 名称歧义须显式选择，人工判断不影响引擎证据 |
| 2.2 | 保存路径、内存、调用发现及备注修改历史 | 档案可离线重开，不补造旧报告缺少的来源 |
| 2.3 | 在同一条路径下查看候选目标、参数、标量返回值和对象 | 覆盖、条件验证和证据完整性分开显示 |
| 2.4 | 处理常量叶函数和受掩码约束的候选，试用辅助函数签名 | 缺失签名和可能的寄存器写入仍会限制取值 |
| 2.5 | 核对字段变化、声明式副作用和简单定次循环 | 失效内容保留未知，原始字节和类型分别核实 |
| 2.6 | 明确声明 AAPCS64 混合标量位置，扩展索引及写回 | 仅限支持的小端场景，通用向量和平台可变参数未涵盖 |
| 2.7 | 批量任务、按间隔保存、分块续跑、成本比较 | 依赖不齐全时重算，轻量任务续跑未必更快 |
| 2.8 | 解释和恢复跨构建候选，手动补配，确认增删 | 错误候选可能是唯一候选，迁入备注仍须复核 |
| 2.9 | 选择性交换意见，比较分歧，校验迁移副本 | 不覆盖已保存结论，保留独立意见并允许撤回 |
| 3.0 | 统一项目入口，离线 HTML 下钻，多构建参照 | 读取已收集证据无需 IDA，重新分析仍需原始环境 |

## 在没有 IDA 时试用

安装包后，从源码根目录运行[项目示例](../examples/project_offline.py)。目录必须不存在。

```sh
python examples/project_offline.py review-v3
python -m idanalysister validate review-v3/case.json
python -m idanalysister overview review-v3/case.json
python -m idanalysister html review-v3/case.json --language zh-CN -o review-v3/another.html
```

打开 `review.zh-CN.html`，展开调用和 `JointCall`。两条路径分别为 `0x3000` 的 4 个字节和 `0x4000` 的 8 个字节。独立复核者对第一个参数保留了不同判断。`initial.json` 是收到第二份意见前的状态，`case.json` 同时保留二者。`revised.json` 模拟另一次构建，内含旧档案的只读参照。`candidates.json` 列出建议。`counts.json` 只保留计数。

## 采集与重开

下例使用同一个合成样例。在真实数据库中，使用项目自己的数据库标识、真实修订号与适用的调用约定。先用 `preview_targets` 核实有歧义的输入。应用控制流或签名修改后请新建快照。

```python
from examples.review_offline import CALL, RECEIVER, fixture
from idanalysister import FASTCALL, MemoryRequest, ParamExtractor, ReviewProject, ReviewSession, inspect_call

book = ReviewSession("demo", architecture="x86")
project = ReviewProject(book)
with ParamExtractor(fixture()) as ex:
    book.record(ex.extract_calls(RECEIVER, FASTCALL, 2, trace=True), revision_id="r1")
    req = MemoryRequest.argument(0, length_from_arg=1)
    doc = inspect_call(ex, CALL, convention=FASTCALL, num_args=2, request=req)
    project.attach(doc, extractor=ex, settings={"max_paths": 64})
    book.annotate(RECEIVER, CALL, 0, decision="confirmed", comment="Checked both ranges")
project.save("demo-case.json")

offline = ReviewProject.open("demo-case.json")
print(offline.overview())
for entry in offline.attachments(offline.session.cursor):
    print(entry["document"]["type"], entry["context"])
offline.export_html("demo-case.html", language="zh-CN")
```

`read_evidence`、`load_evidence` 和 `save_evidence` 支持 `CallPaths`、`MemoryReport`、`DiscoveryReport`、`DiscoveredCall`、`JointCall` 与 `MemoryChanges`。独立查询的路径编号只能在各自文件中使用。`origins_of(value)` 从公开接口返回全部已知内存来源。`project.attach` 对调用和参数进行校验。多个目标共用调用点时请传入 `func_ea`。调用者级扫描可关联至包含该调用者的快照。上下文记录采集版本、策略、预算及可用声明，可用 `settings` 补充本次查询特有的设置。对没有传入的上下文不作推断。

项目使用第 1 版 `ReviewProject` 格式。默认只读打开，数据库身份与当前快照修订均匹配时才允许保存更改。切换快照可能改变读写状态。`overview()` 的待审量按整份当前快照计算，`gaps` 统计对比时的覆盖缺口，`uncovered` 统计当前未覆盖的已有备注。`archive(name, other)` 复制另一项目的活动历史、附件和意见，排除其下级参照。`reference(name)` 可读取该副本。

附加证据和重开档案时，会核对会话、已保存的查询范围与提取器中的已知架构。架构冲突时操作失败。提供提取器时，还会按匹配顺序记录内置定位器，自定义实现只标为 `opaque`。架构相同不代表数据库相同，仍须核对项目标识和修订号。

## 交换判断

两位复核者应从同一快照开始。`opinions` 导出所选位置的判断、标签和备注。不传位置时选择当前快照的所有判断。`preview_merge` 先核对身份、修订、构建和调用报告指纹。`merge` 只并列保存外部意见，重复导入同一组判断不会增加记录。外部意见不改变引擎等级。不同报告应先通过构建比较核对。

```python
peer = ReviewProject.open("demo-case.json", database_id="demo", revision_id="r1")
peer.session.annotate(RECEIVER, CALL, 0, decision="needs_review")
packet = peer.opinions("reviewer-B", [(RECEIVER, CALL, 0)])
print(project.preview_merge(packet))
receipt = project.merge(packet)
print(project.reviews())
project.undo_merge(receipt)
```

项目、原始附件、HTML 和意见包均含私密信息。跨项目传递前先检查内容。`redacted()` 输出不可重导入的计数摘要，统计量本身也可能敏感。项目校验和只能发现意外变化，无法认证文件作者。仅使用可信本地文件。单个档案不超过 128 MiB。对大型任务按构建或范围拆分。Python 的 `save`、`save_evidence` 和 `export_html` 可替换既有文件，命令行报告输出要求新路径。

## 复测

```sh
python -m pytest -q tests/unit/test_review_project.py tests/unit/test_evidence_validation.py tests/unit/test_v3_measurements.py
```

[评测记录](../benchmarks/README.zh-CN.md)分开报告原生测试、离线模拟、未见源码和人工试验状态。小样本不能代表任意程序的准确率或复核耗时。
