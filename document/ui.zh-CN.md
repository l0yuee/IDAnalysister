# 在 IDA 中复核调用参数

[English](ui.md) · [中文用户手册](user_manual.zh-CN.md) · [v3.0 项目复核工作流](workflow-v3.zh-CN.md)

可选插件使用 IDA 原生表单、结果窗口和定时器，默认以 balanced 模式记录分析证据。插件不会修改指令、重命名符号或写入注释。仅在显式选择保存、进度记录或导出时写入本地文件。IDA 及其反编译器仍可能自动补充分析元数据。

## 发起查询

将软件包安装到 IDA 使用的 Python 环境。将[插件入口文件](../plugins/idanalysister_plugin.py)复制到 IDA 用户目录下的 `plugins` 子目录，然后重启 IDA。详细步骤见[安装与首次使用](user_manual.zh-CN.md#315-ida-原生插件)。

在反汇编窗口中右键选择 **IDAnalysister**。用 **Analyze this call…** 分析光标处的调用指令，间接调用需填写假定的目标地址。**Find callers of this function…** 查找当前函数的已知调用者。**Analyze multiple targets…** 接受逗号分隔的名称和函数入口地址。用 **Preview only** 检查拼写、歧义和重复项。分析策略与引擎模式分别选择。地址采用十六进制，数量和参数序号采用十进制，序号从零开始。

假设 x86 cdecl 函数的第一个参数指向缓冲区，第二个参数提供字节数。选择 **cdecl**，参数数量填 **2**，在 **Argument types** 中填入 `0:buffer@1, 1:u32`。将引擎模式设为 **compare** 可以查看与 Hex-Rays 的分歧。没有反编译器授权时仍可查看指令引擎的结果。[类型解释](types.zh-CN.md)和[传参位置](abi.zh-CN.md)介绍布局规则。类型读取依赖静态数据库，运行时内容可能已经变化。

## 切换视图

| 窗口 | 打开方式 | 显示内容 |
|---|---|---|
| Arguments | 运行查询或选择 **Show last results** | 每个参数独占一行，原始值和处理结果分列显示。无参数的调用保留一行。 |
| Call overview | 在结果上右键选择 **Show call overview** | 每个调用独占一行，前四个参数的处理结果分列显示。**More** 表示其余参数数量，**Review** 统计全部位置中待复核的参数。 |
| Selected call | 选择 **Inspect this call** | 显示所选调用的全部参数，包括 Arg3 之后的参数。现有筛选保持不变。 |
| Review | 选择 **Review arguments** | 列出当前筛选范围内待复核的参数。按引擎冲突、未知、多候选、部分证据、符号值和依赖假设的顺序分组。 |
| Evidence | 在参数行上选择 **Evidence and alternatives** 或 **Branch evidence** | 显示证据等级、原始值和处理结果、引擎比较、假设、候选值和事件记录。分支命令只保留与控制流有关的事件。 |

双击调用行或参数行可跳转到调用指令。在 Evidence 窗口双击带地址的行可访问对应的指令或数据。**Trace argument origin…** 会预填当前参数序号、调用约定和参数数量，另开窗口执行有界追溯。追溯结果不会替换当前调用报告。

引擎冲突的证据等级为 `MULTIPLE`，复核列表会将其单列为 `CONFLICT` 并显示双方结果。原始值已知而处理结果未知时，证据可能被标为部分完整。常规复核列表会省略已证实的结果，旧判断需要重审时仍会列出。证据等级仅说明当前分析模型掌握的信息，无法换算成概率。筛选到无参数调用时，复核列表可能为空。

## 筛选与导出

1. 在 **Arguments** 或 **Call overview** 选择 **Show conflicts only** 或 **Show unknowns only**。两个快捷命令都从原始报告开始筛选，并保留命中调用的全部参数。未知值按处理结果判定。
2. 用 **Filter calls…** 细化条件。**Target entry** 可指定批次中的目标函数，**Caller entry** 可指定调用者。地址区间包含起始地址，不含结束地址。多个参数条件须在同一位置同时满足。**Match value** 决定调用状态、值类别、失败原因和文本检索按处理结果还是原始值匹配。证据等级和引擎比较始终属于该参数。
3. 没有匹配项时保留原有视图。用 **Clear filter** 恢复完整报告。总览和复核列表会随筛选结果更新。切换范围时已打开的单调用详情和证据窗口会关闭。IDA 自带的快速过滤只影响显示。
4. **Statistics** 和 **Export call results…** 使用当前筛选结果。**Export this call…** 只导出所选调用的全部参数，生成单目标报告并保留取消标记。按文件扩展名选择 `.json`、`.csv` 或 `.html`。对外分享前请检查地址、字符串和证据。

## 复核会话和重跑

**Analyze again…** 会把原查询设置带入表单。**Analyze this call…** 会预填所选调用和目标。成功后保留父报告、筛选和选中位置。**Return to parent report** 返回父快照，**Review history…** 切换历史条目。**Compare with previous report** 展示值、候选、证据和配置变化，**Show changed calls…** 按变化类型筛选。未覆盖的调用单独列出。**Preview call comment** 只显示预览。

1. 用 **Review decision…** 保存判断、备注与标签。在总览中记录整条调用，在参数行中记录该参数。**Show review notes** 同时显示当前状态。证据、配置或构建变化后，旧备注仍可见。**NEEDS_REVIEW** 表示需要重新检查。**Filter calls…** 支持原始覆盖状态、假设码、限制原因和停止地址。
2. 在参数表或总览中选 **Save target signature…** 设置该目标的 ABI、参数个数、类型和可选返回宽度。批量分析优先采用已保存的预设。开启 **Resolve scalar returns** 可根据显式签名或已有原型解释有界的直接调用，在证据窗口查看逐层替换。默认关闭。
3. 关闭数据库前选择 **Save review session…** 保存历史、筛选和判断。在反汇编菜单中选择 **Open review session or project…** 恢复。选择 **Save review project…** 可一并保存附件、独立意见和构建副本。插件用数据库路径、可用的输入摘要、映像基址和架构生成本地身份摘要，为每份报告另存修订摘要。无法稳定识别的数据库使用临时标识。数据库身份不符时整个会话只读。修订不符时，旧快照仍可查阅和脱敏预览，禁用跳转、重跑和普通导出。可在同一数据库的反汇编窗口发起新查询，生成当前快照并重审保留的旧备注。
4. 选择 **Preview redacted export** 核对保留的列和行。在预览窗口选择 **Save redacted preview…** 写入同一份 JSON、CSV 或 HTML 内容。普通报告、进度文件和会话包含未脱敏证据。详见[证据与复核](review.zh-CN.md)。

没有返回调用时，**Empty report** 窗口仍可打开历史、查看备注、比较、保存和预览脱敏结果。复核队列中 **Call** 行用于处理整条调用的判断，参数行单独记录各位置的判断。仅出现在旧快照的地址以文本显示。路径和内存查询沿用当前报告的调用约定和参数个数，修改预设只影响后续查询。

## 路径、内存与调用目标

- **Show argument combinations** 按[共同路径](paths.zh-CN.md)列出原始实参组合、条件依据和排除或未决原因。不能将独立的候选列表自行做笛卡尔积。
- 在指针参数上选择 **Inspect pointer memory…**，输入固定字节数，或清空该项并指定长度参数下标和元素字节数。窗口列出[内存回放](memory.zh-CN.md)的写入、字节片段和不确定项。读写摘要可在 Python 中声明，也可在 **Analysis and review tools…** 中选择 **Preview memory summary**。
- 在反汇编窗口选 **Discover calls from this function** 查找当前调用者的直接和间接目标。检查槽位、跳板、来源和未解析路径。存在有效签名预设时也会尝试分析参数。发现候选与原有被调函数引用查询分开，详见[目标发现](discovery.zh-CN.md)。

## 构建比较与进度文件

在两次分析中分别选择 **Capture build context…**。同一模块使用同一个模块标识，不同二进制使用不同构建标识，并核实映像基址。可选填映像字节数和是否保留符号名。此操作为当前完整快照采集特征。保存旧会话后，在新报告选择 **Compare saved build…** 加载旧会话。只有新构建的有效地址可跳转。通过 **Confirm this match**、**Reject this match** 和 **Undo last match decision** 处理候选。可先用 **Export build comparison JSON…** 保存配对决定。**Transfer matched notes and close** 只转入已匹配的备注，全部需要重审，已有判断不会被覆盖。请另行保存当前会话。

**Analyze multiple targets…** 的 **Local checkpoint** 默认关闭。**Save** 在任务完成或用户取消后写入本地进度。**Resume** 读取可信文件，**Resume and save as** 还会要求选择另一条输出路径。输入与原任务相同的目标和设置。工具重新枚举引用，只复用身份、配置和依赖检查通过的调用。留意消息窗口的复用数。数据库变更或关闭时不保证保存进度。详见[增量任务和构建比较](builds.zh-CN.md)。

## 取消任务与数据库变更

批量任务在 IDA 界面线程上分步执行。通过进度窗口取消时会保留已完成的调用。解读统计前请检查取消状态和失败目标数。任务运行期间，需等待结束或取消后才能继续操作当前结果。

数据库发生变化后，请从反汇编窗口重新查询。旧快照无法继续用于跳转、重新分析或导出。关闭数据库会清理相关窗口并取消尚未完成的任务。若结果窗口刷新失败，可通过 **Show last results** 重新打开当前报告。
