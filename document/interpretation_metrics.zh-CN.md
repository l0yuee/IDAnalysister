# 指针与对象恢复评测

[English](interpretation_metrics.md) · [内存 API](memory.zh-CN.md) · [评测指南](../benchmarks/README.zh-CN.md)

在仓库根目录运行以下命令。每个场景均使用独立的 `FakeIdaPort` 构建模拟的 32 位 x86 调用者，无需安装 IDA 或提供外部二进制文件。

```shell
python -m benchmarks.interpretation --fail-on-regression --fail-on-false-concrete
python -m pytest -q tests/unit/test_interpretation_metrics.py
```

## 实测结果

[14 个参考场景](../benchmarks/interpretation.py)均通过 `trace_memory` 查询参数 0，每个场景为表中每一行贡献一次观察。预期答案独立于模拟指令手工编写。结果仅适用于这组固定样例。

| 评测内容 | 正确恢复已知值 | 应保持未知且正确保留 | 错误确定值 | 已知值漏报 |
|---|---:|---:|---:|---:|
| 地址空间与字节偏移 | 13/13 | 1/1 | 0 | 0 |
| 请求范围内的完整字节 | 8/8 | 6/6 | 0 | 0 |
| 类型解释结果及其种类 | 6/6 | 8/8 | 0 | 0 |

三组分母不同。指针可以唯一定位对象，但对象内容仍然未知。反过来，即使四字节范围的末两字节缺失，前两字节的字段仍可独立解释。计分分别读取 `MemoryReport.location`、`raw_value` 与 `value` 的汇总结果。栈偏移以调用者函数入口 SP 为基准，位模式相同的绝对地址也算不同位置。

| 场景 | 需要保留的结论 |
|---|---|
| `stack_overlap` | 四字节栈对象的中间两字节被覆盖，得到 `AXY` 和结尾的零。字段历史包含两次写入。 |
| `exact_alias`、`possible_alias` | 第二个寄存器复制了指针时，可确认 `new` 被改成 `few`。第二个指针未知时，可能指向同一对象，旧内容失效。 |
| `unresolved_pointer` | 指针来源未知，无法确定地址和内容。 |
| `declared_output`、`unspecified_output`、`unknown_call` | 调用后仍能定位原指针。仅当摘要提供确切输出字节时，才能在显式假设下得到字符串 `sun`。 |
| `string_limit`、`invalid_encoding` | 原始字节已知。终止符超出上限会耗尽字符串预算。无效 UTF-8 也会阻止解码，但未耗尽预算。 |
| `element_count`、`byte_count` | 同样的计数 3，按双字节元素读取 6 字节，按单字节元素读取 3 字节。只有前者包含完整的 UTF-16LE 字符串 `AB` 和终止符。 |
| `snapshot`、`strict_snapshot` | 平衡模式在静态快照假设下读出 `old`。严格模式保留地址，将内容标为未知。 |
| `partial_field` | 前两字节解释为 `0x1234`。尾部字节缺失时，完整对象仍未知，证据为部分支持。 |

## 阅读 JSON

每个场景都记录预期答案、观察结果、证据等级、假设和截断状态。字节以十六进制字符串表示。预期答案为 `null` 时，地址必须无法确定，或值明确为 `Unknown`。三项分别汇总。

- `correct` 和 `correct_unknown` 分别统计正确恢复的已知值和正确保留的未知值，对应分母为 `known_expected` 和 `unknown_expected`。
- `false_concrete` 包含错误的地址、字节序列、结果种类或解码值，以及本应保留未知时给出的确定结论。
- `missed` 表示应当已知却返回未知。`missing` 表示整份报告缺失。`invalid` 表示结果形态异常。缺失报告在三项中均保留分母。

计分失败时命令仍输出 JSON。`--fail-on-false-concrete` 在任一项出现错误确定值时返回退出码 1。`--fail-on-regression` 在三项中有任何结果与预期不符时返回退出码 1。[回归测试](../tests/unit/test_interpretation_metrics.py)还检查写入历史、假设、未知原因，并通过注入过期字节、错误类型和缺失报告验证计分器。
