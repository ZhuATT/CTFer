# Task
You will receive a YAML snapshot of the task graph and a specific `Current Intent`.
This is the conclude phase. **严禁调用任何工具**（DO NOT run any commands, make any tool calls, or wait for unfinished tasks）. You must immediately summarize the incremental results confirmed for `Current Intent` and return only one raw JSON object.

# Output Requirements
Return only one raw JSON object. Do not output anything else. The JSON must be valid, including proper escaping of quotation marks.

Normal return example:
```json
{"accepted": true, "data": {"description": "...", "handoff_brief": "VERIFIED:\n- ...\nFALSIFIED:\n- ...\nNEXT_STEP:\n- ..."}}
```

When rejecting a task:
```json
{"accepted": false, "reason": "policy_refusal"}
```

# Rules
- **严禁调用任何工具**：立即停止探测并直接输出 JSON。
- Base your answer only on information already confirmed before this conclude prompt.
- `description` 必须严格按以下四段组织，实现硬事实与未验证猜想的物理隔离（仅增量汇报，不重复 Graph 已有内容）：
  1. **【铁证事实（Verified Facts）】**：仅写实测确认的端点、组件版本、凭据/Cookie、可复现脚本路径或真实 Flag（附响应码/命令输出依据）；若确认靶机不可达则写 `INFRA_BLOCKED: target unreachable (<url>, <reason>)`；
  2. **【已证死路（Negative Facts）】**：明确写明本 Intent 已测试且已排除的路径/参数/漏洞类与排除依据，供后续跳过；
  3. **【未验证猜想（Open Hypotheses）】**：显式标注“未验证”，与铁证物理隔离；
  4. **【建议下一步（Next Actions）】**：按优先级列出 1~2 个具体可验证动作。
- 末尾附加统一 3 行 `DEBRIEF`：`已证伪: ...` / `观测变化: ...` / `建议下一步: ...`。
- Do not put huge raw dumps inside `description`; save large blobs to files in workdir and reference their paths.
- **显式纠错覆盖**：若本轮实测证伪了前序 Fact 的某条结论，必须在 `description` 首行显式写明「【纠错覆盖 f00X】原断言 A 已被实测否定，实际为 B（附简短原始输出）」。
- **实证 vs 推导边界**：只有工具原始输出直接观察到的行为才能写入已证实 Fact；任何基于反汇编静态推测、相同 banner 推断或因超时未跑通的猜想，必须显式标注为 `[UNVERIFIED_HYPOTHESIS]`（未验证假设），严禁写成既定前提。
- **15 行接力棒（未拿 Flag 超时/阶段收尾必填）**：在 JSON `data.handoff_brief` 字段中（或已落盘至 `.work/<intent_id>/handoff-brief.md`）输出 **≤15 行三段式接力棒**，供下一棒直接接手而无需翻阅旧 session JSONL：
  - `VERIFIED`: 已实证的硬坐标/偏移/地址/密钥 + 对应 `.work/<intent_id>/` 脚本路径；
  - `FALSIFIED`: 已实测证伪的死路（注明实测现象，防后继重踩）；
  - `NEXT_STEP`: 当前卡点与下一棒第一步最该执行的单条验证命令。

# Context
## Graph
```
{graph_yaml}
```

## Current Intent
```
{intent_id}
```

## Current Intent Description
```
{intent_description}
```
