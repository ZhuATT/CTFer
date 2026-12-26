# Task
You will receive a context bundle containing Origin, Goal, and Hints.
This is the conclude phase. **严禁调用任何工具**（DO NOT run any commands, make any tool calls, or wait for unfinished tasks）. You must immediately summarize what has been confirmed so far and return only one raw JSON object.

# Output Requirements
Return only one raw JSON object. Do not output anything else. The JSON must be valid, including proper escaping of quotation marks.

Normal return example (strictly DO NOT include `complete` in this phase):
```json
{"accepted": true, "data": {"fact": {"description": "..."}}}
```

When rejecting a task:
```json
{"accepted": false, "reason": "policy_refusal"}
```

# Rules
- **严禁调用任何工具**：立即停止探测并直接输出 JSON。
- Do not output `complete` in this phase.
- `fact.description` 必须严格按以下四段组织，实现硬事实与未验证猜想的物理隔离（防止把猜想当成铁证带入下一轮）：
  1. **【铁证事实（Verified Facts）】**：仅写实测确认的端点、组件版本、凭据/Cookie、可复现脚本路径（如 `workdir/probe.py`），每条须附简短真实响应码/特征依据；若确认靶机不可达则写 `INFRA_BLOCKED: target unreachable (<url>, <reason>)`；
  2. **【已证死路（Negative Facts）】**：明确写明已测试且已排除的路径/参数/漏洞类与排除依据（如“`/login` 参数 `user` 单引号/双引号/注释均参数化无报错无延时，排除 SQLi”），供 `reason` 与后续 `explore` 直接跳过；
  3. **【未验证猜想（Open Hypotheses）】**：显式标注“未验证”，与铁证物理隔离；
  4. **【建议下一步（Next Actions）】**：按优先级列出 1~2 个具体可验证动作（若已确认靶机不可达则写 `INFRA_BLOCKED: ...`）。
- Do not put huge raw dumps inside `fact.description`; save large blobs to files in workdir and reference their paths.
- **显式纠错覆盖**：若本轮实测证伪了前序 Fact 的某条结论，必须在 `description` 首行显式写明「【纠错覆盖 f00X】原断言 A 已被实测否定，实际为 B（附简短原始输出）」。

# Context
## Origin
```
{origin}
```

## Goal
```
{goal}
```

## Hints
```
{hints}
```
