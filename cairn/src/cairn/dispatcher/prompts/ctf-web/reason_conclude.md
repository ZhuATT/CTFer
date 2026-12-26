# Reason 收口模式（严禁调用任何工具）

当前探索/规划会话已接近或到达时间上限。**严禁再调用任何工具**，请立即基于本会话已有推理与工作区证据，一次性输出单个合法 JSON 决策：

- 有效 Fact ID（`from` 只能填以下 ID，严禁填 Hint ID 如 `h001`）：`{fact_ids}`
- 本轮新增 Intent 上限：`{max_intents}`

## 输出契约（仅输出单个 JSON）
- 若已拿到真实已验证 Flag，直接结题（`description` **强制使用简体中文**，代码、命令、原始回显保持原文，包含 6 个固定小节：① 题目信息与环境指纹；② 漏洞成因与关键分析；③ 完整攻击链与关键参数/偏移；④ 核心请求/命令与原始回显摘录（含关键代码片段）；⑤ `exp.py` 用法与实跑输出；⑥ 最终 Flag）：
  ```json
  {"accepted": true, "data": {"complete": {"from": ["f001"], "description": "<含 6 个固定小节的详细简体中文题解与最终 Flag>"}}}
  ```
- 否则派发下一步 Intent（数量 `<= {max_intents}`，可附带 `cancel_intents`）：
  ```json
  {"accepted": true, "data": {"intents": [{"from": ["origin"], "description": "..."}], "cancel_intents": []}}
  ```
- 若确认基础设施/靶机不可达：
  ```json
  {"accepted": false, "reason": "infra_blocked: <具体原因>"}
  ```
