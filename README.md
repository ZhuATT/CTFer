# Cairn — 面向 CTF / Web 授权渗透的薄 Harness 多智能体编排底座

> **核心定位**：Cairn 不是把所有工具塞进一个超级 Prompt 的“全能单体 Agent”，而是一套**双脑解耦、黑板图受控演进、多通道弹性调度、强沙箱护栏**的本地优先（Local-First）渗透编排底座。  
> **快速部署**：如果你想直接让 LLM 帮你从零搭好 WSL2 运行环境，请直接将 [DEPLOY.md](./DEPLOY.md) 交给你的 AI 助手按步骤执行。

---

## 一、缘起：为什么需要这样一套架构？

做过真实 CTF Web 或多阶段授权渗透的同学，几乎都会撞上同一堵墙：

1. **单体 ReAct 循环越跑越“瞎”**：Recon、代码审计、Exploit 编写、流量试错全部挤在同一个上下文窗口里。跑过 30 轮后，早期抓到的关键路由和凭证早已被海量 curl 输出冲刷或压缩丢失，模型开始原地打转。
2. **思考与执行混杂，互相污染**：把 `Bash`、联网检索和全局规划权同时交给同一个 Agent，模型在面对复杂卡点时会沉溺于反复微调脚本，而不是退后一步重新审视“是不是假设错了 / 要不要换攻击面 / 该不该升级强模型”。
3. **单一模型供应商极不稳定**：现实中经常遇到中转站 502/503、账号池限流、并发打满、或者某些通道在 Cloudflare 后被直连拦截。没有多通道分组、健康探测和冷却降级机制，长任务跑到一半就会整盘卡死。
4. **“人机协作”往往变成“要么全自动瞎撞，要么手动重开”**：操作员明明一眼看出了突破口，却无法在不打断运行中 Worker 的前提下注入提示（Hint）、实时纠偏（Steer）或热切模型。

Cairn 的全部工程设计，都围绕一个核心原则展开：

> **在模型能力给定的前提下，用极度克制的外层 Harness 放大模型的判断力——管好“它能看见什么、能做什么、何时换脑子、出错怎么降级”。**

---

## 二、总体架构：双脑解耦 + 黑板图 + 薄扩展层

```mermaid
flowchart TB
    UI["Web UI 控制台 (http://127.0.0.1:8080)<br/>图谱可视化 · 实时日志 · Steer/Hint · Worker 开关与重探"]
    SRV["cairn serve (FastAPI + SQLite)<br/>持久化 Projects / Facts / Intents / Hints / Steers / Worker Status"]
    DSP["cairn dispatch (调度器)<br/>健康检查 · provider_group 分组冷却 · 并发/升舱控制 · 热重载"]

    subgraph Loop["三阶段闭环 (Local Executor)"]
        B["Bootstrap (首轮建图)<br/>探测目标轮廓 · 沉淀初始 Facts"]
        R["Reason (规划脑 · 默认无 bash)<br/>只读图谱与关键文件 · 产出 Intents"]
        E["Explore (执行脑 · 并发探索)<br/>sandbox bwrap · 跑脚本/发包 · 写回结论"]
    end

    subgraph Ext["pi-ext 薄扩展与护栏层"]
        G["cairn-graph.ts<br/>精简图工具读写"]
        S["cairn-steer.ts<br/>运行中动态纠偏"]
        F["ctf-guard.ts<br/>Flag 保护 · 代理作用域 · 隔离根目录"]
    end

    UI <--> SRV
    SRV <--> DSP
    DSP --> B
    B --> R
    R --> E
    E --> R
    B -.-> Ext
    R -.-> Ext
    E -.-> Ext
```

### 核心组件一览

| 组件 | 路径 | 职责 |
|---|---|---|
| **控制平面 API + UI** | `cairn/src/cairn/server/` | FastAPI + SQLite 单库状态机，提供项目管理、图谱读写、附件、Steer/Hint、执行 Trace 和 Worker 健康控制台（内置静态 Web UI） |
| **调度引擎** | `cairn/src/cairn/dispatcher/` | 管理 `bootstrap` / `reason` / `explore` 任务状态机、启动真模型健康检查、故障分类与冷却（`flag_guard.py`）、`provider_group` 负载均衡 |
| **Pi Worker 适配器** | `cairn/src/cairn/dispatcher/workers/adapters/pi.py` | 自动从宿主 `~/.pi/agent/models.json` 同步独立 worker 目录配置，校验 `reasoning` / `thinking` 能力，拉起隔离子进程 |
| **薄扩展与护栏** | `pi-ext/` | `cairn-graph.ts`（精简黑板图工具）、`cairn-steer.ts`（人工中途纠偏）、`ctf-guard.ts`（兄弟题物理隐身、`llm_only` 代理隔离、Flag 守卫） |
| **运行与工具链脚本** | `scripts/` | `run-ctf.sh`（一键启动 server + dispatch）、`ctf-doctor`（环境自检）、`refresh-env-manifest.sh`（生成环境清单注入 Agent）、`setup-ctf-toolchain.sh`（可选 CTF 工具链安装） |
| **本地知识库工具** | `tools/` | `ctf-kb` 与轻量知识条目索引 |

---

## 三、五个关键设计取舍（为什么这样做，而不是那样做）

### 1. 为什么把规划脑（Reason）和执行脑（Explore）彻底拆开？
- **不拆的代价**：一个模型同时干规划和执行，很容易把 80% 的 Token 和时间浪费在写/改代码的小循环里，丢失全局视角。
- **Cairn 的做法**：
  - `reason` Worker 默认只给只读工具（`PI_TOOLS: "read,grep,find,ls"`），关闭联网扩展与 `bash`，每次唤醒只聚焦两件事：**审视当前 Fact / Intent 图谱**、**下发高价值、边界清晰的下一步 Intent**。
  - `explore` Worker 专注动手验证与取证，受软步数（`CAIRN_EXPLORE_SOFT_STEPS`）和超时/收尾（`conclude_timeout`）双约束，避免陷入无限死循环。
  - 启用 `wait_running_explores_before_reason: true` 后，并发探索全部落盘再统一唤起规划脑；但只要人工发了新 **Hint**，仍会立即插队唤醒。

### 2. 为什么强调“可替换的多通道 `provider_group`”，而不是绑死一个模型？
真实使用场景里，同一家中转站经常会给你多个 AK（一个专门给规划脑保配额，一个专门给执行脑并发），或者某家中转站临时 502/503 需要立刻切到热备通道。
- Cairn 在 `dispatch-local.yaml` 中支持独立的 **`provider_group`** 字段：
  - 在 `models.json` 里，每个 AK 依然拥有独立的 `PI_PROVIDER` 名称，互不覆盖、一眼区分；
  - 在 Web UI 上，相同 `baseUrl` 的 Worker 可以用同一个 `provider_group` 归并展示（例如 `primary-gpt` 下挂 `pi-reason-strong` 与 `gpt-worker1`）；
  - 在调度器里，`provider_group` 参与负载均衡与冷却控制；热备通道可以提前写好并设为 `enabled: false`，故障恢复后在 UI 上一键点 `ON` 即可热切。
- 配套的 `flag_guard.py` 会把原始报错归类为 `PROVIDER_5XX`、`PROVIDER_BLOCKED` 等可观测标签，配合启动期真模型健康检查（`PI_STARTUP_HEALTHCHECK_MODEL=1`）与 UI 手动「重探」，杜绝把任务派给已经挂掉的通道。

### 3. 为什么默认 `CTF_PROXY_SCOPE: "llm_only"`？
国内环境下，LLM API 往往必须走本地代理（如 `127.0.0.1:7897`）才能穿透 Cloudflare 或访问海外节点；而 CTF 靶机 / 内网靶标通常必须**直连**。
- `ctf-guard.ts` 默认在子进程工具执行层遵循 `CTF_PROXY_SCOPE=llm_only`：保留 LLM 调用的代理环境变量，避免把靶机流量误拐进梯子导致超时或暴露。

### 4. 为什么需要 `bwrap` 沙箱与 `isolate_roots`？
当你的工作目录下躺着十几道题时，Agent 偶尔会顺手 `find ..` 或 `grep` 翻到其他题目的解题笔记、历史 Flag 或无关文件，造成污染。
- 通过 `CAIRN_SANDBOX_BWRAP: "1"` 与 `isolate_roots` 配置，可以将兄弟题目目录物理隐身，把探索行为收敛在当前题目的工作区内。

### 5. 为什么用“分层配置 + 本地 SQLite”而不是强依赖 Docker 集群？
Cairn 同时保留了容器化相关配置（`Dockerfile`、`docker-compose.yaml`、`container/`），但实战中最顺滑的是 **`execution_mode: "local"` + WSL2**：
- 工具链（Python、Node、抓包、反编译、脚本）全部原生可用，零卷挂载权限折腾；
- 状态全在 `~/.local/share/cairn/cairn.db` 单文件里，随时可查、可备份、可复盘。

---

## 四、目录结构

```text
.
├── cairn/                      # Python 核心包（FastAPI server + dispatcher + tests）
│   ├── pyproject.toml
│   ├── uv.lock
│   ├── src/cairn/
│   │   ├── dispatcher/         # 调度循环、配置、healthcheck、flag_guard、prompts、pi adapter
│   │   └── server/             # FastAPI 路由、SQLite db、附件、静态 Web UI
│   └── tests/                  # 单元测试与回归测试
├── pi-ext/                     # TypeScript 扩展与护栏（cairn-graph / cairn-steer / ctf-guard）
├── scripts/                    # 启动脚本 run-ctf.sh、环境自检 ctf-doctor、工具链安装脚本等
├── tools/                      # 本地知识库 CLI（ctf-kb）与条目
├── examples/                   # 脱敏的 pi 配置模板（models.example.json / settings.example.json）
├── dispatch-local.example.yaml # 脱敏的最新本地调度模板（含 provider_group / tier: strong）
├── DEPLOY.md                   # 面向 LLM 与新用户的保姆式 WSL2 部署指南
└── README.md
```

---

## 五、快速开始（摘要）

完整保姆式步骤（含代理、WSL2、依赖、排查表）请看 **[DEPLOY.md](./DEPLOY.md)**。

```bash
# 1. 安装 Python 依赖
uv sync --project cairn

# 2. 准备 Pi 配置（按需填写真实 baseUrl / apiKey / model）
mkdir -p ~/.pi/agent
cp examples/models.example.json ~/.pi/agent/models.json
cp examples/settings.example.json ~/.pi/agent/settings.json

# 3. 准备本地调度配置
cp dispatch-local.example.yaml dispatch-local.yaml
# 编辑 dispatch-local.yaml，将 /home/<USER> 和仓库路径替换为你的实际路径

# 4. 启动 Web UI + Dispatcher（自动跑真模型健康检查）
./scripts/run-ctf.sh
# 浏览器打开 http://127.0.0.1:8080
```

> 若想跳过启动期真模型探测（例如只调试 UI），可加参数：  
> `./scripts/run-ctf.sh --skip-model-check`

---

## 六、合规与免责声明

本项目仅用于**CTF 竞赛训练、个人安全研究及获得明确书面授权的渗透测试场景**。请勿对未授权目标使用，并妥善保管你的 `dispatch-local.yaml` 与 `~/.pi/agent/models.json`（切勿提交任何真实 API Key 到公开仓库）。
