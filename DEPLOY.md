# Cairn 保姆式 WSL2 部署指南（面向 LLM 自动执行 & 人工跟练）

> **给正在帮用户部署的 LLM 的执行指令**：
> 1. 本文档描述的是 **WSL2（Ubuntu 22.04/24.04）本地运行模式（`execution_mode: "local"`）**。
> 2. **每一步都是幂等的**：先执行检查命令，已安装/已满足条件就跳过，不要重复覆盖用户已有配置。
> 3. **严禁猜 API Key 或随意改动用户已有代理端口**：需要用户填真实 `baseUrl` / `apiKey` / `model` / 代理端口时，停下来向用户询问或先写入占位符并明确提醒。
> 4. **修改 `dispatch-local.yaml` 后必须重启 `scripts/run-ctf.sh`**：该脚本内含 `EXIT` trap，重启时请整体停止旧进程再重新启动。
> 5. 完成后按 **第 8 节** 的验证清单逐项验收并汇报结果。

---

## 0. 环境清单总览

| 组件 | 是否必需 | 说明 |
|---|---|---|
| Windows + WSL2（Ubuntu 22.04+） | 必需 | 推荐使用 `networkingMode=mirrored` + `autoProxy=true` |
| `git`、`curl`、`jq`、`python3` | 必需 | 基础命令行工具 |
| `uv` | 必需 | Python 环境与依赖管理器（`cairn/pyproject.toml` + `uv.lock`） |
| `node`（v20+，推荐 v22）+ `npm` | 必需 | 用于运行 `pi` CLI 与 `pi-ext/*.ts` 扩展 |
| `pi` CLI | 必需 | Worker 实际调用的 Agent CLI |
| `bubblewrap`（`bwrap`） | 强烈推荐 | 沙箱隔离（若环境不支持可设 `CAIRN_SANDBOX_BWRAP: "0"`） |
| `pi-web-access` | 可选 | 给 Explore Worker 提供联网搜索能力 |
| `scripts/setup-ctf-toolchain.sh` | 可选 | 一键安装 CTF 常用安全工具链与 `~/.config/sec-env.sh` |

---

## Step 1：检查 WSL2 网络与代理（关键！防 Cloudflare 403）

如果你使用 Clash / Clash Verge / v2ray 等代理软件访问 LLM API，**强烈建议**先确认 Windows 侧 `%USERPROFILE%\.wslconfig` 配置了镜像网络和自动代理：

```ini
[wsl2]
networkingMode=mirrored
autoProxy=true
```

> 若修改了 `.wslconfig`，需在 Windows PowerShell 中执行一次 `wsl --shutdown` 再重新打开 WSL 终端。

在 **WSL 终端**中检查代理是否生效（把 `7897` 换成你实际的代理端口）：

```bash
env | grep -iE 'http_proxy|https_proxy|no_proxy'
curl -sS -o /dev/null -w 'proxy_http=%{http_code}\n' --max-time 8 https://www.google.com || true
```

- 如果没有输出 `http_proxy` / `https_proxy`，可在 `~/.bashrc` 中手动加上（端口按实际情况修改）：
  ```bash
  export HTTP_PROXY="http://127.0.0.1:7897"
  export HTTPS_PROXY="http://127.0.0.1:7897"
  export http_proxy="$HTTP_PROXY"
  export https_proxy="$HTTPS_PROXY"
  export NO_PROXY="127.0.0.1,localhost,192.168.*,10.*,172.16.*"
  export no_proxy="$NO_PROXY"
  ```
- 如果你不需要代理访问 LLM API，跳过本步即可。

---

## Step 2：安装系统基础依赖

在 WSL 中执行：

```bash
sudo apt-get update
sudo apt-get install -y git curl jq ca-certificates build-essential python3 python3-venv bubblewrap
```

检查 `bwrap` 是否可用（有些容器/嵌套虚拟化环境可能禁用 user namespace）：

```bash
bwrap --ro-bind / / true && echo "BWRAP_OK" || echo "BWRAP_UNAVAILABLE"
```

> 如果输出 `BWRAP_UNAVAILABLE`，后续在 `dispatch-local.yaml` 中将 `CAIRN_SANDBOX_BWRAP` 改为 `"0"`。

---

## Step 3：安装 `uv` 与 `Node.js` (v22)

### 3.1 安装 `uv`

```bash
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi
uv --version
```

### 3.2 安装 Node.js（推荐 v22）

先检查是否已有 v20+：

```bash
node -v 2>/dev/null || echo "NO_NODE"
```

若没有或版本过低，推荐使用 `nvm` 安装 v22 LTS：

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
nvm install 22
nvm use 22
node -v && npm -v
```

---

## Step 4：克隆仓库并安装 Cairn Python 依赖

推荐目录：`~/a/Cairn`（可自定义，但后续 `dispatch-local.yaml` 里的 `PI_EXTENSION` 路径必须与之对应）。

```bash
mkdir -p ~/a
git clone https://github.com/ZhuATT/CTFer.git ~/a/Cairn
cd ~/a/Cairn

uv sync --project cairn
```

验证 `cairn` CLI 可用：

```bash
uv run --project cairn cairn --help
```

---

## Step 5：安装并配置 `pi` CLI

### 5.1 检查/安装 `pi`

```bash
which pi || echo "PI_NOT_FOUND"
```

> 如果本机尚未安装 `pi`，请按你使用的 `pi` coding agent 官方安装方式完成安装，确保在 WSL 终端里可以直接运行 `pi --help`。

### 5.2 初始化 `~/.pi/agent/models.json` 与 `~/.pi/agent/settings.json`

仓库的 `examples/` 目录下已提供脱敏模板：

```bash
mkdir -p ~/.pi/agent
[ -f ~/.pi/agent/models.json ] || cp ~/a/Cairn/examples/models.example.json ~/.pi/agent/models.json
[ -f ~/.pi/agent/settings.json ] || cp ~/a/Cairn/examples/settings.example.json ~/.pi/agent/settings.json
```

> **重要**：如果用户已经有 `~/.pi/agent/models.json`，**不要直接覆盖**！只把需要的 provider 合并进去。

#### `models.json` 关键字段说明（LLM 帮填时务必核对）：

1. **`baseUrl`**：OpenAI 兼容接口一般填 `https://your-provider.example/v1`；Anthropic 兼容接口按中转站说明填写。
2. **`api`**：
   - OpenAI 兼容：`openai-completions`
   - Anthropic 兼容：`anthropic-messages`
3. **`apiKey`**：填入真实 API Key（`sk-...`）。
4. **`reasoning: true`**：**极其重要！** 只要 `dispatch-local.yaml` 里某个 worker 设置了 `PI_THINKING`（如 `low` / `medium` / `high`），`models.json` 中对应模型**必须**声明 `"reasoning": true`，否则 Cairn 的 pi 适配器会直接报错拒绝启动！
5. **同 `baseUrl` 配多个 AK**：建议起不同的 provider 名（例如 `primary-gpt-reason` 和 `primary-gpt-worker`），这样两个 AK 在 `models.json` 中互不覆盖；然后在 `dispatch-local.yaml` 里用同一个 `provider_group` 把它们在 UI 中归为一组。

#### `settings.json` 关键字段说明：

- `httpProxy`：如果你走本地代理，改成你的代理地址（例如 `"http://127.0.0.1:7897"`）；不走代理可删掉该字段。
- `defaultProvider` / `defaultModel`：改为你 `models.json` 中真实存在的 provider 与 model。

### 5.3 （可选）安装 `pi-web-access` 扩展

如果你希望 Explore Worker 拥有网页搜索能力，可在 `~/.pi/agent` 下安装 `pi-web-access`；若暂时不装，在 `dispatch-local.yaml` 中将 `PI_WEB_ACCESS_EXT` 留空 `""` 即可。

---

## Step 6：配置 `dispatch-local.yaml`

复制模板并替换占位符：

```bash
cd ~/a/Cairn
cp dispatch-local.example.yaml dispatch-local.yaml
```

把模板里的 `/home/<USER>` 批量替换成你实际的 `$HOME`（假设仓库就在 `~/a/Cairn`）：

```bash
sed -i "s|/home/<USER>|$HOME|g" ~/a/Cairn/dispatch-local.yaml
```

然后根据 `~/.pi/agent/models.json` 中实际填写的 provider 与 model，逐个检查 `dispatch-local.yaml` 的 `workers:` 列表：

1. **`PI_PROVIDER`** 和 **`PI_MODEL`**：必须与 `~/.pi/agent/models.json` 里的 key 和 `models[].id` **完全一致**。
2. **`provider_group`**：
   - 在 Web UI 上显示为 `Provider: <provider_group>`。
   - **同 `baseUrl` 不同 AK** 的两个 worker 可以填同一个 `provider_group`，UI 会合并展示，一眼区分。
   - 注意：同 `provider_group` 在调度器中会**共享冷却**（一个 worker 触发 429/5xx 冷却时，同组另一个也会一起暂停）。如果不想连坐，可以给不同 AK 设不同的 `provider_group`。
3. **`enabled: false`**：暂时故障或备用的通道可以保留在配置里并设 `enabled: false`，启动后等上游恢复直接在 Web UI 点 `ON` 即可。
4. **`PI_WEB_ACCESS_EXT`**：如果没装 `pi-web-access`，请改成 `""`。
5. **`CAIRN_SANDBOX_BWRAP`**：如果 Step 2 中 `bwrap` 不可用，请改成 `"0"`。
6. **`CTF_PROXY_SCOPE`**：默认 `"llm_only"`（仅 LLM API 走代理，靶机流量直连）；若你的目标也必须走代理，改为 `"inherit"`。

创建默认工作区目录：

```bash
mkdir -p "$HOME/.local/share/cairn/workspaces" "$HOME/ctfwork"
```

---

## Step 7：（可选）配置安全工具链与 `sec-env.sh`

`scripts/run-ctf.sh` 启动时会自动加载 `~/.config/sec-env.sh`（若存在）并调用 `scripts/refresh-env-manifest.sh` 生成环境清单（注入给 Agent，让它知道本机装了哪些工具）。

- 没有 `~/.config/sec-env.sh` **完全不影响启动 Cairn**。
- 如果你想一键安装常用的 CTF / Web 工具链，可以查看并按需运行：
  ```bash
  bash ~/a/Cairn/scripts/setup-ctf-toolchain.sh
  ```
- 安装完成后可用 `ctf-doctor --brief` 检查工具清单。

---

## Step 8：启动 Cairn 并完成验收

### 8.1 前台启动（推荐首次验证时使用，方便直接看报错）

```bash
cd ~/a/Cairn
chmod +x scripts/run-ctf.sh
./scripts/run-ctf.sh
```

脚本会自动完成：
1. 启动 `cairn serve --host 127.0.0.1 --port 8080`
2. 轮询 `http://127.0.0.1:8080/settings` 等待就绪
3. 启动 `cairn dispatch --config dispatch-local.yaml`（默认带 `PI_STARTUP_HEALTHCHECK_MODEL=1` 真模型健康检查）

### 8.2 后台常驻启动（日常使用）

```bash
cd ~/a/Cairn
setsid nohup ./scripts/run-ctf.sh </dev/null >/tmp/cairn-run-ctf.log 2>&1 &
tail -f /tmp/cairn-run-ctf.log
```

> 若只想先打开 Web UI 调试，跳过启动期真模型探测：
> ```bash
> ./scripts/run-ctf.sh --skip-model-check
> ```

### 8.3 重启方法（修改 `dispatch-local.yaml` 后必须执行）

因为 `scripts/run-ctf.sh` 里有 `EXIT` trap，重启时请整体停止再拉起：

```bash
pkill -TERM -f "scripts/run-ctf.sh" || true
pkill -TERM -f "cairn dispatch" || true
pkill -TERM -f "cairn serve" || true
sleep 2
setsid nohup ~/a/Cairn/scripts/run-ctf.sh </dev/null >/tmp/cairn-run-ctf.log 2>&1 &
```

### 8.4 验收清单（全部通过即部署成功）

```bash
# 1. Server 健康检查
curl -fsS --noproxy '*' http://127.0.0.1:8080/settings | head -c 300; echo ""

# 2. 进程存在检查
ps -ef | grep -E 'run-ctf\.sh|cairn (serve|dispatch)' | grep -v grep

# 3. 启动健康检查汇总
grep -A 20 "Startup healthcheck results" /tmp/cairn-run-ctf.log | tail -n 22
```

4. 在 Windows 或本机浏览器打开 **`http://127.0.0.1:8080`**，能看到 Workers 控制台、各 `provider_group` 分组以及 `healthy` 状态的绿色节点。

---

## Step 9：常见报错排查速查表

| 现象 / 报错 | 最常见原因 | 解决方案 |
|---|---|---|
| `PROVIDER_5XX: 上游服务端/网关报错(502/503/过载)` | 可能是上游真的 502/503，也可能是连接重置/超时（如 `fetch failed`） | 先用 `curl` 带上相同 key 与代理直测 `<baseUrl>/chat/completions`，确认是上游挂了还是本地代理/网络问题 |
| `curl` 直连中转站返回 Cloudflare `403 Sorry, you have been blocked` | WSL 没走代理，或 `NO_PROXY` 误匹配了域名 | 检查 `~/.wslconfig`（`networkingMode=mirrored`、`autoProxy=true`）及 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量 |
| `PI_THINKING=medium requires model '...' to declare reasoning=true in models.json` | `models.json` 里该模型缺少 `"reasoning": true` | 编辑 `~/.pi/agent/models.json`，给对应模型补上 `"reasoning": true` |
| `Address already in use`（端口 8080 被占） | 旧的 `cairn serve` 未退出 | `ss -tlnp \| grep 8080` 找到 PID 后 `kill -TERM <PID>` 再启动 |
| `bwrap: ... Operation not permitted` | 当前 WSL/容器内核不允许 user namespace | 在 `dispatch-local.yaml` 中将 `CAIRN_SANDBOX_BWRAP` 设为 `"0"` |
| 修改了 `dispatch-local.yaml` 但 Web UI 没变化 | 未重启 `cairn dispatch` | 按 Step 8.3 重启 `run-ctf.sh` |
| `cairn` 命令报 `ModuleNotFoundError` | 未通过 `uv run --project cairn` 运行或未执行 `uv sync` | 在 `~/a/Cairn` 下重新执行 `uv sync --project cairn` |
| Worker 状态一直是 `unhealthy`（400/模型不存在） | `dispatch-local.yaml` 的 `PI_MODEL` 与中转站实际支持模型名不一致 | 对照中转站 `/v1/models` 接口输出修改 `models.json` 和 `dispatch-local.yaml` |

---

## Step 10：（可选）运行单元测试验证代码完整性

```bash
cd ~/a/Cairn
uv run --project cairn pytest cairn/tests/test_dispatch_config.py cairn/tests/test_flag_guard.py
```

若测试通过且 Web UI 上至少有一个 `reason` worker 和一个 `explore` worker 为 `healthy`，即可开始创建项目使用！
