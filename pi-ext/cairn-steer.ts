import {
  type ExtensionAPI,
  isToolCallEventType,
} from "@earendil-works/pi-coding-agent";

export interface SteerItem {
  id: string;
  content: string;
  delivery_mode: "steer" | "followUp";
}

export function detectHighRiskBashCommand(command: string, cwd: string): string | null {
  const cmd = (command || "").trim();
  if (!cmd) return null;

  // 1. Destructive host/workspace commands
  if (/\b(mkfs(\.[a-z0-9]+)?|dd\s+if=|chmod\s+-R\s+777\s+\/)\b/i.test(cmd)) {
    return "Destructive system/disk command";
  }
  const rmMatch = cmd.match(/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+([^\s;|&]+)/);
  if (rmMatch) {
    const target = rmMatch[1];
    if (
      target === "/" ||
      target === "~" ||
      target.startsWith("~/") ||
      target.startsWith("/etc") ||
      target.startsWith("/usr") ||
      target.startsWith("/home") && (!cwd || !target.startsWith(cwd))
    ) {
      return `Destructive rm -rf targeting ${target}`;
    }
  }

  // 2. Remote destructive writes / DB drops / system poweroff
  if (
    /\b(drop\s+table|truncate\s+table|shutdown|reboot|kill\s+-9\s+1\b)\b/i.test(cmd) ||
    /\bcurl\b[^\n]*-X\s*DELETE\b/i.test(cmd)
  ) {
    return "Remote destructive write or system termination command";
  }

  // 3. Large-scale concurrency flood
  const ffufMatch = cmd.match(/\bffuf\b[^\n]*?\s-t\s+(\d+)/);
  if (ffufMatch && Number(ffufMatch[1]) > 50) {
    return `High-concurrency ffuf (-t ${ffufMatch[1]} > 50)`;
  }
  const abMatch = cmd.match(/\bab\b[^\n]*?\s-c\s+(\d+)/);
  if (abMatch && Number(abMatch[1]) > 30) {
    return `High-concurrency ab (-c ${abMatch[1]} > 30)`;
  }
  if (/\bhydra\b/i.test(cmd) || /\bsqlmap\b[^\n]*--level(?:=|\s+)5\b/i.test(cmd)) {
    return "Aggressive brute-force / level-5 scanner";
  }

  return null;
}

function extractSteerIdsFromMessage(msg: unknown): string[] {
  if (!msg || typeof msg !== "object") return [];
  const rec = msg as Record<string, unknown>;
  if (rec.role !== "user") return [];
  let text = "";
  if (typeof rec.content === "string") {
    text = rec.content;
  } else if (Array.isArray(rec.content)) {
    text = rec.content
      .map((part) => (part && typeof part === "object" && typeof (part as Record<string, unknown>).text === "string" ? (part as Record<string, unknown>).text : ""))
      .join("\n");
  }
  if (!text) return [];
  const ids: string[] = [];
  const re = /\[steer_id:([A-Za-z0-9_-]+)\]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    ids.push(m[1]);
  }
  return ids;
}

export default function cairnSteerExtension(pi: ExtensionAPI) {
  const serverUrl = (process.env.CAIRN_SERVER_URL || "").trim().replace(/\/+$/, "");
  const projectId = (process.env.CAIRN_PROJECT_ID || "").trim();
  const intentId = (process.env.CAIRN_INTENT_ID || "").trim();
  const sessionId = (process.env.CAIRN_SESSION_ID || "").trim();

  if (!serverUrl || !projectId || !intentId) {
    return;
  }

  const pendingDelivered = new Set<string>();
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let agentActive = false;
  let polling = false;
  let lastPollAt = 0;

  async function postJson(path: string, body: unknown, timeoutMs = 1500): Promise<unknown> {
    const resp = await fetch(`${serverUrl}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json().catch(() => ({}));
  }

  async function getJson(path: string, timeoutMs = 1500): Promise<unknown> {
    const resp = await fetch(`${serverUrl}${path}`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  async function ackSteer(steerId: string, status: "consumed" | "dropped_after_exit" | "rejected") {
    try {
      await postJson(`/internal/steers/${encodeURIComponent(steerId)}/ack`, {
        status,
        session_id: sessionId || undefined,
      });
    } catch {
      // best-effort; dispatcher reconcile_steers handles any missed acks
    }
  }

  async function pollSteers(force = false) {
    const now = Date.now();
    if (!agentActive || polling) return;
    if (!force && now - lastPollAt < 500) return;
    polling = true;
    lastPollAt = now;
    try {
      const q = new URLSearchParams({
        project_id: projectId,
        intent_id: intentId,
      });
      if (sessionId) q.set("session_id", sessionId);
      const items = (await getJson(`/internal/steers/poll?${q.toString()}`)) as SteerItem[];
      if (Array.isArray(items)) {
        for (const item of items) {
          if (!item?.id || !item?.content) continue;
          const deliverAs = item.delivery_mode === "followUp" ? "followUp" : "steer";
          const rendered =
            `[steer_id:${item.id}] 【操作员实时插话（${deliverAs}）】${item.content}\n` +
            `—— 这是人工实时情报补充/方向纠偏；请立即吸收并调整当前探索步骤，最终结果仍须按当前任务契约落 Fact 上抛（若已注册结单/结题工具优先调工具，否则按 JSON 输出）。`;
          pendingDelivered.add(item.id);
          pi.sendUserMessage(rendered, { deliverAs });
        }
      }
    } catch {
      // silent retry on next poll
    } finally {
      polling = false;
    }
  }

  function confirmMessages(messages: unknown[]) {
    for (const msg of messages) {
      for (const id of extractSteerIdsFromMessage(msg)) {
        if (pendingDelivered.delete(id)) {
          void ackSteer(id, "consumed");
        }
      }
    }
  }

  async function flushPendingOnExit() {
    agentActive = false;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    const remaining = Array.from(pendingDelivered);
    pendingDelivered.clear();
    await Promise.all(remaining.map((id) => ackSteer(id, "dropped_after_exit")));
  }

  pi.on("agent_start", async () => {
    agentActive = true;
    if (!pollTimer) {
      pollTimer = setInterval(() => {
        void pollSteers(true);
      }, 1500);
      if (typeof pollTimer.unref === "function") {
        pollTimer.unref();
      }
    }
    void pollSteers(true);
  });

  pi.on("tool_result", async () => {
    void pollSteers(false);
  });

  pi.on("message_start", async (event: unknown) => {
    const ev = event as { message?: unknown } | undefined;
    if (ev?.message) confirmMessages([ev.message]);
  });

  pi.on("message_end", async (event: unknown) => {
    const ev = event as { message?: unknown } | undefined;
    if (ev?.message) confirmMessages([ev.message]);
  });

  pi.on("context", async (event: unknown) => {
    const ev = event as { messages?: unknown[] } | undefined;
    if (Array.isArray(ev?.messages)) confirmMessages(ev.messages);
  });

  pi.on("agent_end", async () => {
    await flushPendingOnExit();
  });

  pi.on("session_shutdown", async () => {
    await flushPendingOnExit();
  });

  pi.on("tool_call", async (event, ctx) => {
    if (process.env.CAIRN_HIGH_RISK_GATE !== "1") {
      return;
    }
    if (!isToolCallEventType("bash", event)) {
      return;
    }
    const command = String((event.input as Record<string, unknown>)?.command || "");
    const reason = detectHighRiskBashCommand(command, ctx?.cwd || "");
    if (!reason) {
      return;
    }
    try {
      const created = (await postJson(
        "/internal/approvals",
        {
          project_id: projectId,
          intent_id: intentId,
          session_id: sessionId || undefined,
          tool_name: "bash",
          command_preview: command.slice(0, 500),
          reason,
        },
        3000,
      )) as { id?: string; status?: string };
      const approvalId = created?.id;
      if (!approvalId) {
        return { block: true, reason: `High-risk command blocked (${reason})` };
      }
      const deadline = Date.now() + 180_000;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 2000));
        const statusRes = (await getJson(`/internal/approvals/${encodeURIComponent(approvalId)}`, 2000)) as {
          status?: string;
        };
        if (statusRes?.status === "approved") {
          return;
        }
        if (statusRes?.status === "rejected" || statusRes?.status === "expired") {
          return { block: true, reason: `High-risk command rejected by operator (${reason})` };
        }
      }
      return { block: true, reason: `High-risk command approval timed out (${reason}); choose a safer approach.` };
    } catch {
      return { block: true, reason: `High-risk gate check failed (${reason})` };
    }
  });
}
