import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import cairnSteerExtension, { detectHighRiskBashCommand } from "./cairn-steer.ts";

function createMockPi() {
  const handlers: Record<string, Array<(ev: unknown, ctx: unknown) => Promise<unknown>>> = {};
  const sent: Array<{ content: string; options: unknown }> = [];
  const api = {
    on(name: string, fn: (ev: unknown, ctx: unknown) => Promise<unknown>) {
      handlers[name] = handlers[name] || [];
      handlers[name].push(fn);
    },
    sendUserMessage(content: string, options: unknown) {
      sent.push({ content, options });
    },
  };
  return { api, handlers, sent };
}

test("cairn-steer delivers steer/followUp and confirms consumption", async () => {
  const acks: Array<{ id: string; body: Record<string, unknown> }> = [];
  let pollCount = 0;
  const server = http.createServer((req, res) => {
    const url = req.url || "";
    if (req.method === "GET" && url.startsWith("/internal/steers/poll")) {
      pollCount += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      if (pollCount === 1) {
        res.end(
          JSON.stringify([
            { id: "s1", content: "try /admin", delivery_mode: "steer" },
            { id: "s2", content: "check cookie", delivery_mode: "followUp" },
          ]),
        );
      } else {
        res.end("[]");
      }
      return;
    }
    if (req.method === "POST" && url.includes("/ack")) {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const id = url.split("/")[3];
        acks.push({ id, body: JSON.parse(raw) });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id, status: "ok" }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  process.env.CAIRN_SERVER_URL = `http://127.0.0.1:${addr.port}`;
  process.env.CAIRN_PROJECT_ID = "proj_001";
  process.env.CAIRN_INTENT_ID = "i001";
  process.env.CAIRN_SESSION_ID = "sess_abc";
  process.env.CAIRN_HIGH_RISK_GATE = "0";

  try {
    const { api, handlers, sent } = createMockPi();
    cairnSteerExtension(api as never);

    await handlers.agent_start[0]({}, {});
    await new Promise((r) => setTimeout(r, 50));

    assert.equal(sent.length, 2);
    assert.ok(sent[0].content.includes("[steer_id:s1]"));
    assert.deepEqual(sent[0].options, { deliverAs: "steer" });
    assert.ok(sent[1].content.includes("[steer_id:s2]"));
    assert.deepEqual(sent[1].options, { deliverAs: "followUp" });

    // Confirm s1 via message_start
    await handlers.message_start[0]({ message: { role: "user", content: sent[0].content } }, {});
    // Exit flushes s2 as dropped_after_exit
    await handlers.agent_end[0]({}, {});
    await new Promise((r) => setTimeout(r, 50));

    const ackS1 = acks.find((a) => a.id === "s1");
    const ackS2 = acks.find((a) => a.id === "s2");
    assert.equal(ackS1?.body.status, "consumed");
    assert.equal(ackS2?.body.status, "dropped_after_exit");
  } finally {
    server.close();
  }
});

test("high-risk gate: OFF passes everything, ON blocks rejected destructive command", async () => {
  assert.ok(detectHighRiskBashCommand("rm -rf /etc", "/tmp/work"));
  assert.equal(detectHighRiskBashCommand("ls -la", "/tmp/work"), null);

  let approvalStatus = "rejected";
  const server = http.createServer((req, res) => {
    const url = req.url || "";
    if (req.method === "POST" && url === "/internal/approvals") {
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "appr_1", status: "pending" }));
      return;
    }
    if (req.method === "GET" && url === "/internal/approvals/appr_1") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "appr_1", status: approvalStatus }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end("[]");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  process.env.CAIRN_SERVER_URL = `http://127.0.0.1:${addr.port}`;
  process.env.CAIRN_PROJECT_ID = "proj_001";
  process.env.CAIRN_INTENT_ID = "i001";

  try {
    // 1. Default OFF: passes even rm -rf /
    process.env.CAIRN_HIGH_RISK_GATE = "0";
    const m1 = createMockPi();
    cairnSteerExtension(m1.api as never);
    const resOff = (await m1.handlers.tool_call[0](
      { type: "tool_call", toolName: "bash", toolCallId: "t1", input: { command: "rm -rf /" } },
      { cwd: "/tmp/work" },
    )) as { block: boolean };
    assert.equal(resOff, undefined);

    // 2. ON + rejected -> blocks
    process.env.CAIRN_HIGH_RISK_GATE = "1";
    const m2 = createMockPi();
    cairnSteerExtension(m2.api as never);
    const resRejected = (await m2.handlers.tool_call[0](
      { type: "tool_call", toolName: "bash", toolCallId: "t2", input: { command: "rm -rf /etc" } },
      { cwd: "/tmp/work" },
    )) as { block: boolean };
    assert.equal(resRejected.block, true);

    // 3. ON + approved -> allows
    approvalStatus = "approved";
    const resApproved = (await m2.handlers.tool_call[0](
      { type: "tool_call", toolName: "bash", toolCallId: "t3", input: { command: "rm -rf /etc" } },
      { cwd: "/tmp/work" },
    )) as { block: boolean };
    assert.equal(resApproved, undefined);
  } finally {
    server.close();
  }
});
