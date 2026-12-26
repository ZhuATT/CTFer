import test from "node:test";
import assert from "node:assert/strict";
import { registerGraphTools } from "./cairn-graph.ts";

function makeFakePi() {
  const tools = new Map<string, any>();
  return {
    tools,
    registerTool(def: any) {
      tools.set(def.name, def);
    },
  };
}

test("cairn-graph explore: conclude_intent handles raw quotes and newlines", async () => {
  const pi = makeFakePi();
  let capturedBody: any = null;
  const fakeFetch: typeof fetch = (async (_url: any, init: any) => {
    capturedBody = JSON.parse(init.body);
    return new Response(JSON.stringify({ fact: { id: "f009" } }), { status: 200 });
  }) as any;

  registerGraphTools(pi as any, {
    serverUrl: "http://127.0.0.1:8080",
    projectId: "proj-1",
    intentId: "i003",
    workerName: "pi-exec",
    role: "explore",
    fetchFn: fakeFetch,
  });

  assert.equal(pi.tools.size, 1);
  const tool = pi.tools.get("conclude_intent");
  const desc = "Found \"admin\" user\nflag{test_123}\nDone";
  const res = await tool.execute("tc1", { description: desc });
  assert.equal(res.isError, undefined);
  assert.equal(capturedBody.description, desc);
  assert.ok(res.content[0].text.includes("f009"));
});

test("cairn-graph reason: create_intent surfaces 422 on h005 and complete_project works", async () => {
  const pi = makeFakePi();
  const fakeFetch: typeof fetch = (async (url: any, init: any) => {
    const body = JSON.parse(init.body);
    if (String(url).endsWith("/intents")) {
      if (body.from.includes("h005")) {
        return new Response("Invalid from fact_id: h005", { status: 422 });
      }
      return new Response(JSON.stringify({ id: "i004" }), { status: 200 });
    }
    if (String(url).endsWith("/complete")) {
      return new Response(JSON.stringify({ status: "completed" }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as any;

  registerGraphTools(pi as any, {
    serverUrl: "http://127.0.0.1:8080",
    projectId: "proj-1",
    intentId: "",
    workerName: "pi-reason",
    role: "reason",
    fetchFn: fakeFetch,
  });

  assert.equal(pi.tools.size, 5);
  const createTool = pi.tools.get("create_intent");
  const errRes = await createTool.execute("tc2", { from: ["h005"], description: "try" });
  assert.equal(errRes.isError, true);
  assert.ok(errRes.content[0].text.includes("422"));

  const okRes = await createTool.execute("tc3", { from: ["origin"], description: "decrypt", tier: "strong" });
  assert.equal(okRes.isError, undefined);
  assert.ok(okRes.content[0].text.includes("i004"));
  assert.ok(pi.tools.has("block_infra"));
  assert.ok(pi.tools.has("hold_and_wait"));
});


test("cairn-graph reason: enforces maxIntents and sends cancelled_by", async () => {
  const pi = makeFakePi();
  let cancelBody: any = null;
  const fakeFetch: typeof fetch = (async (url: any, init: any) => {
    const body = JSON.parse(init.body);
    if (String(url).endsWith("/intents")) {
      return new Response(JSON.stringify({ id: "i010" }), { status: 200 });
    }
    if (String(url).endsWith("/cancel")) {
      cancelBody = body;
      return new Response(JSON.stringify({ id: "i001" }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as any;

  registerGraphTools(pi as any, {
    serverUrl: "http://127.0.0.1:8080",
    projectId: "proj-1",
    intentId: "",
    workerName: "pi-reason-strong",
    role: "reason",
    maxIntents: 1,
    fetchFn: fakeFetch,
  });

  const createTool = pi.tools.get("create_intent");
  const r1 = await createTool.execute("t1", { from: ["origin"], description: "one" });
  assert.equal(r1.isError, undefined);
  const r2 = await createTool.execute("t2", { from: ["origin"], description: "two" });
  assert.equal(r2.isError, true);
  assert.ok(r2.content[0].text.includes("max_intents (1) reached"));

  const cancelTool = pi.tools.get("cancel_intent");
  const rc = await cancelTool.execute("t3", { intent_id: "i001", reason: "dead" });
  assert.equal(rc.isError, undefined);
  assert.equal(cancelBody.cancelled_by, "pi-reason-strong");
});

test("cairn-graph bootstrap: registers conclude_bootstrap and complete_project (conclude then complete)", async () => {
  const pi = makeFakePi();
  const calls: Array<{ url: string; body: any }> = [];
  const fakeFetch: typeof fetch = (async (url: any, init: any) => {
    const u = String(url);
    const body = JSON.parse(init.body);
    calls.push({ url: u, body });
    if (u.endsWith("/intents/i000/conclude")) {
      return new Response(JSON.stringify({ fact: { id: "f001" } }), { status: 200 });
    }
    if (u.endsWith("/complete")) {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as any;

  registerGraphTools(pi as any, {
    serverUrl: "http://127.0.0.1:8080",
    projectId: "proj-boot",
    intentId: "i000",
    workerName: "pi-boot",
    role: "bootstrap",
    fetchFn: fakeFetch,
  });

  assert.equal(pi.tools.size, 2);
  assert.ok(pi.tools.has("conclude_bootstrap"));
  assert.ok(pi.tools.has("complete_project"));

  const concludeTool = pi.tools.get("conclude_bootstrap");
  const r1 = await concludeTool.execute("tb1", { description: "f001 facts" });
  assert.equal(r1.isError, undefined);
  assert.ok(r1.content[0].text.includes("f001"));
  assert.equal(calls[0].url, "http://127.0.0.1:8080/projects/proj-boot/intents/i000/conclude");
  assert.equal(calls[0].body.description, "f001 facts");

  const completeTool = pi.tools.get("complete_project");
  const r2 = await completeTool.execute("tb2", {
    fact_description: "chain verified",
    complete_description: "flag{real}",
  });
  assert.equal(r2.isError, undefined);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].url, "http://127.0.0.1:8080/projects/proj-boot/complete");
  assert.deepEqual(calls[1].body.from, ["f001"]);
  assert.equal(calls[1].body.description, "flag{real}");
});

test("cairn-graph bootstrap: complete_project reuses concludedFactId on retry after 422", async () => {
  const pi = makeFakePi();
  const calls: Array<{ url: string; body: any }> = [];
  let completeAttempt = 0;
  const fakeFetch: typeof fetch = (async (url: any, init: any) => {
    const u = String(url);
    const body = JSON.parse(init.body);
    calls.push({ url: u, body });
    if (u.endsWith("/intents/i000/conclude")) {
      return new Response(JSON.stringify({ fact: { id: "f001" } }), { status: 200 });
    }
    if (u.endsWith("/complete")) {
      completeAttempt += 1;
      if (completeAttempt === 1) {
        return new Response("Flag not verified", { status: 422 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as any;

  registerGraphTools(pi as any, {
    serverUrl: "http://127.0.0.1:8080",
    projectId: "proj-boot",
    intentId: "i000",
    workerName: "pi-boot",
    role: "bootstrap",
    fetchFn: fakeFetch,
  });

  const completeTool = pi.tools.get("complete_project");
  const r1 = await completeTool.execute("tb-fail", {
    fact_description: "chain verified",
    complete_description: "bad flag",
  });
  assert.equal(r1.isError, true);
  assert.ok(r1.content[0].text.includes("422"));

  const r2 = await completeTool.execute("tb-retry", {
    fact_description: "chain verified",
    complete_description: "flag{real}",
  });
  assert.equal(r2.isError, undefined);
  assert.deepEqual(
    calls.map((c) => c.url),
    [
      "http://127.0.0.1:8080/projects/proj-boot/intents/i000/conclude",
      "http://127.0.0.1:8080/projects/proj-boot/complete",
      "http://127.0.0.1:8080/projects/proj-boot/complete",
    ],
  );
  assert.deepEqual(calls[2].body.from, ["f001"]);
});

test("cairn-graph bootstrap: complete_project falls back to GET project intent.to on 409", async () => {
  const pi = makeFakePi();
  const calls: Array<{ method: string; url: string }> = [];
  const fakeFetch: typeof fetch = (async (url: any, init?: any) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    calls.push({ method, url: u });
    if (u.endsWith("/intents/i000/conclude")) {
      return new Response("Intent already concluded", { status: 409 });
    }
    if (u.endsWith("/projects/proj-boot") && method === "GET") {
      return new Response(
        JSON.stringify({
          id: "proj-boot",
          intents: [{ id: "i000", to: "f001", concluded_at: "2026-12-18T00:00:00Z" }],
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/complete")) {
      const body = JSON.parse(init.body);
      assert.deepEqual(body.from, ["f001"]);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as any;

  registerGraphTools(pi as any, {
    serverUrl: "http://127.0.0.1:8080",
    projectId: "proj-boot",
    intentId: "i000",
    workerName: "pi-boot",
    role: "bootstrap",
    fetchFn: fakeFetch,
  });

  const completeTool = pi.tools.get("complete_project");
  const r = await completeTool.execute("tb-409", {
    fact_description: "chain verified",
    complete_description: "flag{real}",
  });
  assert.equal(r.isError, undefined);
  assert.deepEqual(
    calls.map((c) => `${c.method} ${c.url}`),
    [
      "POST http://127.0.0.1:8080/projects/proj-boot/intents/i000/conclude",
      "GET http://127.0.0.1:8080/projects/proj-boot",
      "POST http://127.0.0.1:8080/projects/proj-boot/complete",
    ],
  );
});
