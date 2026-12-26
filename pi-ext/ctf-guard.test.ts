import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import ctfGuard, { detectBareInteractiveCommand } from "./ctf-guard.ts";

type Handler = (event: any, ctx: any) => Promise<any>;

function createMockPi() {
  const handlers: Record<string, Handler[]> = {};
  const api = {
    on(eventName: string, fn: Handler) {
      handlers[eventName] = handlers[eventName] || [];
      handlers[eventName].push(fn);
    },
  };
  ctfGuard(api as any);
  return handlers;
}

async function run() {
  const handlers = createMockPi();
  assert.ok(handlers["tool_call"]?.length === 1, "tool_call handler registered");
  assert.ok(handlers["tool_result"]?.length === 1, "tool_result handler registered");

  const toolCallHandler = handlers["tool_call"][0];
  const toolResultHandler = handlers["tool_result"][0];

  // 1. Default (llm_only) prepends unset proxy + NO_PROXY=*
  delete process.env.CTF_PROXY_SCOPE;
  const bashEventDefault = {
    type: "tool_call",
    toolName: "bash",
    toolCallId: "tc-1",
    input: { command: "curl -s http://target:8080" },
  };
  await toolCallHandler(bashEventDefault, {});
  assert.ok(
    bashEventDefault.input.command.startsWith(
      "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy FTP_PROXY ftp_proxy; export NO_PROXY='*' no_proxy='*';\n",
    ),
    "default llm_only must strip proxy env vars",
  );

  // 2. Explicit CTF_PROXY_SCOPE=inherit skips proxy stripping
  process.env.CTF_PROXY_SCOPE = "inherit";
  const bashEventInherit = {
    type: "tool_call",
    toolName: "bash",
    toolCallId: "tc-2",
    input: { command: "curl -s http://target:8080" },
  };
  await toolCallHandler(bashEventInherit, {});
  assert.equal(
    bashEventInherit.input.command,
    "curl -s http://target:8080",
    "inherit mode must not prepend proxy unset",
  );
  delete process.env.CTF_PROXY_SCOPE;

  // 3. Large output (>6000 chars) writes full log and hoists detected flag
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-test-"));
  try {
    const bigText = "A".repeat(4000) + " flag{real_smoke_9f8a7b} " + "B".repeat(4000);
    const resultEvent = {
      type: "tool_result",
      toolName: "bash",
      toolCallId: "call-big-1",
      input: { command: "echo big" },
      content: [{ type: "text", text: bigText }],
      isError: false,
    };
    const res = await toolResultHandler(resultEvent, { cwd: tmpDir });
    assert.ok(res && Array.isArray(res.content), "must return modified content");
    const outText: string = res.content[0].text;
    assert.ok(outText.length <= 4200, `truncated text too long: ${outText.length}`);
    assert.ok(
      outText.startsWith("⚠️ [FLAG_DETECTED_IN_OUTPUT]: flag{real_smoke_9f8a7b}"),
      "flag banner must be hoisted to top",
    );
    const logPath = path.join(tmpDir, ".cairn-outputs", "call-big-1.log");
    assert.ok(fs.existsSync(logPath), "full log must be saved to .cairn-outputs");
    assert.equal(fs.readFileSync(logPath, "utf-8"), bigText, "full log content must match");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log("CTF_GUARD_TS_TESTS_OK");
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});

// A9 tests appended
async function runA9() {
  // 4. Scanner timeout <= 60s + CAIRN_TASK_DEADLINE_EPOCH, python3 not forced to 60s
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    delete process.env.CAIRN_TASK_DEADLINE_EPOCH;

    const ffufEv: any = { type: "tool_call", toolName: "bash", toolCallId: "a9-1", input: { command: "ffuf -u http://t/FUZZ", timeout: 180 } };
    await tc(ffufEv, {});
    assert.equal(ffufEv.input.timeout, 60, "scanner timeout must cap at 60s");

    const pyEv: any = { type: "tool_call", toolName: "bash", toolCallId: "a9-2", input: { command: "python3 exp.py", timeout: 120 } };
    await tc(pyEv, {});
    assert.equal(pyEv.input.timeout, 120, "python3 exp.py must not be forced to 60s");

    process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 45);
    const deadEv: any = { type: "tool_call", toolName: "bash", toolCallId: "a9-3", input: { command: "python3 exp.py", timeout: 120 } };
    await tc(deadEv, {});
    assert.ok(deadEv.input.timeout <= 31 && deadEv.input.timeout >= 10, `deadline cap expected <=30, got ${deadEv.input.timeout}`);
    delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
  }

  // 5. Pure sleep: 3 warn, 5 block
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tr = handlers["tool_result"][0];
    const sharedTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-shared-"));
    let warned = false;
    let blocked = false;
    for (let i = 1; i <= 5; i++) {
      const ev: any = { type: "tool_call", toolName: "bash", toolCallId: `slp-${i}`, input: { command: "sleep 5" } };
      const callRes = await tc(ev, { cwd: sharedTmp });
      if (callRes?.block) {
        assert.equal(i, 5, "sleep must block on 5th call");
        blocked = true;
        break;
      }
      const res = await tr({ type: "tool_result", toolName: "bash", toolCallId: `slp-${i}`, input: ev.input, content: [{ type: "text", text: "" }], isError: false }, { cwd: sharedTmp });
      if (i === 3 && res?.content?.[0]?.text?.includes("[LOOP_GUARD]")) warned = true;
    }
    assert.ok(warned, "sleep must warn at 3rd");
    assert.ok(blocked, "sleep must block at 5th");
  }

  // 6. Same-skeleton curl: progress resets, stagnant 3 warn / 5 block + 2nd block handoff
  {
    const sharedTmp6 = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-s6-"));
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tr = handlers["tool_result"][0];
    // Progressing blind SQLi: different output each time -> never blocks even after 6 calls
    for (let i = 1; i <= 6; i++) {
      const ev: any = { type: "tool_call", toolName: "bash", toolCallId: `prog-${i}`, input: { command: `curl -s "http://t/?id=${i}"` } };
      const cRes = await tc(ev, { cwd: sharedTmp6 });
      assert.ok(!cRes?.block, `progressing call ${i} must not block`);
      await tr({ type: "tool_result", toolName: "bash", toolCallId: `prog-${i}`, input: ev.input, content: [{ type: "text", text: "extracted=" + "x".repeat(i * 40) }], isError: false }, { cwd: sharedTmp6 });
    }

    // Stagnant curl: 3 warn, 5 block
    let warned3 = false;
    let blocked5 = false;
    for (let i = 1; i <= 5; i++) {
      const ev: any = { type: "tool_call", toolName: "bash", toolCallId: `stag-${i}`, input: { command: `curl -s "http://t/?p=${i}"` } };
      const cRes = await tc(ev, { cwd: sharedTmp6 });
      if (cRes?.block) {
        assert.equal(i, 5, "stagnant curl must block at 5th");
        blocked5 = true;
        break;
      }
      const rRes = await tr({ type: "tool_result", toolName: "bash", toolCallId: `stag-${i}`, input: ev.input, content: [{ type: "text", text: "404 Not Found" }], isError: false }, { cwd: sharedTmp6 });
      if (i === 3 && rRes?.content?.[0]?.text?.includes("[LOOP_GUARD]")) warned3 = true;
    }
    assert.ok(warned3, "stagnant curl must warn at 3rd");
    assert.ok(blocked5, "stagnant curl must block at 5th");

    // 2nd block in same session (via sleep x5) must include handoff instruction
    let secondBlockReason = "";
    for (let i = 1; i <= 5; i++) {
      const ev: any = { type: "tool_call", toolName: "bash", toolCallId: `slp2-${i}`, input: { command: "sleep 2" } };
      const cRes = await tc(ev, { cwd: sharedTmp6 });
      if (cRes?.block) {
        secondBlockReason = cRes.reason;
        break;
      }
      await tr({ type: "tool_result", toolName: "bash", toolCallId: `slp2-${i}`, input: ev.input, content: [{ type: "text", text: "" }], isError: false }, { cwd: sharedTmp6 });
    }
    assert.ok(secondBlockReason.includes("强制早停交权") && secondBlockReason.includes("reason"), "2nd block must inject handoff");
  }

  // 7. observed-flags.jsonl provenance: ignore self-echo & SOLVE_EVIDENCE.md, record real output
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tr = handlers["tool_result"][0];
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-a9-"));
    try {
      const echoEv: any = { type: "tool_call", toolName: "bash", toolCallId: "obs-1", input: { command: 'echo "flag{fake_1234}"' } };
      await tc(echoEv, { cwd: tmpDir });
      await tr({ type: "tool_result", toolName: "bash", toolCallId: "obs-1", input: echoEv.input, content: [{ type: "text", text: "flag{fake_1234}" }], isError: false }, { cwd: tmpDir });

      await tr({ type: "tool_result", toolName: "read", toolCallId: "obs-2", input: { path: "SOLVE_EVIDENCE.md" }, content: [{ type: "text", text: "flag{from_evidence_5678}" }], isError: false }, { cwd: tmpDir });

      const realEv: any = { type: "tool_call", toolName: "bash", toolCallId: "obs-3", input: { command: "curl -s http://target/flag" } };
      await tc(realEv, { cwd: tmpDir });
      await tr({ type: "tool_result", toolName: "bash", toolCallId: "obs-3", input: realEv.input, content: [{ type: "text", text: "flag{real_remote_9999}" }], isError: false }, { cwd: tmpDir });

      const ledgerPath = path.join(tmpDir, ".cairn-outputs", "observed-flags.jsonl");
      assert.ok(fs.existsSync(ledgerPath), "observed-flags.jsonl must exist");
      const content = fs.readFileSync(ledgerPath, "utf-8");
      assert.ok(!content.includes("flag{fake_1234}"), "self-echo must not be logged");
      assert.ok(!content.includes("flag{from_evidence_5678}"), "SOLVE_EVIDENCE.md must not be logged");
      assert.ok(content.includes("flag{real_remote_9999}"), "real remote flag must be logged");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  console.log("CTF_GUARD_A9_TESTS_OK");
}

runA9().catch((err) => {
  console.error(err);
  process.exit(1);
});

// P0-1 regression tests
async function runP0_1() {
  // 8. 6 consecutive edit exp.py + python3 exp.py with different edits / progressing outputs must NEVER block
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tr = handlers["tool_result"][0];
    for (let i = 1; i <= 6; i++) {
      const editEv: any = {
        type: "tool_call",
        toolName: "edit",
        toolCallId: `ed-${i}`,
        input: { path: "exp.py", oldText: `step_${i}`, newText: `step_${i}_fixed_with_long_payload_1234567890` },
      };
      const ec = await tc(editEv, { cwd: "/tmp" });
      assert.ok(!ec?.block, `edit ${i} must not block`);
      await tr({ type: "tool_result", toolName: "edit", toolCallId: `ed-${i}`, input: editEv.input, content: [{ type: "text", text: "Successfully replaced 1 block(s) in exp.py." }], isError: false }, { cwd: "/tmp" });

      const pyEv: any = { type: "tool_call", toolName: "bash", toolCallId: `py-${i}`, input: { command: "python3 exp.py" } };
      const pc = await tc(pyEv, { cwd: "/tmp" });
      assert.ok(!pc?.block, `python3 ${i} must not block`);
      await tr({ type: "tool_result", toolName: "bash", toolCallId: `py-${i}`, input: pyEv.input, content: [{ type: "text", text: `error at step ${i}: ` + "x".repeat(i * 40) }], isError: false }, { cwd: "/tmp" });
    }
  }

  // 9. True 5-round A-B-A-B stagnation: warns at round 3 (step 6), blocks at round 5 (step 10)
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tr = handlers["tool_result"][0];
    let warnedStep = 0;
    let blockedStep = 0;
    for (let step = 1; step <= 10; step++) {
      const isA = step % 2 === 1;
      const ev: any = {
        type: "tool_call",
        toolName: "bash",
        toolCallId: `ab-${step}`,
        input: { command: isA ? "curl -s http://t/a" : "curl -s http://t/b" },
      };
      const cRes = await tc(ev, {});
      if (cRes?.block) {
        blockedStep = step;
        break;
      }
      const rRes = await tr({
        type: "tool_result",
        toolName: "bash",
        toolCallId: `ab-${step}`,
        input: ev.input,
        content: [{ type: "text", text: isA ? "same_a" : "same_b" }],
        isError: false,
      }, { cwd: "/tmp" });
      if (rRes?.content?.[0]?.text?.includes("[LOOP_GUARD]")) {
        warnedStep = step;
      }
    }
    assert.equal(warnedStep, 6, `A-B-A-B must warn at step 6 (round 3), got ${warnedStep}`);
    assert.equal(blockedStep, 10, `A-B-A-B must block at step 10 (round 5), got ${blockedStep}`);
  }

  // 10. BUDGET_ALERT distinguishes bootstrap (no fake complete) vs explore
  {
    const tmp10 = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-s10-"));
    const handlers = createMockPi();
    const tr = handlers["tool_result"][0];
    process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 30);

    process.env.CAIRN_TASK_PHASE = "bootstrap";
    const bRes = await tr({ type: "tool_result", toolName: "bash", toolCallId: "bdg-1", input: { command: "ls" }, content: [{ type: "text", text: "ok" }], isError: false }, { cwd: tmp10 });
    const bTxt = bRes?.content?.[0]?.text || "";
    assert.ok(bTxt.includes("handoff") && bTxt.includes("bootstrap 阶段"), `unexpected bootstrap budget alert: ${bTxt}`);

    process.env.CAIRN_TASK_PHASE = "explore";
    const eRes = await tr({ type: "tool_result", toolName: "bash", toolCallId: "bdg-2", input: { command: "ls" }, content: [{ type: "text", text: "ok" }], isError: false }, { cwd: tmp10 });
    const eTxt = eRes?.content?.[0]?.text || "";
    assert.ok(eTxt.includes("准备收敛输出 JSON") && !eTxt.includes("严禁伪造 complete"), `unexpected explore budget alert: ${eTxt}`);

    process.env.CAIRN_TASK_PHASE = "reason_execute";
    const rRes = await tr({ type: "tool_result", toolName: "read", toolCallId: "bdg-3", input: { path: "a.txt" }, content: [{ type: "text", text: "ok" }], isError: false }, { cwd: tmp10 });
    const rTxt = rRes?.content?.[0]?.text || "";
    assert.ok(rTxt.includes("create_intent") && !rTxt.includes("conclude_intent"), `reason phase got wrong alert: ${rTxt}`);

    delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
    delete process.env.CAIRN_TASK_PHASE;
  }

  // 11. A13: proj_008 CSS/JS/decoy noise filtered, unknown decoy deduplicated, real flags pass
  {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-a13-"));
    const handlers = createMockPi();
    const tr = handlers["tool_result"][0];

    // CSS + xxxxxxx + welcome_2o_cs_2026 -> zero banner, zero observed-flags.jsonl
    const junkText = "brand{display:flex;align-items:center} ctfshow{xxxxxxxxxxxxxxx} flag{welcome_2o_cs_2026} if{a===b} font{width:100px}";
    const jRes = await tr(
      { type: "tool_result", toolName: "bash", toolCallId: "a13-1", input: { command: "curl http://t" }, content: [{ type: "text", text: junkText }], isError: false },
      { cwd: tmp },
    );
    assert.ok(!jRes?.content?.[0]?.text?.includes("[FLAG_DETECTED_IN_OUTPUT]"), "proj_008 junk must not trigger banner");
    assert.ok(!fs.existsSync(path.join(tmp, ".cairn-outputs", "observed-flags.jsonl")), "proj_008 junk must not write observed-flags.jsonl");

    // Repeated candidate 10 times -> only 1 banner + 1 ledger line
    let bannerCount = 0;
    for (let i = 0; i < 10; i++) {
      const r = await tr(
        { type: "tool_result", toolName: "bash", toolCallId: `a13-rep-${i}`, input: { command: "curl http://t" }, content: [{ type: "text", text: "ctfshow{473e6546-9f8a-7b12-1111}" }], isError: false },
        { cwd: tmp },
      );
      if (r?.content?.[0]?.text?.includes("[FLAG_DETECTED_IN_OUTPUT]")) bannerCount++;
    }
    assert.equal(bannerCount, 1, `expected 1 deduplicated banner, got ${bannerCount}`);

    // Colon flag passes
    const rColon = await tr(
      { type: "tool_result", toolName: "bash", toolCallId: "a13-colon", input: { command: "curl http://t" }, content: [{ type: "text", text: "flag{user:admin}" }], isError: false },
      { cwd: tmp },
    );
    assert.ok(rColon?.content?.[0]?.text?.includes("flag{user:admin}"), "flag{user:admin} must pass");

    // Protocol/struct key=value strings must NOT trigger false flag banner
    const rProto = await tr(
      { type: "tool_result", toolName: "bash", toolCallId: "p1-proto-noise", input: { command: "cat spec.txt" }, content: [{ type: "text", text: "type{0x02=utf8,0x03=u8} tags{0x11=max_speed,0x12=profile} custom{a=1,b=2}" }], isError: false },
      { cwd: tmp },
    );
    assert.ok(!rProto?.content?.[0]?.text?.includes("[FLAG_DETECTED_IN_OUTPUT]"), "struct/protocol key=value must not trigger flag banner");

    const rJsonNoise = await tr(
      { type: "tool_result", toolName: "bash", toolCallId: "v3-0c-json-noise", input: { command: "nc target 9999" }, content: [{ type: "text", text: "x00{\"ok\":false,\"reason\":\"BAD_PIN\"}" }], isError: false },
      { cwd: tmp },
    );
    assert.ok(!rJsonNoise?.content?.[0]?.text?.includes("[FLAG_DETECTED_IN_OUTPUT]"), "x00{...} JSON noise must not trigger flag banner");

    const lines = fs.readFileSync(path.join(tmp, ".cairn-outputs", "observed-flags.jsonl"), "utf-8").trim().split("\n");
    assert.equal(lines.length, 2, `expected 2 deduplicated ledger lines, got ${lines.length}`);
  }

  // V3-5: step 22 soft deadline & telemetry.jsonl bucketing
  {
    const tmp = fs.mkdtempSync("/tmp/ctf-guard-v3-5-");
    const handlers = createMockPi();
    const prevSteps = process.env.CAIRN_EXPLORE_SOFT_STEPS;
    const prevPhase = process.env.CAIRN_TASK_PHASE;
    process.env.CAIRN_EXPLORE_SOFT_STEPS = "25";
    process.env.CAIRN_TASK_PHASE = "explore";
    try {
      const tr = handlers["tool_result"][0];
      let lastRes: any = null;
      for (let i = 1; i <= 23; i++) {
        const cmd = i === 1 ? "curl -s http://target/api" : i === 2 ? "python3 exp.py" : i === 3 ? "ls -la /tmp/f3" : `python3 -c "print(${i})"`;
        lastRes = await tr(
          { type: "tool_result", toolName: "bash", toolCallId: `v3-5-${i}`, input: { command: cmd }, content: [{ type: "text", text: `out-${i}` }], isError: false },
          { cwd: tmp },
        );
      }
      assert.ok(lastRes?.content?.[0]?.text?.includes("[BUDGET_ALERT]"), "step 22 must inject [BUDGET_ALERT]");
      const telLines = fs.readFileSync(path.join(tmp, ".cairn-outputs", "telemetry.jsonl"), "utf-8").trim().split("\n").map((l) => JSON.parse(l));
      assert.equal(telLines[0].bucket, "target_touch");
      assert.equal(telLines[1].bucket, "analysis");
      assert.equal(telLines[2].bucket, "paperwork");
    } finally {
      if (prevSteps === undefined) delete process.env.CAIRN_EXPLORE_SOFT_STEPS; else process.env.CAIRN_EXPLORE_SOFT_STEPS = prevSteps;
      if (prevPhase === undefined) delete process.env.CAIRN_TASK_PHASE; else process.env.CAIRN_TASK_PHASE = prevPhase;
    }
  }


  // V3-6c: semantic weighted 50 steps, bootstrap no step alert & 1x 60s handoff, conclude_intent exempt, telemetry fields
  {
    const tmp = fs.mkdtempSync("/tmp/ctf-guard-v3-6c-");
    const prevSteps = process.env.CAIRN_EXPLORE_SOFT_STEPS;
    const prevPhase = process.env.CAIRN_TASK_PHASE;
    const prevIntent = process.env.CAIRN_INTENT_ID;
    const prevWorker = process.env.CAIRN_WORKER_NAME;
    const prevDeadline = process.env.CAIRN_TASK_DEADLINE_EPOCH;
    try {
      const handlersB = createMockPi();
      const trB = handlersB["tool_result"][0];
      process.env.CAIRN_TASK_PHASE = "bootstrap";
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 200);
      for (let i = 1; i <= 30; i++) {
        const r = await trB(
          { type: "tool_result", toolName: "bash", toolCallId: `b30-${i}`, input: { command: `python3 -c "print(${i})"` }, content: [{ type: "text", text: `b-${i}` }], isError: false },
          { cwd: tmp },
        );
        assert.ok(!r?.content?.[0]?.text?.includes("[BUDGET_ALERT]"), `bootstrap step ${i} must not trigger step alert`);
      }
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 50);
      const rB1 = await trB(
        { type: "tool_result", toolName: "bash", toolCallId: "b-60-1", input: { command: "curl -s http://t" }, content: [{ type: "text", text: "ok1" }], isError: false },
        { cwd: tmp },
      );
      assert.ok(rB1?.content?.[0]?.text?.includes("handoff"), "bootstrap <=60s must inject handoff alert once");
      const rB2 = await trB(
        { type: "tool_result", toolName: "bash", toolCallId: "b-60-2", input: { command: "curl -s http://t/2" }, content: [{ type: "text", text: "ok2" }], isError: false },
        { cwd: tmp },
      );
      assert.ok(!rB2?.content?.[0]?.text?.includes("[BUDGET_ALERT]"), "bootstrap <=60s must not spam alert");

      const handlersE = createMockPi();
      const trE = handlersE["tool_result"][0];
      process.env.CAIRN_TASK_PHASE = "explore";
      process.env.CAIRN_EXPLORE_SOFT_STEPS = "50";
      process.env.CAIRN_INTENT_ID = "i007";
      process.env.CAIRN_WORKER_NAME = "pi-exec-strong";
      delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
      for (let i = 1; i <= 20; i++) {
        const r1 = await trE(
          { type: "tool_result", toolName: "read", toolCallId: `e-r-${i}`, input: { path: `f${i}.txt` }, content: [{ type: "text", text: `r-${i}` }], isError: false },
          { cwd: tmp },
        );
        assert.ok(!r1?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
        const r2 = await trE(
          { type: "tool_result", toolName: "bash", toolCallId: `e-a-${i}`, input: { command: `awk "{print \}" f${i}.txt` }, content: [{ type: "text", text: `a-${i}` }], isError: false },
          { cwd: tmp },
        );
        assert.ok(!r2?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      }
      for (let i = 1; i <= 20; i++) {
        const r3 = await trE(
          { type: "tool_result", toolName: "bash", toolCallId: `e-c-${i}`, input: { command: `curl -s http://target/${i}` }, content: [{ type: "text", text: `c-${i}` }], isError: false },
          { cwd: tmp },
        );
        assert.ok(!r3?.content?.[0]?.text?.includes("[BUDGET_ALERT]"), `40 read/awk + ${i} curl must stay below 47`);
      }
      let warnCount = 0;
      for (let i = 21; i <= 29; i++) {
        const r4 = await trE(
          { type: "tool_result", toolName: "bash", toolCallId: `e-c-${i}`, input: { command: `curl -s http://target/${i}` }, content: [{ type: "text", text: `c-${i}` }], isError: false },
          { cwd: tmp },
        );
        if (r4?.content?.[0]?.text?.includes("[BUDGET_ALERT]")) warnCount++;
      }
      assert.equal(warnCount, 1, "step:warn must fire exactly once at 47 weighted steps");

      const rConclude = await trE(
        { type: "tool_result", toolName: "conclude_intent", toolCallId: "e-conclude", input: { description: "done" }, content: [{ type: "text", text: "ok" }], isError: false },
        { cwd: tmp },
      );
      assert.equal(rConclude, undefined, "conclude_intent must be exempt from ctf-guard");

      const telLines = fs.readFileSync(path.join(tmp, ".cairn-outputs", "telemetry.jsonl"), "utf-8").trim().split("\n").map((l) => JSON.parse(l));
      const exploreRec = telLines.find((r) => r.intent_id === "i007");
      assert.ok(exploreRec, "telemetry must include intent_id");
      assert.equal(exploreRec.phase, "explore");
      assert.equal(exploreRec.worker, "pi-exec-strong");
      assert.ok(exploreRec.weight === 0.5 || exploreRec.weight === 1);
    } finally {
      if (prevSteps === undefined) delete process.env.CAIRN_EXPLORE_SOFT_STEPS; else process.env.CAIRN_EXPLORE_SOFT_STEPS = prevSteps;
      if (prevPhase === undefined) delete process.env.CAIRN_TASK_PHASE; else process.env.CAIRN_TASK_PHASE = prevPhase;
      if (prevIntent === undefined) delete process.env.CAIRN_INTENT_ID; else process.env.CAIRN_INTENT_ID = prevIntent;
      if (prevWorker === undefined) delete process.env.CAIRN_WORKER_NAME; else process.env.CAIRN_WORKER_NAME = prevWorker;
      if (prevDeadline === undefined) delete process.env.CAIRN_TASK_DEADLINE_EPOCH; else process.env.CAIRN_TASK_DEADLINE_EPOCH = prevDeadline;
    }
  }


  // V3-7a + V3-7b: dual-layer path guard & reason 8-read limit + hot-unload
  {
    const rootDir = fs.mkdtempSync("/tmp/ctf-guard-v3-7-root-");
    const wd = path.join(rootDir, "proj_curr");
    const sibling = path.join(rootDir, "proj_other");
    fs.mkdirSync(path.join(wd, ".cairn-pi-sessions"), { recursive: true });
    fs.mkdirSync(sibling, { recursive: true });
    fs.writeFileSync(path.join(wd, "target.txt"), "hello", "utf-8");
    fs.writeFileSync(path.join(sibling, "secret.txt"), "sibling-secret", "utf-8");
    fs.writeFileSync(path.join(wd, ".cairn-pi-sessions", "s1.jsonl"), "{}", "utf-8");
    fs.symlinkSync(path.join(sibling, "secret.txt"), path.join(wd, "escape_link.txt"));

    const prevRole = process.env.CAIRN_TASK_ROLE;
    const prevPhase = process.env.CAIRN_TASK_PHASE;
    const prevWd = process.env.CAIRN_WORKDIR;
    const prevRoots = process.env.CAIRN_ISOLATE_ROOTS;
    const prevMaxReads = process.env.CAIRN_REASON_MAX_READS;
    try {
      process.env.CAIRN_TASK_ROLE = "reason";
      process.env.CAIRN_TASK_PHASE = "reason_execute";
      process.env.CAIRN_WORKDIR = wd;
      process.env.CAIRN_REASON_MAX_READS = "8";
      delete process.env.CAIRN_ISOLATE_ROOTS;

      let activeTools = ["read", "grep", "find", "ls", "bash", "write", "edit", "create_intent", "cancel_intent", "complete_project"];
      const mod = await import("./ctf-guard.ts");
      const hMap: Record<string, Function[]> = {};
      const mockPi: any = {
        on(ev: string, fn: Function) {
          (hMap[ev] ??= []).push(fn);
        },
        getActiveTools: () => activeTools,
        setActiveTools: (next: string[]) => { activeTools = next; },
      };
      mod.default(mockPi);
      const tc = hMap["tool_call"][0];
      const tr = hMap["tool_result"][0];

      const bParent = await tc({ toolName: "read", input: { path: "../proj_other/secret.txt" } }, { cwd: wd });
      assert.ok(bParent?.block && bParent.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block sibling/parent");
      const bSym = await tc({ toolName: "read", input: { path: "escape_link.txt" } }, { cwd: wd });
      assert.ok(bSym?.block && bSym.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block symlink escape");
      const bSess = await tc({ toolName: "read", input: { path: ".cairn-pi-sessions/s1.jsonl" } }, { cwd: wd });
      assert.ok(bSess?.block && bSess.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block .cairn-pi-sessions");
      const bOutDir = await tc({ toolName: "ls", input: { path: ".cairn-outputs" } }, { cwd: wd });
      assert.ok(bOutDir?.block && bOutDir.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block .cairn-outputs dir scan");
      const bCallLog = await tc({ toolName: "read", input: { path: ".cairn-outputs/call_123.log" } }, { cwd: wd });
      assert.ok(bCallLog?.block && bCallLog.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block .cairn-outputs/call_*.log");
      const bBash = await tc({ toolName: "bash", input: { command: "id" } }, { cwd: wd });
      assert.ok(bBash?.block && bBash.reason.includes("[ROLE_GUARD_BLOCK]"), "reason must block bash (backup worker guard)");
      const bWrite = await tc({ toolName: "write", input: { path: "x.txt", content: "1" } }, { cwd: wd });
      assert.ok(bWrite?.block && bWrite.reason.includes("[ROLE_GUARD_BLOCK]"), "reason must block write (backup worker guard)");
      const bEdit = await tc({ toolName: "edit", input: { path: "target.txt", oldText: "h", newText: "H" } }, { cwd: wd });
      assert.ok(bEdit?.block && bEdit.reason.includes("[ROLE_GUARD_BLOCK]"), "reason must block edit (backup worker guard)");
      // graph-full.yaml is whitelisted (counts as 1st read on tc), last-trace.md & handoff-*.md tested on isolated wlTc
      const okGraph = await tc({ toolName: "read", input: { path: ".cairn-outputs/graph-full.yaml" } }, { cwd: wd });
      assert.equal(okGraph, undefined, "reason must allow .cairn-outputs/graph-full.yaml");
      await tr({ type: "tool_result", toolName: "read", toolCallId: "r-1", input: { path: ".cairn-outputs/graph-full.yaml" }, content: [{ type: "text", text: "ok" }], isError: false }, { cwd: wd });
      const wlHMap: Record<string, Function[]> = {};
      mod.default({ on(ev: string, fn: Function) { (wlHMap[ev] ??= []).push(fn); }, getActiveTools: () => activeTools, setActiveTools: () => {} } as any);
      const wlTc = wlHMap["tool_call"][0];
      const okTrace = await wlTc({ toolName: "read", input: { path: ".cairn-outputs/last-trace.md" } }, { cwd: wd });
      assert.equal(okTrace, undefined, "reason must allow .cairn-outputs/last-trace.md");
      const okHandoff = await wlTc({ toolName: "read", input: { path: ".cairn-outputs/handoff-i005.md" } }, { cwd: wd });
      assert.equal(okHandoff, undefined, "reason must allow .cairn-outputs/handoff-i005.md");
      const bTel = await wlTc({ toolName: "read", input: { path: ".cairn-outputs/telemetry.jsonl" } }, { cwd: wd });
      assert.ok(bTel?.block && bTel.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block telemetry.jsonl");
      const bFlags = await wlTc({ toolName: "read", input: { path: ".cairn-outputs/observed-flags.jsonl" } }, { cwd: wd });
      assert.ok(bFlags?.block && bFlags.reason.includes("[PATH_GUARD_BLOCK]"), "reason must block observed-flags.jsonl");

      for (let i = 2; i <= 8; i++) {
        const cRes = await tc({ toolName: "read", input: { path: `target-${i}.txt` } }, { cwd: wd });
        assert.equal(cRes, undefined, `valid read #${i} must pass`);
        const rRes = await tr({ type: "tool_result", toolName: "read", toolCallId: `r-${i}`, input: { path: `target-${i}.txt` }, content: [{ type: "text", text: `hello-${i}` }], isError: false }, { cwd: wd });
        if (i === 7) {
          assert.ok(rRes?.content?.[0]?.text?.includes("7/8"), "7th read must warn");
        }
        if (i === 8) {
          assert.ok(rRes?.content?.[0]?.text?.includes("8/8"), "8th read must warn limit");
        }
      }
      assert.deepEqual(activeTools, ["create_intent", "cancel_intent", "complete_project"], "8th read must hot-unload file tools");
      const b9 = await tc({ toolName: "grep", input: { path: "." } }, { cwd: wd });
      assert.ok(b9?.block && b9.reason.includes("[REASON_READ_LIMIT]"), "9th read must be blocked by tool_call");

      const hExp: Record<string, Function[]> = {};
      mod.default({ on(ev: string, fn: Function) { (hExp[ev] ??= []).push(fn); } } as any);
      const tcExp = hExp["tool_call"][0];
      process.env.CAIRN_TASK_ROLE = "explore";
      process.env.CAIRN_ISOLATE_ROOTS = rootDir;
      const bExpSib = await tcExp({ toolName: "read", input: { path: path.join(sibling, "secret.txt") } }, { cwd: wd });
      assert.ok(bExpSib?.block && bExpSib.reason.includes("[PATH_GUARD_BLOCK]"), "explore must block sibling under isolate root");
      const okTmp = await tcExp({ toolName: "read", input: { path: "/tmp/some_file.txt" } }, { cwd: wd });
      assert.equal(okTmp, undefined, "explore must allow /tmp");
      const okKnowledge = await tcExp({ toolName: "read", input: { path: "/home/user/knowledges/notes.md" } }, { cwd: wd });
      assert.equal(okKnowledge, undefined, "explore must allow /home/user/knowledges");
    } finally {
      if (prevRole === undefined) delete process.env.CAIRN_TASK_ROLE; else process.env.CAIRN_TASK_ROLE = prevRole;
      if (prevPhase === undefined) delete process.env.CAIRN_TASK_PHASE; else process.env.CAIRN_TASK_PHASE = prevPhase;
      if (prevWd === undefined) delete process.env.CAIRN_WORKDIR; else process.env.CAIRN_WORKDIR = prevWd;
      if (prevRoots === undefined) delete process.env.CAIRN_ISOLATE_ROOTS; else process.env.CAIRN_ISOLATE_ROOTS = prevRoots;
      if (prevMaxReads === undefined) delete process.env.CAIRN_REASON_MAX_READS; else process.env.CAIRN_REASON_MAX_READS = prevMaxReads;
    }
  }

  // C8-11: Bare interactive command guard (rizin/r2, gdb, qemu-system-*)
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tmpC8 = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-c8-11-"));

    const b1 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-1", input: { command: "rizin ./chall" } }, { cwd: tmpC8 });
    assert.ok(b1?.block && b1.reason.includes("rz-batch"), "bare rizin must be blocked with rz-batch hint");

    const b1q = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-1q", input: { command: "rizin -q ./chall" } }, { cwd: tmpC8 });
    assert.ok(b1q?.block && b1q.reason.includes("rz-batch"), "rizin -q without -c must be blocked");

    const b2 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-2", input: { command: "gdb ./chall" } }, { cwd: tmpC8 });
    assert.ok(b2?.block && b2.reason.includes("gdb-batch"), "bare gdb must be blocked with gdb-batch hint");

    const b2ex = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-2ex", input: { command: "gdb -ex 'r' ./chall" } }, { cwd: tmpC8 });
    assert.ok(b2ex?.block && b2ex.reason.includes("gdb-batch"), "gdb -ex without -batch must be blocked");

    const b3 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-3", input: { command: "qemu-system-x86_64 -kernel bzImage" } }, { cwd: tmpC8 });
    assert.ok(b3?.block && b3.reason.includes("ctf-tmux"), "bare qemu-system-* must be blocked with ctf-tmux hint");

    const ok1 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-4", input: { command: "rz-batch ./chall 'aaa; afl'" } }, { cwd: tmpC8 });
    assert.equal(ok1, undefined, "rz-batch must pass");

    const ok2 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-5", input: { command: "rizin -q -e scr.color=0 -c 'afl' ./chall" } }, { cwd: tmpC8 });
    assert.equal(ok2, undefined, "rizin -q -c must pass");

    const ok3 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-6", input: { command: "gdb -batch -ex 'info functions' ./chall" } }, { cwd: tmpC8 });
    assert.equal(ok3, undefined, "gdb -batch -ex must pass");

    const ok4 = await tc({ type: "tool_call", toolName: "bash", toolCallId: "int-7", input: { command: "ctf-tmux start vm \"qemu-system-x86_64 -kernel bzImage\"" } }, { cwd: tmpC8 });
    assert.equal(ok4, undefined, "ctf-tmux qemu must pass");
    // V3-8k: reason role allows block_infra
    {
      const prevRole = process.env.CAIRN_TASK_ROLE;
      process.env.CAIRN_TASK_ROLE = "reason";
      try {
        const biRes = await tc({ type: "tool_call", toolName: "block_infra", toolCallId: "bi-1", input: { reason: "target down" } }, { cwd: tmpC8 });
        assert.equal(biRes, undefined, "reason role must allow block_infra");
      } finally {
        if (prevRole === undefined) delete process.env.CAIRN_TASK_ROLE;
        else process.env.CAIRN_TASK_ROLE = prevRole;
      }
    }
  }

  // V3-8p: Default bash timeout cap (120s default, explicit larger timeout preserved, rem-15 cap)
  {
    const handlers = createMockPi();
    const tc = handlers["tool_call"][0];
    const tmpC19 = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-c8-19-"));
    const prevDeadline = process.env.CAIRN_TASK_DEADLINE_EPOCH;
    const prevDef = process.env.CAIRN_BASH_DEFAULT_TIMEOUT;
    try {
      delete process.env.CAIRN_BASH_DEFAULT_TIMEOUT;
      // Case 1: no timeout, rem ~ 500s -> default 120s
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 500);
      const ev1 = { type: "tool_call", toolName: "bash", toolCallId: "t19-1", input: { command: "echo hi-1" } };
      assert.equal(await tc(ev1, { cwd: tmpC19 }), undefined);
      assert.equal((ev1.input as any).timeout, 120, "plain bash without timeout must default to 120s");

      // Case 2: explicit timeout=300, rem ~ 500s -> preserved at 300s
      const ev2 = { type: "tool_call", toolName: "bash", toolCallId: "t19-2", input: { command: "echo hi-2", timeout: 300 } };
      assert.equal(await tc(ev2, { cwd: tmpC19 }), undefined);
      assert.equal((ev2.input as any).timeout, 300, "explicit timeout=300 under rem=500 must be preserved");

      // Case 3: rem ~ 50s -> capped to ~35s (<= 36 and >= 34)
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 50);
      const ev3 = { type: "tool_call", toolName: "bash", toolCallId: "t19-3", input: { command: "echo hi-3" } };
      assert.equal(await tc(ev3, { cwd: tmpC19 }), undefined);
      assert.ok((ev3.input as any).timeout >= 34 && (ev3.input as any).timeout <= 36, `rem=50 must cap timeout to ~35s, got ${(ev3.input as any).timeout}`);

      // Case 4: CAIRN_BASH_DEFAULT_TIMEOUT override & 10s floor
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Math.floor(Date.now() / 1000) + 500);
      process.env.CAIRN_BASH_DEFAULT_TIMEOUT = "45";
      const ev4 = { type: "tool_call", toolName: "bash", toolCallId: "t19-4", input: { command: "echo hi-4" } };
      await tc(ev4, { cwd: tmpC19 });
      assert.equal((ev4.input as any).timeout, 45, "CAIRN_BASH_DEFAULT_TIMEOUT=45 must take effect");

      process.env.CAIRN_BASH_DEFAULT_TIMEOUT = "3";
      const ev5 = { type: "tool_call", toolName: "bash", toolCallId: "t19-5", input: { command: "echo hi-5" } };
      await tc(ev5, { cwd: tmpC19 });
      assert.equal((ev5.input as any).timeout, 10, "CAIRN_BASH_DEFAULT_TIMEOUT floor must be 10s");
    } finally {
      if (prevDeadline === undefined) delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
      else process.env.CAIRN_TASK_DEADLINE_EPOCH = prevDeadline;
      if (prevDef === undefined) delete process.env.CAIRN_BASH_DEFAULT_TIMEOUT;
      else process.env.CAIRN_BASH_DEFAULT_TIMEOUT = prevDef;
      fs.rmSync(tmpC19, { recursive: true, force: true });
    }
  }

  // V4-3: one non-coercive step notice; time warnings take precedence.
  {
    const saved = { phase: process.env.CAIRN_TASK_PHASE, steps: process.env.CAIRN_EXPLORE_SOFT_STEPS, deadline: process.env.CAIRN_TASK_DEADLINE_EPOCH };
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-guard-v4-budget-"));
    try {
      process.env.CAIRN_TASK_PHASE = "explore";
      process.env.CAIRN_EXPLORE_SOFT_STEPS = "50";
      delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
      const tr = createMockPi()["tool_result"][0];
      const emit = async (handler: Handler, i: string, tool = "bash") => handler({ toolName: tool, toolCallId: i, input: tool === "read" ? { path: i } : { command: `python3 -c 'print(${JSON.stringify(i)})'` }, content: [{ type: "text", text: i }], isError: false }, { cwd: tmp });
      for (let i = 0; i < 93; i++) assert.ok(!(await emit(tr, `read-${i}`, "read"))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      const step = (await emit(tr, "cross-47.5"))?.content?.[0]?.text || "";
      assert.ok(step.includes("47.5/50") && step.includes("有明确验证动作可继续"), step);
      assert.ok(!/立即停止新探测|必须结单|强制交权/.test(step), step);
      for (let i = 0; i < 8; i++) assert.ok(!(await emit(tr, `after-limit-${i}`))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Date.now() / 1000 + 85);
      const early = (await emit(tr, "time-85"))?.content?.[0]?.text || "";
      assert.ok(early.includes("允许预算内的短验证") && !early.includes("加权步数"), early);
      assert.ok(!(await emit(tr, "time-85-again"))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Date.now() / 1000 + 25);
      const late = (await emit(tr, "time-25"))?.content?.[0]?.text || "";
      assert.ok(late.includes("停止新实验") && !late.includes("允许预算内的短验证"), late);
      assert.ok(!(await emit(tr, "time-25-again"))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      const direct = createMockPi()["tool_result"][0];
      const critical = (await emit(direct, "critical-first"))?.content?.[0]?.text || "";
      assert.ok(critical.includes("停止新实验"));
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Date.now() / 1000 + 85);
      assert.ok(!(await emit(direct, "no-stale-90"))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
      const simultaneous = createMockPi()["tool_result"][0];
      for (let i = 0; i < 46; i++) await emit(simultaneous, `prepare-${i}`);
      process.env.CAIRN_TASK_DEADLINE_EPOCH = String(Date.now() / 1000 + 85);
      const together = (await emit(simultaneous, "step-and-time"))?.content?.[0]?.text || "";
      assert.ok(together.includes("允许预算内的短验证") && !together.includes("加权步数"), together);
      delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
      assert.ok(!(await emit(simultaneous, "no-delayed-step"))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
      // A time alert consumes the pending step notice, even if a deadline changes.
      delete process.env.CAIRN_TASK_DEADLINE_EPOCH;
      for (let i = 0; i < 55; i++) assert.ok(!(await emit(direct, `no-stale-step-${i}`))?.content?.[0]?.text?.includes("[BUDGET_ALERT]"));
    } finally {
      for (const [key, value] of [["CAIRN_TASK_PHASE", saved.phase], ["CAIRN_EXPLORE_SOFT_STEPS", saved.steps], ["CAIRN_TASK_DEADLINE_EPOCH", saved.deadline]]) {
        if (value === undefined) delete process.env[key!]; else process.env[key!] = value;
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  // V4-1: shell boundaries, never the contents of another language.
  for (const cmd of [
    "python3 <<'PY'\nr2 = 1\ngdb = object()\nPY",
    'python3 -c "r2 = 1; gdb = 2"',
    "printf '%s' 'x; gdb ./x | r2 ./x'",
    'A="x; gdb" python3 -c "print(1)"',
    "cat <<A <<'B'\ngdb ./x\nA\nr2 ./x\nB",
    "cat <<-'END'\n\tgdb ./x\n\tEND\ngdb -batch ./x",
    "cat <<'GDB' > commands.gdb\ngdb = 2\nGDB\ngdb-batch ./x",
    "rizin -c 'aaa; afl' ./x", "rz-batch ./x 'afl'", "gdb --help",
  ]) assert.equal(detectBareInteractiveCommand(cmd), null, cmd);
  for (const cmd of [
    "gdb ./x", "gdb -ex 'r' ./x", "gdb -x cmds ./x", "rizin -q ./x",
    "qemu-system-x86_64 -kernel image", '"/usr/bin/gdb" ./x',
    "printf '%s' 'x'#suffix; gdb ./x",
    "cat <<'PY'\nr2 = 1\nPY\ngdb ./x",
    "cat <<A <<B\ngdb = 1\nA\nr2 = 2\nB\nr2 ./x",
  ]) assert.ok(detectBareInteractiveCommand(cmd), cmd);

  console.log("CTF_GUARD_P0_1_TESTS_OK");
}

runP0_1().catch((err) => {
  console.error(err);
  process.exit(1);
});
