import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export interface GraphToolRuntime {
  serverUrl: string;
  projectId: string;
  intentId: string;
  workerName: string;
  role: string;
  maxIntents?: number;
  cwd: string;
  fetchFn?: typeof fetch;
}

function getRuntime(overrides?: Partial<GraphToolRuntime>): GraphToolRuntime {
  return {
    serverUrl: (overrides?.serverUrl ?? process.env.CAIRN_SERVER_URL ?? "http://127.0.0.1:8080").replace(/\/+$/, ""),
    projectId: overrides?.projectId ?? process.env.CAIRN_PROJECT_ID ?? "",
    intentId: overrides?.intentId ?? process.env.CAIRN_INTENT_ID ?? "",
    workerName: overrides?.workerName ?? process.env.CAIRN_WORKER_NAME ?? "worker",
    role: overrides?.role ?? process.env.CAIRN_TASK_ROLE ?? "",
    maxIntents: overrides?.maxIntents ?? (Number(process.env.CAIRN_MAX_INTENTS || "0") || 0),
    cwd: overrides?.cwd ?? process.cwd(),
    fetchFn: overrides?.fetchFn ?? globalThis.fetch,
  };
}

async function postJson(rt: GraphToolRuntime, endpoint: string, body: Record<string, unknown>) {
  const fetchFn = rt.fetchFn;
  if (!fetchFn) {
    return { ok: false, status: 500, data: null as any, text: "fetch unavailable" };
  }
  const resp = await fetchFn(`${rt.serverUrl}${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await resp.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  return { ok: resp.ok, status: resp.status, data, text };
}

export function registerGraphTools(pi: ExtensionAPI, overrides?: Partial<GraphToolRuntime>) {
  const rt = getRuntime(overrides);

  if (rt.role === "explore") {
    pi.registerTool({
      name: "conclude_intent",
      label: "Conclude Intent",
      description: "Submit final factual conclusion for the current Intent directly to Cairn.",
      parameters: {
        type: "object",
        properties: {
          description: {
            type: "string",
            description: "Factual conclusion (verified facts, dead ends, artifacts, and any observed flag). 关键校验条件、关键偏移或原始响应尽量附简短原文摘录，避免纯转述；无则简略。",
          },
        },
        required: ["description"],
      } as any,
      async execute(_toolCallId: string, params: { description: string }) {
        if (!rt.projectId || !rt.intentId) {
          return {
            content: [{ type: "text" as const, text: "ERROR conclude_intent: missing CAIRN_PROJECT_ID or CAIRN_INTENT_ID" }],
            isError: true,
          };
        }
        const res = await postJson(rt, `/projects/${rt.projectId}/intents/${rt.intentId}/conclude`, {
          description: params.description,
          worker: rt.workerName,
        });
        if (!res.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR conclude_intent (${res.status}): ${res.text}. Fix parameters and retry.` }],
            isError: true,
          };
        }
        const factId = res.data?.fact?.id ?? res.data?.fact_id ?? "";
        return {
          content: [{ type: "text" as const, text: `OK: intent ${rt.intentId} concluded (fact_id=${factId}). Stop immediately and output a short confirmation.` }],
          details: res.data,
        };
      },
    });
  }

  if (rt.role === "bootstrap") {
    let concludedFactId: string | undefined;

    pi.registerTool({
      name: "conclude_bootstrap",
      label: "Conclude Bootstrap",
      description: "Submit factual bootstrap conclusion (f001) for the current Intent directly to Cairn.",
      parameters: {
        type: "object",
        properties: {
          description: {
            type: "string",
            description: "Factual conclusion (verified facts, dead ends, artifacts, and next-step advice).",
          },
        },
        required: ["description"],
      } as any,
      async execute(_toolCallId: string, params: { description: string }) {
        if (!rt.projectId || !rt.intentId) {
          return {
            content: [{ type: "text" as const, text: "ERROR conclude_bootstrap: missing CAIRN_PROJECT_ID or CAIRN_INTENT_ID" }],
            isError: true,
          };
        }
        const res = await postJson(rt, `/projects/${rt.projectId}/intents/${rt.intentId}/conclude`, {
          description: params.description,
          worker: rt.workerName || "bootstrap",
        });
        if (!res.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR conclude_bootstrap (${res.status}): ${res.text}. Fix parameters and retry.` }],
            isError: true,
          };
        }
        const factId = res.data?.fact?.id ?? res.data?.fact_id ?? "";
        if (factId) {
          concludedFactId = factId;
        }
        return {
          content: [{ type: "text" as const, text: `OK: bootstrap intent ${rt.intentId} concluded (fact_id=${factId}). Stop immediately and output a short confirmation.` }],
          details: res.data,
        };
      },
    });

    pi.registerTool({
      name: "complete_project",
      label: "Complete Project",
      description: "Record f001 fact evidence and mark the project solved with verified Flag.",
      parameters: {
        type: "object",
        properties: {
          fact_description: {
            type: "string",
            description: "Factual evidence (attack chain, exp.py usage, real tool output, and Flag) to record as f001.",
          },
          complete_description: {
            type: "string",
            description: "Final solution summary containing the verified Flag.",
          },
        },
        required: ["fact_description", "complete_description"],
      } as any,
      async execute(_toolCallId: string, params: { fact_description: string; complete_description: string }) {
        if (!rt.projectId || !rt.intentId) {
          return {
            content: [{ type: "text" as const, text: "ERROR complete_project: missing CAIRN_PROJECT_ID or CAIRN_INTENT_ID" }],
            isError: true,
          };
        }
        let factId = concludedFactId;
        if (!factId) {
          const concludeRes = await postJson(rt, `/projects/${rt.projectId}/intents/${rt.intentId}/conclude`, {
            description: params.fact_description,
            worker: rt.workerName || "bootstrap",
          });
          if (concludeRes.ok) {
            factId = concludeRes.data?.fact?.id ?? concludeRes.data?.fact_id ?? "f001";
            concludedFactId = factId;
          } else if ((concludeRes.status === 404 || concludeRes.status === 409) && rt.fetchFn) {
            try {
              const projResp = await rt.fetchFn(`${rt.serverUrl}/projects/${rt.projectId}`);
              if (projResp.ok) {
                const projData: any = await projResp.json();
                const matched = Array.isArray(projData?.intents)
                  ? projData.intents.find((it: any) => it?.id === rt.intentId && it?.concluded_at)
                  : undefined;
                if (matched?.to) {
                  factId = String(matched.to);
                  concludedFactId = factId;
                }
              }
            } catch {
              // Fall through to returning the original conclude error
            }
          }
          if (!factId) {
            return {
              content: [{ type: "text" as const, text: `ERROR complete_project conclude step (${concludeRes.status}): ${concludeRes.text}` }],
              isError: true,
            };
          }
        }
        const completeRes = await postJson(rt, `/projects/${rt.projectId}/complete`, {
          from: [factId],
          description: params.complete_description,
          worker: rt.workerName || "bootstrap",
        });
        if (!completeRes.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR complete_project complete step (${completeRes.status}): ${completeRes.text}` }],
            isError: true,
          };
        }
        return {
          content: [{ type: "text" as const, text: `OK: project completed (fact_id=${factId}). Stop immediately and output a short confirmation.` }],
          details: completeRes.data,
        };
      },
    });
  }

  if (rt.role === "reason") {
    let createdIntentCount = 0;
    pi.registerTool({
      name: "create_intent",
      label: "Create Intent",
      description: "Declare a new exploration Intent for Workers.",
      parameters: {
        type: "object",
        properties: {
          from: {
            type: "array",
            items: { type: "string" },
            description: "Source Fact IDs (e.g. [\"origin\", \"f001\"]). Never pass Hint IDs (h001).",
          },
          description: {
            type: "string",
            description: "Actionable exploration objective and verification goal.",
          },
          tier: {
            type: "string",
            enum: ["standard", "strong"],
            description: "Optional worker tier: default \"standard\" (fast worker). Only use \"strong\" after standard worker failed/stalled on hard reverse/crypto/pwn/protocol bottlenecks.",
          },
        },
        required: ["from", "description"],
      } as any,
      async execute(_toolCallId: string, params: { from: string[]; description: string; tier?: string }) {
        if (rt.maxIntents && rt.maxIntents > 0 && createdIntentCount >= rt.maxIntents) {
          return {
            content: [
              {
                type: "text" as const,
                text: `ERROR create_intent: max_intents (${rt.maxIntents}) reached for this turn. Stop creating more intents and finish.`,
              },
            ],
            isError: true,
          };
        }
        const desc =
          params.tier === "strong" && !params.description.startsWith("[STRONG]")
            ? `[STRONG] ${params.description}`
            : params.description;
        const res = await postJson(rt, `/projects/${rt.projectId}/intents`, {
          from: params.from,
          description: desc,
          creator: rt.workerName || "reason",
        });
        if (!res.ok) {
          return {
            content: [
              {
                type: "text" as const,
                text: `ERROR create_intent (${res.status}): ${res.text}. Ensure from only contains valid Fact IDs (never Hint IDs like h001) and retry.`,
              },
            ],
            isError: true,
          };
        }
        createdIntentCount++;
        return {
          content: [{ type: "text" as const, text: `OK: created intent ${res.data?.id ?? ""}` }],
          details: res.data,
        };
      },
    });

    pi.registerTool({
      name: "cancel_intent",
      label: "Cancel Intent",
      description: "Cancel an unclaimed or redundant Intent.",
      parameters: {
        type: "object",
        properties: {
          intent_id: { type: "string", description: "Intent ID to cancel (e.g. i002)." },
          reason: { type: "string", description: "Concise cancellation reason." },
        },
        required: ["intent_id", "reason"],
      } as any,
      async execute(_toolCallId: string, params: { intent_id: string; reason: string }) {
        const res = await postJson(rt, `/projects/${rt.projectId}/intents/${params.intent_id}/cancel`, {
          reason: params.reason,
          cancelled_by: rt.workerName || "reason",
        });
        if (!res.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR cancel_intent (${res.status}): ${res.text}` }],
            isError: true,
          };
        }
        return {
          content: [{ type: "text" as const, text: `OK: cancelled intent ${params.intent_id}` }],
          details: res.data,
        };
      },
    });

    pi.registerTool({
      name: "complete_project",
      label: "Complete Project",
      description: "Mark the project solved with verified Flag evidence.",
      parameters: {
        type: "object",
        properties: {
          from: {
            type: "array",
            items: { type: "string" },
            description: "Supporting Fact IDs.",
          },
          description: {
            type: "string",
            description: "Final solution summary containing the verified Flag.",
          },
        },
        required: ["from", "description"],
      } as any,
      async execute(_toolCallId: string, params: { from: string[]; description: string }) {
        const res = await postJson(rt, `/projects/${rt.projectId}/complete`, {
          from: params.from,
          description: params.description,
          worker: rt.workerName || "reason",
        });
        if (!res.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR complete_project (${res.status}): ${res.text}` }],
            isError: true,
          };
        }
        return {
          content: [{ type: "text" as const, text: "OK: project completed." }],
          details: res.data,
        };
      },
    });
    pi.registerTool({
      name: "block_infra",
      label: "Block Infra",
      description: "Pause project when target infrastructure is unreachable and requires human intervention.",
      parameters: {
        type: "object",
        properties: {
          reason: {
            type: "string",
            description: "Concise evidence of infrastructure unavailability.",
          },
        },
        required: ["reason"],
      } as any,
      async execute(_toolCallId: string, params: { reason: string }) {
        const res = await postJson(rt, `/projects/${rt.projectId}/block-infra`, {
          reason: params.reason,
          worker: rt.workerName || "reason",
        });
        if (!res.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR block_infra (${res.status}): ${res.text}` }],
            isError: true,
          };
        }
        return {
          content: [{ type: "text" as const, text: "OK: project stopped as infra_blocked." }],
          details: res.data,
        };
      },
    });
    pi.registerTool({
      name: "hold_and_wait",
      label: "Hold And Wait",
      description: "Hold and wait (noop) when active/running intents already cover the current goal or a human Hint asked not to dispatch new intents.",
      parameters: {
        type: "object",
        properties: {
          reason: {
            type: "string",
            description: "Concise reason for holding without dispatching new intents.",
          },
        },
        required: ["reason"],
      } as any,
      async execute(_toolCallId: string, params: { reason: string }) {
        const res = await postJson(rt, `/projects/${rt.projectId}/reason/hold`, {
          reason: params.reason,
          worker: rt.workerName || "reason",
        });
        if (!res.ok) {
          return {
            content: [{ type: "text" as const, text: `ERROR hold_and_wait (${res.status}): ${res.text}` }],
            isError: true,
          };
        }
        return {
          content: [{ type: "text" as const, text: "OK: holding on running intents (noop). Stop immediately." }],
          details: res.data,
        };
      },
    });
  }
}

export default function cairnGraphExtension(pi: ExtensionAPI) {
  registerGraphTools(pi);
}
