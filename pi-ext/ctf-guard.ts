import fs from "node:fs";
import path from "node:path";
import {
  type ExtensionAPI,
  isBashToolResult,
  isToolCallEventType,
} from "@earendil-works/pi-coding-agent";

const MAX_OUTPUT_CHARS = Number(process.env.CTF_MAX_OUTPUT_CHARS || "6000");
const HEAD_CHARS = 2000;
const TAIL_CHARS = 1500;
const WINDOW_SIZE = 12;
const PROXY_PREFIX =
  "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy FTP_PROXY ftp_proxy; export NO_PROXY='*' no_proxy='*';\n";
const SCANNER_CLI_RE =
  /\b(ffuf|feroxbuster|gobuster|dirsearch|wfuzz|katana|nikto|nuclei|sqlmap|hydra|medusa|flask-unsign|jwt_tool|hashcat|john|fcrackzip|stegseek)\b/;
const POLL_CMD_RE = /^(sleep|tail|ps|pgrep|jobs|watch|head)(\s|$)/;
const IGNORED_READ_RE = /(SOLVE_EVIDENCE\.md|\.cairn-outputs[\\/]|\.cairn-pi-sessions[\\/])/;
const FLAG_REGEX = new RegExp(
  process.env.CAIRN_FLAG_REGEX || "\\b[A-Za-z0-9_-]{2,20}\\{[^\}\\r\\n\\s]{4,160}\\}",
  "g",
);
const RESERVED_CODE_PREFIXES = new Set([
  "if", "else", "try", "catch", "finally", "while", "for", "switch",
  "return", "function", "class", "const", "let", "var", "do", "with",
  "async", "await", "struct", "enum",
  "type", "tags", "tag", "fields", "field", "params", "attrs", "opts",
  "cfg", "config", "header", "headers", "meta", "fmt", "schema",
  "union", "map", "set", "list", "dict",
]);
const SINGLE_CSS_DECL_RE =
  /^[a-z-]{2,24}:(?:#[0-9a-fA-F]{3,8}|[0-9.]+(?:px|em|rem|vh|vw|%|s|ms)?|none|auto|flex|grid|block|inline|hidden|center|inherit|initial|unset|relative|absolute|fixed|sticky|bold|normal|solid|dashed|transparent)$/;
const FLAG_PLACEHOLDERS = ["...", "unknown", "flag{...}", "your_flag", "todo", "xxxx", "example"];
const DECOY_BODY_MARKERS = [
  "test_flag", "testflag", "for_development", "development", "placeholder",
  "sample", "dummy", "changeme", "change_me", "redacted", "notreal", "not_real",
  "fake_flag", "fakeflag", "replace_me", "replaceme", "your_flag_here",
  "verify_me", "verifyme", "welcome", "hello_world", "helloworld", "demo_flag",
  "not_the_flag", "notthflag", "decoy", "example_flag", "d3c0y", "d3coy",
  "f4ke", "f4k3", "fak3", "t3st", "te5t", "dumm1", "s4mple", "n0tr3al",
  "n0t_real", "b4it", "bait", "honeypot", "trap_flag",
  "示例", "沙箱", "诱饵", "假的", "测试flag", "占位", "样例", "陷阱",
];
const REPEAT_CHAR_RE = /(.)\1{5,}/;

function isStructuralNoiseFlag(candidate: string): boolean {
  const openIdx = candidate.indexOf("{");
  const closeIdx = candidate.lastIndexOf("}");
  if (openIdx <= 0 || closeIdx <= openIdx) return true;
  const prefix = candidate.slice(0, openIdx);
  const body = candidate.slice(openIdx + 1, closeIdx);
  if (/^\d/.test(prefix) || !/[A-Za-z]/.test(prefix)) return true;
  if (RESERVED_CODE_PREFIXES.has(prefix.toLowerCase())) return true;
  if (/^x[0-9a-fA-F]{2}$/.test(prefix)) return true;
  if (body.includes('"') && /"[^"]+"\s*:/.test(body)) return true;
  if (/^[^,=]+=[^,=]+(,[^,=]+=[^,=]+)+$/.test(body)) return true;
  if (body.includes(":") && body.includes(";")) return true;
  if (SINGLE_CSS_DECL_RE.test(body)) return true;
  if (
    body.includes("===") ||
    body.includes("!==") ||
    body.includes("=>") ||
    body.includes("();") ||
    body.endsWith(";") ||
    (body.match(/;/g)?.length ?? 0) >= 2
  ) {
    return true;
  }
  return false;
}

function isDecoyOrPlaceholderFlag(candidate: string): boolean {
  const openIdx = candidate.indexOf("{");
  const closeIdx = candidate.lastIndexOf("}");
  if (openIdx <= 0 || closeIdx <= openIdx) return true;
  const lowered = candidate.toLowerCase();
  const body = candidate.slice(openIdx + 1, closeIdx);
  const bodyLower = body.toLowerCase();
  if (FLAG_PLACEHOLDERS.some((m) => lowered.includes(m))) return true;
  if (DECOY_BODY_MARKERS.some((m) => bodyLower.includes(m))) return true;
  if (new Set(body).size <= 3) return true;
  if (REPEAT_CHAR_RE.test(body)) return true;
  return false;
}

function filterValidFlagHits(text: string): string[] {
  const rawHits = Array.from(new Set(text.match(FLAG_REGEX) || []));
  return rawHits
    .filter((c) => !isStructuralNoiseFlag(c) && !isDecoyOrPlaceholderFlag(c))
    .slice(0, 5);
}

function stripProxyPrefix(cmd: string): string {
  return cmd.startsWith(PROXY_PREFIX) ? cmd.slice(PROXY_PREFIX.length) : cmd;
}

function isPollOnly(rawCmd: string): boolean {
  const segs = rawCmd.split(/&&|\|\||;|\|/).map((s) => s.trim()).filter(Boolean);
  return segs.length > 0 && segs.every((s) => POLL_CMD_RE.test(s));
}

function shortHash(text: string): string {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16);
}

function normalizeSkeleton(toolName: string, input: any): string {
  if (toolName === "bash" && typeof input?.command === "string") {
    return stripProxyPrefix(input.command)
      .replace(/'[^']*'|"[^"]*"/g, '""')
      .replace(/\b\d{3,}\b/g, "<N>")
      .replace(/\s+/g, " ")
      .trim();
  }
  if (toolName === "write" || toolName === "edit") {
    const p = typeof input?.path === "string" ? input.path : "";
    return `${toolName}:${p}:${shortHash(JSON.stringify(input ?? {}))}`;
  }
  return `${toolName}:${JSON.stringify(input ?? {})
    .replace(/"[^"]{20,}"/g, '"<STR>"')
    .replace(/\b\d{3,}\b/g, "<N>")}`;
}

function outputFingerprint(text: string, isError: boolean): string {
  const norm = text.replace(/\d+/g, "#");
  return `${isError ? "E" : "O"}:${norm.slice(0, 120)}|${norm.slice(-120)}|${Math.floor(norm.length / 32)}`;
}


const TARGET_TOUCH_RE = /\b(curl|wget|httpie|nc|ncat|socat|ssh|ftp|sqlmap|ffuf|nuclei|katana|nmap|hydra)\b|https?:\/\/|requests\.|httpx\.|pwntools|remote\(/i;
const ANALYSIS_CMD_RE = /\b(python3?|node|gdb|gdb-batch|objdump|readelf|strings|binwalk|exiftool|z3|ctf-kb|js-intel|run-glibc239|checksec|ropper|patchelf|grep|rg|sed|awk)\b/i;
const GRAPH_TOOL_NAMES = new Set(["conclude_intent", "create_intent", "cancel_intent", "complete_project", "block_infra"]);
const READONLY_LOCAL_TOOLS = new Set(["read", "ls", "grep", "find"]);
const PATH_GUARD_TOOLS = new Set(["read", "ls", "grep", "find", "write", "edit"]);

// Inspect shell words only; embedded languages remain opaque. This is a hang
// guard, not a general shell parser. Unfinished quotes/documents fail open.
function shellCommands(raw: string): string[][] {
  const commands: string[][] = [];
  let words: string[] = [], word = "", hasWord = false;
  let doc: boolean | null = null;
  const docs: Array<{ end: string; tabs: boolean }> = [];
  const flush = () => {
    if (!hasWord) return;
    if (doc !== null) { docs.push({ end: word, tabs: doc }); doc = null; }
    else words.push(word);
    word = ""; hasWord = false;
  };
  const finish = () => { flush(); if (words.length) commands.push(words); words = []; };
  const tokens = /\\\r?\n|\\[^\n]|'[^']*'|"(?:\\.|[^"\\])*"|<<<|<<-?|[ \t\r]+|#[^\n]*|&&|\|\||[;|&\n]|[^\s"'\\;|&<>]+|[<>]|./gy;
  let match: RegExpExecArray | null;
  while ((match = tokens.exec(raw))) {
    const token = match[0];
    if (token === "'" || token === '"' || token === "<<<") return commands;
    if (token === "<<" || token === "<<-") { flush(); doc = token === "<<-"; continue; }
    if (/^[ \t\r]+$/.test(token)) { flush(); continue; }
    if (token.startsWith("#")) {
      if (!hasWord) continue;
      // After a quoted/escaped word, # is literal; lex the remainder normally.
      word += "#";
      tokens.lastIndex = match.index + 1;
      continue;
    }
    if (token === "\n" || /^(?:&&|\|\||[;|&])$/.test(token)) {
      finish();
      if (token === "\n") {
        let pos = tokens.lastIndex;
        for (const { end, tabs } of docs.splice(0)) {
          let closed = false;
          while (pos < raw.length) {
            const nl = raw.indexOf("\n", pos);
            const line = raw.slice(pos, nl < 0 ? raw.length : nl);
            pos = nl < 0 ? raw.length : nl + 1;
            if ((tabs ? line.replace(/^\t+/, "") : line) === end) { closed = true; break; }
          }
          if (!closed) return commands;
        }
        tokens.lastIndex = pos;
      }
      continue;
    }
    if (token.startsWith("\\") && token.endsWith("\n")) continue;
    hasWord = true;
    if (token.startsWith("'")) word += token.slice(1, -1);
    else if (token.startsWith('"')) word += token.slice(1, -1).replace(/\\([\\"$`])/g, "$1");
    else word += token.replace(/^\\(.)$/, "$1");
  }
  finish();
  return commands;
}

export function detectBareInteractiveCommand(rawCmd: string): string | null {
  for (const argv of shellCommands(rawCmd)) {
    while (argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[0])) argv.shift();
    const command = path.posix.basename(argv[0] || "");
    const args = argv.slice(1);

    // 1. Bare rizin / r2 without -c / -i (allow rz-batch, help/version; -q alone still enters REPL)
    if (/^(?:rizin|r2)$/.test(command)) {
      const hasNonInteractive = args.some((arg) => /^(?:-c|-i|-h|--help|-v|-V)$/.test(arg));
      if (!hasNonInteractive) {
        return "[INTERACTIVE_GUARD] 禁止裸运行交互式 rizin/r2（仅带 -q 仍会进入 REPL 阻塞会话）。请改用：rz-batch <binary> 'aaa; afl' 或 rizin -q -e scr.color=0 -c 'aaa; pdf @ main' <binary>";
      }
    }

    // 2. Bare gdb / gdb-multiarch without -batch / --batch (allow gdb-batch, help/version; -ex/-x alone still stays in REPL)
    if (/^(?:gdb|gdb-multiarch)$/.test(command)) {
      const hasBatch = args.some((arg) => /^(?:--?batch|-h|--help|-v|--version)$/.test(arg));
      if (!hasBatch) {
        return "[INTERACTIVE_GUARD] 禁止裸运行交互式 gdb（仅带 -ex/-x 仍会停在 (gdb) 阻塞会话）。请改用：gdb-batch <binary> 'info functions' 或 gdb -batch -ex 'r' <binary>";
      }
    }

    // 3. Bare qemu-system-* without ctf-tmux wrapper
    if (/^qemu-system-\S+$/.test(command)) {
      const hasHelp = args.some((arg) => /^(?:-h|--help|--version)$/.test(arg));
      if (!hasHelp && !/\bctf-tmux\b/.test(rawCmd)) {
        return "[INTERACTIVE_GUARD] 禁止在无后台托管下裸运行 qemu-system-*（会长期阻塞超时）。请改用：ctf-tmux start qemu \"qemu-system-x86_64 ...\"";
      }
    }
  }
  return null;
}

export function resolveTargetPath(rawPath: string, cwd: string): string {
  const abs = path.resolve(cwd, rawPath || ".");
  let cur = abs;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  try {
    const realBase = fs.realpathSync(cur);
    const tail = path.relative(cur, abs);
    return tail ? path.join(realBase, tail) : realBase;
  } catch {
    return abs;
  }
}
const READONLY_LOCAL_BASH_RE = /\b(awk|sed|objdump|readelf|strings|nm|xxd|hexdump|od|file|cat|head|tail|ls|grep|rg|find|stat|wc|cut|sort|uniq|sha256sum|md5sum)\b/;
const MUTATING_OR_EXEC_BASH_RE = /(>>?|<<|\b(tee|python3?|node|ruby|perl|php|gcc|g\+\+|clang|make|chmod|chown|rm|mv|cp|mkdir|touch|patchelf|gdb|gdb-batch|z3)\b)/;

function getStepWeight(toolName: string, isBash: boolean, rawCmd: string): number {
  if (!isBash) {
    return READONLY_LOCAL_TOOLS.has(toolName) ? 0.5 : 1.0;
  }
  if (!TARGET_TOUCH_RE.test(rawCmd) && READONLY_LOCAL_BASH_RE.test(rawCmd) && !MUTATING_OR_EXEC_BASH_RE.test(rawCmd)) {
    return 0.5;
  }
  return 1.0;
}

export function classifyBashTelemetry(cmd: string): "target_touch" | "analysis" | "paperwork" {
  if (TARGET_TOUCH_RE.test(cmd)) return "target_touch";
  if (ANALYSIS_CMD_RE.test(cmd)) return "analysis";
  return "paperwork";
}

function getRemainingSec(): number | null {
  const raw = process.env.CAIRN_TASK_DEADLINE_EPOCH;
  if (!raw) return null;
  const epoch = Number(raw);
  if (!Number.isFinite(epoch) || epoch <= 0) return null;
  return Math.max(0, Math.floor(epoch - Date.now() / 1000));
}

export default function (pi: ExtensionAPI) {
  let pollCount = 0;
  let blockCount = 0;
  const window: Array<{ skel: string; fp: string }> = [];
  const firedPatterns = new Set<string>();
  const selfWrittenPaths = new Set<string>();
  const shownBannerFlags = new Set<string>();
  const recordedObsKeys = new Set<string>();

  const makeBlockReason = (detail: string): string => {
    const handoff =
      blockCount >= 2
        ? " 【强制早停交权】本会话已累计阻断 2 次，立即停止新试错，汇总【已证死路】提前结束本轮并把控制权交回 reason！"
        : "";
    return `[LOOP_GUARD_BLOCK] ${detail}。请立即更换攻击面或参数，禁止机械重试。${handoff}`;
  };

  const countSameTail = (skel: string): number => {
    let count = 0;
    let baseFp: string | null = null;
    for (let i = window.length - 1; i >= 0; i--) {
      if (window[i].skel !== skel) break;
      baseFp ??= window[i].fp;
      if (window[i].fp !== baseFp) break;
      count++;
    }
    return count;
  };

  const countAltTail = (nextSkel?: string): number => {
    if (window.length < 2) return 0;
    const last = window[window.length - 1];
    const prev = window[window.length - 2];
    if (last.skel === prev.skel) return 0;
    const expected = [last.skel, prev.skel];
    if (nextSkel !== undefined && nextSkel !== prev.skel) return 0;
    const fps = new Map<string, string>();
    let count = 0;
    for (let i = window.length - 1; i >= 0; i--) {
      const e = window[i];
      if (e.skel !== expected[(window.length - 1 - i) % 2]) break;
      const seen = fps.get(e.skel);
      if (seen !== undefined && seen !== e.fp) break;
      fps.set(e.skel, e.fp);
      count++;
    }
    return count;
  };

  let stepCount = 0;
  let weightedSteps = 0;
  let reasonReadCount = 0;
  const firedBudgetAlerts = new Set<string>();

  const tryUnloadReasonReadTools = () => {
    const anyPi = pi as any;
    if (typeof anyPi.getActiveTools === "function" && typeof anyPi.setActiveTools === "function") {
      const active = anyPi.getActiveTools();
      if (Array.isArray(active)) {
        const remaining = active.filter((t: string) => GRAPH_TOOL_NAMES.has(t));
        if (remaining.length > 0 && remaining.length < active.length) {
          anyPi.setActiveTools(remaining);
        }
      }
    }
  };

  pi.on("tool_call", async (event, ctx) => {
    const toolName = event.toolName;
    const role = (process.env.CAIRN_TASK_ROLE || "").trim().toLowerCase();
    const cwd = ctx?.cwd || process.cwd();
    const realWorkdir = resolveTargetPath((process.env.CAIRN_WORKDIR || "").trim() || cwd, cwd);

    if (role === "reason" && !READONLY_LOCAL_TOOLS.has(toolName) && !GRAPH_TOOL_NAMES.has(toolName)) {
      return {
        block: true,
        reason: `[ROLE_GUARD_BLOCK] reason 阶段禁止调用 ${toolName}，仅允许只读抽查工具 (${Array.from(READONLY_LOCAL_TOOLS).join("/")}) 与图谱决策工具`,
      };
    }

    if (PATH_GUARD_TOOLS.has(toolName)) {
      const rawPath = typeof event.input?.path === "string" && event.input.path.trim() ? event.input.path : ".";
      const realTarget = resolveTargetPath(rawPath, cwd);
      if (role === "reason") {
        if (realTarget !== realWorkdir && !realTarget.startsWith(realWorkdir + path.sep)) {
          return { block: true, reason: `[PATH_GUARD_BLOCK] reason 阶段严禁访问当前题目工作区之外的路径 (${rawPath})` };
        }
        const rel = path.relative(realWorkdir, realTarget).replace(/\\/g, "/");
        if (
          rel === ".cairn-pi-sessions" ||
          rel.startsWith(".cairn-pi-sessions/") ||
          ((rel === ".cairn-outputs" || rel.startsWith(".cairn-outputs/")) &&
            rel !== ".cairn-outputs/graph-full.yaml" &&
            rel !== ".cairn-outputs/last-trace.md" &&
            !/^\.cairn-outputs\/handoff-[A-Za-z0-9_-]+\.md$/.test(rel))
        ) {
          return { block: true, reason: `[PATH_GUARD_BLOCK] reason 阶段严禁访问会话/工具日志 (${rel})` };
        }
      } else if (role === "explore" || role === "bootstrap") {
        const rawRoots = (process.env.CAIRN_ISOLATE_ROOTS || "").split(path.delimiter).map((s) => s.trim()).filter(Boolean);
        for (const root of rawRoots) {
          const realRoot = resolveTargetPath(root, cwd);
          const inRoot = realTarget === realRoot || realTarget.startsWith(realRoot + path.sep);
          const inWd = realTarget === realWorkdir || realTarget.startsWith(realWorkdir + path.sep);
          if (inRoot && !inWd) {
            return { block: true, reason: `[PATH_GUARD_BLOCK] 严禁跨题读取其他兄弟题目目录 (${rawPath})` };
          }
        }
      }
    }

    if (role === "reason" && READONLY_LOCAL_TOOLS.has(toolName)) {
      const maxReasonReads = Math.max(1, Number(process.env.CAIRN_REASON_MAX_READS || "8") || 8);
      if (reasonReadCount >= maxReasonReads) {
        return {
          block: true,
          reason: `[REASON_READ_LIMIT] 规划阶段只读抽查已达上限 (${maxReasonReads}/${maxReasonReads})。请立即基于已有证据调用 create_intent 或 complete_project，把深度分析与实测交给执行脑！`,
        };
      }
    }

    if ((toolName === "write" || toolName === "edit") && typeof event.input?.path === "string") {
      selfWrittenPaths.add(path.resolve(ctx?.cwd || process.cwd(), event.input.path));
    }

    if (isToolCallEventType("bash", event)) {
      const rawCmd = stripProxyPrefix(event.input.command);
      const interactiveErr = detectBareInteractiveCommand(rawCmd);
      if (interactiveErr) {
        return { block: true, reason: interactiveErr };
      }
      if (SCANNER_CLI_RE.test(rawCmd)) {
        event.input.timeout = Math.min(event.input.timeout ?? 60, 60);
      } else if (event.input.timeout === undefined || event.input.timeout === null) {
        const parsedDefault = Number(process.env.CAIRN_BASH_DEFAULT_TIMEOUT || "120");
        const defaultTimeout = Number.isFinite(parsedDefault) ? Math.max(10, Math.floor(parsedDefault)) : 120;
        event.input.timeout = defaultTimeout;
      }
      const rem = getRemainingSec();
      if (rem !== null) {
        const cap = Math.max(10, rem - 15);
        event.input.timeout = Math.min(event.input.timeout ?? cap, cap);
      }
      if (isPollOnly(rawCmd)) {
        pollCount++;
        if (pollCount >= 5) {
          blockCount++;
          return { block: true, reason: makeBlockReason(`连续纯轮询空转已达 ${pollCount} 次`) };
        }
      } else {
        pollCount = 0;
      }
      const scope = (process.env.CTF_PROXY_SCOPE || "llm_only").toLowerCase();
      if (scope !== "inherit" && !event.input.command.startsWith(PROXY_PREFIX)) {
        event.input.command = PROXY_PREFIX + event.input.command;
      }
    }

    const skel = normalizeSkeleton(toolName, event.input);
    if (countSameTail(skel) >= 4) {
      blockCount++;
      return { block: true, reason: makeBlockReason(`同骨架命令输出无推进连续重复 (${skel.slice(0, 60)})`) };
    }
    if (countAltTail(skel) >= 9) {
      blockCount++;
      return { block: true, reason: makeBlockReason(`检测到 5 轮 A-B-A-B 交替空转 (${skel.slice(0, 60)})`) };
    }
    if (role === "reason" && READONLY_LOCAL_TOOLS.has(toolName)) {
      reasonReadCount++;
    }
  });

  pi.on("tool_result", async (event, ctx) => {
    if (GRAPH_TOOL_NAMES.has(event.toolName)) return;
    if (!Array.isArray(event.content)) return;
    const fullText = event.content
      .filter((c) => c.type === "text" && typeof c.text === "string")
      .map((c) => c.text)
      .join("\n");

    const cwd = ctx?.cwd || process.cwd();
    const isBash = isBashToolResult(event);
    const rawCmd = isBash && typeof event.input?.command === "string" ? stripProxyPrefix(event.input.command) : "";
    const isPollCmd = isBash && isPollOnly(rawCmd);

    const skel = normalizeSkeleton(event.toolName, event.input);
    const fp = outputFingerprint(fullText, Boolean(event.isError));
    const prevSame = [...window].reverse().find((e) => e.skel === skel);
    if (prevSame && !event.isError && prevSame.fp !== fp) {
      window.length = 0;
      firedPatterns.clear();
    }
    window.push({ skel, fp });
    if (window.length > WINDOW_SIZE) window.shift();

    const guardAlerts: Array<{ source: "ctf-guard"; tag: string; kind: string }> = [];
    let warnBanner = "";
    if (isPollCmd && pollCount === 3 && !firedPatterns.has("poll:3")) {
      firedPatterns.add("poll:3");
      warnBanner += `⚠️ [LOOP_GUARD] 连续纯轮询已达 3 次，请停止空等并直接核查结果或切换方向。\n`;
      guardAlerts.push({ source: "ctf-guard", tag: "LOOP_GUARD", kind: "poll:3" });
    } else if (!isPollCmd) {
      const sameCnt = countSameTail(skel);
      const altCnt = countAltTail();
      if ((sameCnt === 3 || altCnt === 6) && !firedPatterns.has(`${skel}:${fp}`)) {
        firedPatterns.add(`${skel}:${fp}`);
        warnBanner += `⚠️ [LOOP_GUARD] 同骨架/交替操作已连续空转（${altCnt === 6 ? "3 轮 A-B-A-B" : "3 次同骨架"}），请立即换向。\n`;
        guardAlerts.push({
          source: "ctf-guard",
          tag: "LOOP_GUARD",
          kind: altCnt === 6 ? "alt:6" : "same:3",
        });
      }
    }

    const isRead = event.toolName === "read";
    const flagHits = filterValidFlagHits(fullText);

    if ((isBash || isRead) && flagHits.length > 0) {
      const readPath =
        isRead && typeof event.input?.path === "string"
          ? path.resolve(cwd, event.input.path)
          : "";
      const skipRead = isRead && (selfWrittenPaths.has(readPath) || IGNORED_READ_RE.test(readPath));
      const observed = skipRead
        ? []
        : flagHits.filter((f) => {
            if (isBash && rawCmd.includes(f)) return false;
            const key = `${event.toolName}:${f}`;
            if (recordedObsKeys.has(key)) return false;
            recordedObsKeys.add(key);
            return true;
          });
      if (observed.length > 0) {
        const outDir = path.join(cwd, ".cairn-outputs");
        fs.mkdirSync(outDir, { recursive: true });
        const ledger = observed.map((f) => JSON.stringify({ ts: Date.now(), tool: event.toolName, flag: f })).join("\n") + "\n";
        fs.appendFileSync(path.join(outDir, "observed-flags.jsonl"), ledger, "utf-8");
      }
    }

    const weight = getStepWeight(event.toolName, isBash, rawCmd);
    stepCount++;
    weightedSteps += weight;
    const phase = (process.env.CAIRN_TASK_PHASE || "").trim().toLowerCase();
    if (isBash && rawCmd) {
      try {
        const outDir = path.join(cwd, ".cairn-outputs");
        fs.mkdirSync(outDir, { recursive: true });
        const bucket = classifyBashTelemetry(rawCmd);
        const rec = JSON.stringify({
          ts: Date.now(),
          step: stepCount,
          weight,
          weighted_step: weightedSteps,
          phase: phase || undefined,
          intent_id: process.env.CAIRN_INTENT_ID || undefined,
          worker: process.env.CAIRN_WORKER_NAME || undefined,
          bucket,
          is_error: Boolean(event.isError),
          cmd: rawCmd.slice(0, 120),
        });
        fs.appendFileSync(path.join(outDir, "telemetry.jsonl"), rec + "\n", "utf-8");
      } catch {
        // non-blocking telemetry
      }
    }

    const rem = getRemainingSec();
    const softSteps = Math.max(4, Number(process.env.CAIRN_EXPLORE_SOFT_STEPS || "50") || 50);
    const softWarnStep = Math.max(1, softSteps - 3);
    let budgetTail = "";
    if (phase === "bootstrap") {
      if (rem !== null && rem <= 60 && !firedBudgetAlerts.has("bootstrap:60")) {
        firedBudgetAlerts.add("bootstrap:60");
        budgetTail = `\n[BUDGET_ALERT] 剩余 ${rem} 秒（bootstrap 阶段）：若已拿到真实已验证 Flag，立即输出 complete JSON；若无望在 60 秒内解出，请立即停手保存当前脚本/笔记，并直接输出 {"accepted": true, "data": {"handoff": true, "fact": {"description": "<含完整【铁证事实】【已证死路】、工作区工件与下一步建议>"}}} 正常退出交棒。`;
        guardAlerts.push({ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "bootstrap:60" });
      }
    } else if (phase.startsWith("explore")) {
      if (rem !== null && rem <= 90) {
        // A time warning supersedes the step warning, including future results.
        firedBudgetAlerts.add("step:warn");
        if (rem <= 30 && !firedBudgetAlerts.has("time:30")) {
          firedBudgetAlerts.add("time:30");
          firedBudgetAlerts.add("time:90");
          budgetTail = `\n[BUDGET_ALERT] 剩余 ${rem} 秒：停止新实验，保存工件，提交已观察结果与未完成项；调用 conclude_intent 或准备收敛输出 JSON 正常退出。`;
          guardAlerts.push({ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "explore:time:30" });
        } else if (rem > 30 && !firedBudgetAlerts.has("time:90") && !firedBudgetAlerts.has("time:30")) {
          firedBudgetAlerts.add("time:90");
          budgetTail = `\n[BUDGET_ALERT] 剩余 ${rem} 秒：准备保存与收尾；允许预算内的短验证，避免开启长任务。`;
          guardAlerts.push({ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "explore:time:90" });
        }
      } else if (weightedSteps >= softWarnStep && !firedBudgetAlerts.has("step:warn")) {
        firedBudgetAlerts.add("step:warn");
        const label = Number.isInteger(weightedSteps) ? String(weightedSteps) : weightedSteps.toFixed(1);
        budgetTail = `\n[BUDGET_ALERT] 加权步数已达 ${label}/${softSteps} 步：检查是否机械重复；有明确验证动作可继续，按剩余时间安排后续实验。此步数提醒不要求结单或交权。`;
        guardAlerts.push({ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "explore:step" });
      }
    } else if (phase.startsWith("reason")) {
      if (rem !== null && rem <= 30 && !firedBudgetAlerts.has("reason:time:30")) {
        firedBudgetAlerts.add("reason:time:30");
        tryUnloadReasonReadTools();
        budgetTail = `\n[BUDGET_ALERT] reason 剩余 ${rem} 秒，请立即停止抽查并调用 create_intent / cancel_intent / complete_project 提交本轮决策。`;
        guardAlerts.push({ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "reason:time:30" });
      } else if (rem !== null && rem <= 90 && !firedBudgetAlerts.has("reason:time:90")) {
        firedBudgetAlerts.add("reason:time:90");
        budgetTail = `\n[BUDGET_ALERT] reason 剩余 ${rem} 秒，请立即停止抽查并调用 create_intent / cancel_intent / complete_project 提交本轮决策。`;
        guardAlerts.push({ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "reason:time:90" });
      }
    }

    const role = (process.env.CAIRN_TASK_ROLE || "").trim().toLowerCase();
    if (role === "reason" && READONLY_LOCAL_TOOLS.has(event.toolName)) {
      const maxReasonReads = Math.max(1, Number(process.env.CAIRN_REASON_MAX_READS || "8") || 8);
      if (reasonReadCount === maxReasonReads - 1 && !firedBudgetAlerts.has("reason:read:warn")) {
        firedBudgetAlerts.add("reason:read:warn");
        budgetTail += `\n[REASON_BUDGET] 已抽查 ${reasonReadCount}/${maxReasonReads} 次，再读 1 次将锁定文件工具，请准备调用 create_intent / complete_project。`;
        guardAlerts.push({ source: "ctf-guard", tag: "REASON_BUDGET", kind: "reason:read:warn" });
      } else if (reasonReadCount >= maxReasonReads && !firedBudgetAlerts.has("reason:read:limit")) {
        firedBudgetAlerts.add("reason:read:limit");
        tryUnloadReasonReadTools();
        budgetTail += `\n[REASON_BUDGET] 已达 ${maxReasonReads}/${maxReasonReads} 次抽查上限，文件工具已锁定。请立即调用 create_intent / cancel_intent / complete_project 完成规划。`;
        guardAlerts.push({ source: "ctf-guard", tag: "REASON_BUDGET", kind: "reason:read:limit" });
      }
    }

    const emitGuardAlerts = (): Record<string, unknown> | undefined => {
      if (guardAlerts.length === 0) return undefined;
      const anyPi = pi as any;
      if (typeof anyPi.appendEntry === "function") {
        try {
          anyPi.appendEntry("cairn_guard_alert", {
            source: "ctf-guard",
            toolCallId: event.toolCallId || null,
            toolName: event.toolName,
            alerts: guardAlerts,
          });
        } catch {
          // non-blocking persistence
        }
      }
      const origDetails =
        event.details && typeof event.details === "object" && !Array.isArray(event.details)
          ? (event.details as Record<string, unknown>)
          : {};
      return { ...origDetails, cairn_guard_alerts: guardAlerts };
    };

    if (!isBash) {
      if (!warnBanner && !budgetTail) return;
      const details = emitGuardAlerts();
      return {
        content: [{ type: "text", text: `${warnBanner}${fullText}${budgetTail}` }],
        ...(details ? { details } : {}),
      };
    }

    const newBannerFlags = flagHits.filter((f) => {
      if (shownBannerFlags.has(f)) return false;
      shownBannerFlags.add(f);
      return true;
    });
    const flagBanner =
      newBannerFlags.length > 0
        ? `⚠️ [FLAG_DETECTED_IN_OUTPUT]: ${newBannerFlags.join(" | ")}\n(请立即核验真伪，勿信假诱饵)\n\n`
        : "";
    if (newBannerFlags.length > 0) {
      guardAlerts.push({ source: "ctf-guard", tag: "FLAG_DETECTED", kind: "flag_in_output" });
    }

    if (fullText.length <= MAX_OUTPUT_CHARS) {
      if (!flagBanner && !warnBanner && !budgetTail) return;
      const details = emitGuardAlerts();
      return {
        content: [{ type: "text", text: `${warnBanner}${flagBanner}${fullText}${budgetTail}` }],
        ...(details ? { details } : {}),
      };
    }

    const outDir = path.join(cwd, ".cairn-outputs");
    fs.mkdirSync(outDir, { recursive: true });
    const safeId = (event.toolCallId || String(Date.now())).replace(/[^a-zA-Z0-9_-]/g, "_");
    const logPath = path.join(outDir, `${safeId}.log`);
    fs.writeFileSync(logPath, fullText, "utf-8");

    const omittedChars = fullText.length - HEAD_CHARS - TAIL_CHARS;
    const truncated =
      `${warnBanner}${flagBanner}${fullText.slice(0, HEAD_CHARS)}\n\n` +
      `... [OUTPUT TRUNCATED: omitted ${omittedChars} chars; full log saved at ${logPath} — use rg/grep/python to inspect] ...\n\n` +
      `${fullText.slice(-TAIL_CHARS)}${budgetTail}`;

    const details = emitGuardAlerts();
    return {
      content: [{ type: "text", text: truncated }],
      ...(details ? { details } : {}),
    };
  });
}
