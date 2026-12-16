import { UsageError } from "./configs.js";
import { canonicalJson, sha256Hex } from "./canonical.js";
import { escapePointer } from "./configs.js";
import { InputError, isObject, parseJsonc, type JsonObject } from "./json.js";
import { coreHash, coreOf, metaHash, TOOL_LIST_LIMITS, type Tool } from "./tools.js";
import type { Finding, RuleInfo } from "./types.js";

export const LOCK_FORMAT = "mcp-guard-lock/1";
export const DEFAULT_LOCK_NAME = "mcp-guard.lock.json";

export interface LockedTool {
  hash: string;
  metaHash: string | null;
  description: unknown;
  inputSchema: unknown;
  hasDescription: boolean;
  hasInputSchema: boolean;
}

export interface Lock {
  format: typeof LOCK_FORMAT;
  tools: Map<string, LockedTool>;
}

const SOURCE = "https://modelcontextprotocol.io/specification/2026-07-28/server/tools";

export const VERIFY_RULES: RuleInfo[] = [
  {
    id: "tool-changed",
    severity: "error",
    summary: "A tool's name, description or input schema differs from the pinned one.",
    rationale:
      "The description and schema of a tool are text the model reads and acts on. A server can change them after you approved the tool (servers can announce list changes with `notifications/tools/list_changed`), so an approved server can later carry new instructions. This is the check behind the 'rug pull' warning: it compares a fresh `tools/list` result with the pinned hashes and shows what changed.",
    source: SOURCE,
    fix: "Read the diff. If the change is expected, review it like a code change and pin again; if not, stop using the server.",
  },
  {
    id: "tool-added",
    severity: "warn",
    summary: "The server offers a tool that was not pinned.",
    rationale: "A new tool is new capability and new text for the model to follow. It was never reviewed.",
    source: SOURCE,
    fix: "Review the new tool, then pin again.",
  },
  {
    id: "tool-removed",
    severity: "warn",
    summary: "A pinned tool is no longer offered.",
    rationale: "A removed tool can mean a renamed one that went through no review, or a server that changed in other ways.",
    source: SOURCE,
    fix: "Check why it disappeared, then pin again.",
  },
  {
    id: "tool-metadata-changed",
    severity: "info",
    summary: "Title, annotations, output schema or icons differ from the pinned ones.",
    rationale: "The specification tells clients to treat tool annotations as untrusted unless they come from a trusted server, so a change there is worth a look even though it is not part of the approved core.",
    source: SOURCE,
    fix: "Review the change, then pin again.",
  },
];

export function buildLock(tools: Tool[]): Lock {
  const map = new Map<string, LockedTool>();
  for (const tool of [...tools].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    map.set(tool.name, {
      hash: coreHash(tool),
      metaHash: metaHash(tool),
      description: tool.description,
      inputSchema: tool.inputSchema,
      hasDescription: tool.hasDescription,
      hasInputSchema: tool.hasInputSchema,
    });
  }
  return { format: LOCK_FORMAT, tools: map };
}

/** Deterministic text: tools sorted by name, keys in a fixed order, two-space indent, trailing newline. */
export function serializeLock(lock: Lock): string {
  // Null-prototype objects: a tool may legitimately be called "__proto__".
  const tools: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const [name, entry] of lock.tools) {
    const out: Record<string, unknown> = { hash: entry.hash, metaHash: entry.metaHash };
    if (entry.hasDescription) out["description"] = entry.description;
    if (entry.hasInputSchema) out["inputSchema"] = sortDeep(entry.inputSchema);
    tools[name] = out;
  }
  const document = {
    format: LOCK_FORMAT,
    algorithm: "sha256",
    canonicalization: "sorted keys, no whitespace, JSON.stringify scalars, no Unicode normalisation, hashed as UTF-8",
    hashed: "name, description, inputSchema",
    tools,
  };
  return `${JSON.stringify(document, null, 2)}\n`;
}

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (isObject(value)) {
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(value).sort()) out[key] = sortDeep(value[key]);
    return out;
  }
  return value;
}

export function parseLock(text: string, source: string): Lock {
  const fail = (message: string): never => {
    throw new UsageError(`${source}: ${message}`);
  };
  let root: unknown;
  try {
    root = parseJsonc(text, TOOL_LIST_LIMITS);
  } catch (error) {
    return fail(error instanceof InputError ? error.message : "could not be parsed.");
  }
  if (!isObject(root) || root["format"] !== LOCK_FORMAT) return fail(`not an ${LOCK_FORMAT} file.`);
  const tools = root["tools"];
  if (!isObject(tools)) return fail('"tools" must be an object.');
  const map = new Map<string, LockedTool>();
  for (const [name, raw] of Object.entries(tools)) {
    if (!isObject(raw)) return fail(`entry "${name.slice(0, 40)}" is not an object.`);
    const hash = raw["hash"];
    const meta = raw["metaHash"];
    if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) return fail(`entry "${name.slice(0, 40)}" has no valid hash.`);
    if (meta !== null && (typeof meta !== "string" || !/^[0-9a-f]{64}$/.test(meta))) return fail(`entry "${name.slice(0, 40)}" has an invalid metaHash.`);
    const entry: LockedTool = {
      hash,
      metaHash: meta,
      description: raw["description"],
      inputSchema: raw["inputSchema"],
      hasDescription: Object.hasOwn(raw, "description"),
      hasInputSchema: Object.hasOwn(raw, "inputSchema"),
    };
    // The stored text is what the diff shows, so it has to be the text the hash was made from.
    const recomputed = sha256Hex(canonicalJson(coreOf({ name, description: entry.description, inputSchema: entry.inputSchema, meta: Object.create(null) as JsonObject, hasDescription: entry.hasDescription, hasInputSchema: entry.hasInputSchema })));
    if (recomputed !== hash) return fail(`entry "${name.slice(0, 40)}" does not match its own hash; the lock file was edited by hand or is damaged.`);
    map.set(name, entry);
  }
  return { format: LOCK_FORMAT, tools: map };
}

const CONTEXT = 24;
const MAX_SNIPPET = 160;

function clip(text: string): string {
  const chars = [...text];
  return chars.length > MAX_SNIPPET ? `${chars.slice(0, MAX_SNIPPET).join("")}… (${chars.length} characters)` : text;
}

/** Shows what changed between two strings: the common start and end are cut away. */
export function diffText(before: string, after: string): string[] {
  const a = [...before];
  const b = [...after];
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  const lead = start > CONTEXT ? `…${a.slice(start - CONTEXT, start).join("")}` : a.slice(0, start).join("");
  const tailA = a.slice(endA);
  const tail = tailA.length > CONTEXT ? `${tailA.slice(0, CONTEXT).join("")}…` : tailA.join("");
  return [`- ${lead}${clip(a.slice(start, endA).join(""))}${tail}`, `+ ${lead}${clip(b.slice(start, endB).join(""))}${tail}`];
}

function short(value: unknown): string {
  const text = value === undefined ? "(absent)" : canonicalJson(value);
  return text.length > 100 ? `${text.slice(0, 100)}…` : text;
}

/** Equality that also accepts "absent" (undefined) on either side. */
function same(a: unknown, b: unknown): boolean {
  if (a === undefined || b === undefined) return a === b;
  return canonicalJson(a) === canonicalJson(b);
}

/** Lists the differences between two JSON values as pointer-level lines. */
export function diffJson(before: unknown, after: unknown, pointer = ""): string[] {
  if (same(before, after)) return [];
  if (isObject(before) && isObject(after)) {
    const lines: string[] = [];
    for (const key of [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()) {
      const at = `${pointer}/${escapePointer(key)}`;
      if (!Object.hasOwn(before, key)) lines.push(`+ ${at}: ${short(after[key])}`);
      else if (!Object.hasOwn(after, key)) lines.push(`- ${at}: ${short(before[key])}`);
      else lines.push(...diffJson(before[key], after[key], at));
    }
    return lines;
  }
  if (Array.isArray(before) && Array.isArray(after)) {
    const lines: string[] = [];
    for (let i = 0; i < Math.max(before.length, after.length); i++) {
      const at = `${pointer}/${i}`;
      if (i >= before.length) lines.push(`+ ${at}: ${short(after[i])}`);
      else if (i >= after.length) lines.push(`- ${at}: ${short(before[i])}`);
      else lines.push(...diffJson(before[i], after[i], at));
    }
    return lines;
  }
  if (typeof before === "string" && typeof after === "string") {
    const [minus, plus] = diffText(before, after);
    return [`~ ${pointer || "/"}`, `    ${minus}`, `    ${plus}`];
  }
  return [`~ ${pointer || "/"}: ${short(before)} -> ${short(after)}`];
}

const MAX_DIFF_LINES = 40;

function limit(lines: string[]): string {
  if (lines.length <= MAX_DIFF_LINES) return lines.join("\n");
  return `${lines.slice(0, MAX_DIFF_LINES).join("\n")}\n… ${lines.length - MAX_DIFF_LINES} more line(s)`;
}

/** Compares a fresh tool list with the lock. */
export function verifyTools(tools: Tool[], lock: Lock, file: string): Finding[] {
  const findings: Finding[] = [];
  const info = (id: string) => VERIFY_RULES.find((r) => r.id === id) as RuleInfo;
  const make = (ruleId: string, name: string, message: string, pointer: string, detail?: string): Finding => ({
    ruleId,
    severity: info(ruleId).severity,
    message,
    fix: info(ruleId).fix,
    file,
    target: name,
    pointer,
    ...(detail !== undefined ? { detail } : {}),
  });
  const current = new Map(tools.map((t) => [t.name, t]));
  for (const tool of [...tools].sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const pointer = `/tools/${escapePointer(tool.name)}`;
    const locked = lock.tools.get(tool.name);
    if (locked === undefined) {
      findings.push(make("tool-added", tool.name, `Tool "${tool.name}" was not in the pinned list.`, pointer));
      continue;
    }
    if (coreHash(tool) !== locked.hash) {
      const detail: string[] = [];
      if (tool.hasDescription !== locked.hasDescription || !same(tool.description, locked.description)) {
        detail.push("description changed:");
        if (typeof locked.description === "string" && typeof tool.description === "string") detail.push(...diffText(locked.description, tool.description).map((l) => `  ${l}`));
        else detail.push(`  ${short(locked.description)} -> ${short(tool.description)}`);
      }
      if (tool.hasInputSchema !== locked.hasInputSchema || !same(tool.inputSchema, locked.inputSchema)) {
        detail.push("input schema changed:");
        detail.push(...diffJson(locked.inputSchema, tool.inputSchema).map((l) => `  ${l}`));
      }
      findings.push(make("tool-changed", tool.name, `Tool "${tool.name}" no longer matches its pinned definition.`, `${pointer}${detail[0]?.startsWith("description") ? "/description" : "/inputSchema"}`, limit(detail)));
      continue;
    }
    if (metaHash(tool) !== locked.metaHash) {
      findings.push(make("tool-metadata-changed", tool.name, `Tool "${tool.name}" has a different title, annotations, output schema or icons.`, pointer));
    }
  }
  for (const name of lock.tools.keys()) {
    if (!current.has(name)) findings.push(make("tool-removed", name, `Pinned tool "${name}" is no longer offered.`, `/tools/${escapePointer(name)}`));
  }
  return findings;
}
