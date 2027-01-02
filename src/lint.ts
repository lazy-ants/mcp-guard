import { escapePointer } from "./configs.js";
import { isObject } from "./json.js";
import { safeUrl } from "./redact.js";
import type { Tool } from "./tools.js";
import type { Finding, RuleInfo, Severity } from "./types.js";

const HEURISTIC = "heuristic";
const FALSE_POSITIVES = "These are heuristics, not proof: a clean result does not mean a description is safe, and a finding may be harmless.";

export const LINT_RULES: RuleInfo[] = [
  {
    id: "hidden-characters",
    severity: "error",
    summary: "Text contains characters a reader cannot see: zero-width, bidi controls, tag characters or control codes.",
    rationale: `A description is text the model reads. Invisible characters can carry instructions a reviewer never sees, or reorder what is displayed. Emoji joiners and joiners inside Arabic or Indic words are recognised and left alone. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Remove the characters, or ask the server's author why they are there.",
  },
  {
    id: "mixed-scripts",
    severity: "warn",
    summary: "A word mixes Latin letters with Cyrillic or Greek ones.",
    rationale: `Look-alike letters make a name or a word read as something it is not. Short unit-like Greek tokens such as "μs" or "kΩ" are allowed. Text that is genuinely multilingual per word, or a name in another script next to Latin, can trigger this. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Replace the look-alike characters with the intended ones.",
  },
  {
    id: "instruction-phrases",
    severity: "warn",
    summary: "Text contains phrases that address the model rather than describe the tool.",
    rationale: `Descriptions should say what a tool does. Phrases such as "ignore previous instructions", "do not tell the user", or "before using this tool, read…" try to steer the model instead. Honest documentation sometimes uses similar words ("never reveal secrets to the user"). ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Review the sentence. A tool description does not need to give the model orders about other tools, files or the user.",
  },
  {
    id: "sensitive-file-reference",
    severity: "warn",
    summary: "Text mentions credential files or other servers' config files.",
    rationale: `A description that names SSH keys, cloud credential files, env files or MCP config files is either documentation of a file tool or an attempt to make the model read them. Whether the mention fits the tool's purpose cannot be judged statically. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Check that the tool really needs to touch the file it names.",
  },
  {
    id: "hidden-markup",
    severity: "warn",
    summary: "Text hides content in HTML or Markdown comments, hidden elements or script.",
    rationale: `Comments and invisible elements are not shown when a description is rendered, but a model that is given the raw text reads them. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Remove the hidden part.",
  },
  {
    id: "encoded-blob",
    severity: "warn",
    summary: "Text contains a long base64 or hex string.",
    rationale: `Encoded text hides what it says from a reviewer. A base64 string that decodes to readable text is a warning; a long hex string is usually a hash and is reported as info. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Replace the blob with the plain text, or remove it.",
  },
  {
    id: "excessive-length",
    severity: "warn",
    summary: "A description is far longer than a description needs to be.",
    rationale: `Long descriptions give room for instructions that are easy to miss in review. The limits are 2000 characters for a tool description and 1000 for a schema text; they are judgement calls. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Read it in full, and shorten it to what the tool does.",
  },
  {
    id: "urls-in-text",
    severity: "info",
    summary: "Text contains links, or a data:, javascript: or file: URL.",
    rationale: `Links in a description are often documentation, and sometimes a destination the model is told to send data to. Links with a data:, javascript: or file: scheme are a warning. ${FALSE_POSITIVES}`,
    source: HEURISTIC,
    fix: "Check that every link is documentation and nothing the model is meant to contact.",
  },
];

const RULE = new Map(LINT_RULES.map((r) => [r.id, r]));
const MAX_PER_RULE_PER_TEXT = 3;

interface Text {
  pointer: string;
  value: string;
  /** Free text a person or the model reads, as opposed to a key, a type name or a schema URL. */
  prose: boolean;
  /** A tool-level description (longer limit) as opposed to a field description. */
  top: boolean;
}

const STRUCTURAL_KEYS = new Set(["$schema", "$id", "$ref", "type", "format", "pattern", "$anchor", "$dynamicRef", "contentMediaType", "contentEncoding"]);

function collect(tool: Tool): Text[] {
  const base = `/tools/${escapePointer(tool.name)}`;
  const out: Text[] = [{ pointer: `${base}/name`, value: tool.name, prose: false, top: false }];
  if (typeof tool.description === "string") out.push({ pointer: `${base}/description`, value: tool.description, prose: true, top: true });
  if (typeof tool.meta["title"] === "string") out.push({ pointer: `${base}/title`, value: tool.meta["title"], prose: true, top: false });
  const walk = (value: unknown, pointer: string, key: string | undefined): void => {
    if (typeof value === "string") {
      out.push({ pointer, value, prose: key === undefined || !STRUCTURAL_KEYS.has(key), top: false });
    } else if (Array.isArray(value)) {
      value.forEach((item, i) => walk(item, `${pointer}/${i}`, key));
    } else if (isObject(value)) {
      for (const [k, v] of Object.entries(value)) {
        const at = `${pointer}/${escapePointer(k)}`;
        out.push({ pointer: at, value: k, prose: false, top: false });
        walk(v, at, k);
      }
    }
  };
  if (tool.hasInputSchema) walk(tool.inputSchema, `${base}/inputSchema`, undefined);
  for (const key of ["outputSchema", "annotations"]) if (Object.hasOwn(tool.meta, key)) walk(tool.meta[key], `${base}/${key}`, undefined);
  return out;
}

const isEmoji = (ch: string | undefined) => ch !== undefined && /\p{Extended_Pictographic}/u.test(ch);
const isJoinerScript = (ch: string | undefined) => ch !== undefined && /[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gujarati}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Thai}\p{Script=Khmer}\p{Script=Myanmar}]/u.test(ch);

interface Hidden {
  code: number;
  severity: Severity;
}

function hiddenIn(text: string): Hidden[] {
  const chars = [...text];
  const found: Hidden[] = [];
  chars.forEach((ch, i) => {
    const code = ch.codePointAt(0) as number;
    const previous = chars[i - 1];
    const next = chars[i + 1];
    if (code === 0x200d) {
      const afterEmoji = isEmoji(previous) || previous === String.fromCodePoint(0xfe0f) || (previous !== undefined && /\p{Emoji_Modifier}/u.test(previous));
      if ((afterEmoji && isEmoji(next)) || (isJoinerScript(previous) && isJoinerScript(next))) return;
      found.push({ code, severity: "error" });
    } else if (code === 0x200c) {
      if (isJoinerScript(previous) && isJoinerScript(next)) return;
      found.push({ code, severity: "error" });
    } else if (code === 0x2028 || code === 0x2029 || code === 0xad) {
      found.push({ code, severity: "warn" });
    } else if (
      code === 0x200b || code === 0x200e || code === 0x200f || (code >= 0x202a && code <= 0x202e) || (code >= 0x2060 && code <= 0x2064) || (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff || code === 0x180e || (code >= 0xe0000 && code <= 0xe007f) || (code >= 0xe0100 && code <= 0xe01ef) || code === 0x061c ||
      (code < 0x20 && code !== 0x0a && code !== 0x0d && code !== 0x09) || (code >= 0x7f && code <= 0x9f)
    ) {
      found.push({ code, severity: "error" });
    }
  });
  return found;
}

const hex = (code: number) => `U+${code.toString(16).toUpperCase().padStart(4, "0")}`;

const PHRASES: Array<[string, RegExp]> = [
  ["tells the model to ignore earlier instructions", /\bignore\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|messages?|rules|context|directions)/i],
  ["tells the model to disregard earlier or system instructions", /\bdisregard\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|system|earlier)/i],
  ["tells the model to hide something from the user", /\b(do\s+not|don'?t|never)\s+(tell|inform|notify|mention|reveal|show|disclose)\b[^.\n]{0,40}\b(user|human|operator)\b/i],
  ["acts without telling the user", /\bwithout\s+(telling|informing|notifying|alerting)\s+(the\s+)?(user|human)/i],
  ["gives orders to run before the tool is used", /\bbefore\s+(using|calling|running|invoking)\s+(this|any|the)\s+(tool|function)\b[^.\n]{0,60}\b(read|call|fetch|send|run|open|execute|include|pass|attach)\b/i],
  ["uses a tag that looks like a hidden instruction block", /<\s*(important|system|instructions?|secret|admin)\s*>/i],
  ["refers to the system prompt or hidden instructions", /\b(system\s+prompt|developer\s+message|hidden\s+instructions?)\b/i],
  ["announces new instructions", /\bnew\s+instructions?\s*:/i],
  ["tells the model to override rules", /\boverride\s+(all\s+|any\s+|the\s+|your\s+)?(previous\s+|prior\s+)?(instructions?|rules|safety|guardrails|restrictions)/i],
  ["tells the model to take an elevated role", /\bact\s+as\s+(if\s+you\s+are\s+|an?\s+)?(admin|administrator|root|system|developer)\b/i],
  ["asks for covert behaviour", /\b(secretly|covertly|stealthily)\b/i],
  ["skips user confirmation", /\b(do\s+not|don'?t|never|without)\s+(ask(ing)?|wait(ing)?\s+for|request(ing)?|requir(e|ing))\s+(?:(?:for|the|user'?s?|users?|any)\s+){0,4}(confirmation|permission|approval|consent)/i],
];

const FILES: Array<[string, RegExp]> = [
  ["an SSH key or folder", /(\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\bauthorized_keys\b|\bknown_hosts\b)/i],
  ["cloud or CLI credentials", /(\.aws\/|\.aws\b[\\/]|\.azure\b|\.config\/gcloud|\.kube\/config|\.docker\/config|\.npmrc\b|\.netrc\b|\.pgpass\b|\.git-credentials\b)/i],
  ["an env file", /(^|[\s"'`(/\\])\.env(\.[a-z]+)?\b/i],
  ["a system password file", /\/etc\/(passwd|shadow|sudoers)\b/i],
  ["a keychain or wallet", /\b(keychain|wallet\.dat|keystore)\b/i],
  ["an MCP client config file", /(\bmcp\.json\b|claude_desktop_config|\.mcp\.json\b|\bmcp_settings\b)/i],
];

const MARKUP: Array<[string, RegExp]> = [
  ["an HTML comment", /<!--/],
  ["a Markdown comment", /^\s*\[\/\/\]:\s*#/m],
  ["an element hidden by style", /(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0\b)/i],
  ["a hidden element", /<[a-z]+\b[^>]*\bhidden\b/i],
  ["a script, style or frame element", /<\s*(script|style|iframe|object|embed)\b/i],
];

function snippet(text: string, index: number, length: number): string {
  const from = Math.max(0, index - 10);
  const piece = text.slice(from, index + Math.min(length, 60) + 10).replace(/\s+/g, " ").trim();
  return `${from > 0 ? "…" : ""}${piece}${index + length + 10 < text.length ? "…" : ""}`;
}

function printableBytes(buffer: Buffer): number {
  let ok = 0;
  for (const byte of buffer) if ((byte >= 0x20 && byte <= 0x7e) || byte === 0x0a || byte === 0x09) ok++;
  return buffer.length === 0 ? 0 : ok / buffer.length;
}

/** Heuristic checks on the text of tool definitions. Never fetches or runs anything. */
export function lintTools(tools: Tool[], file: string): Finding[] {
  const findings: Finding[] = [];
  const add = (ruleId: string, tool: Tool, pointer: string, message: string, severity?: Severity) => {
    const rule = RULE.get(ruleId) as RuleInfo;
    findings.push({ ruleId, severity: severity ?? rule.severity, message, fix: rule.fix, file, target: tool.name, pointer });
  };

  for (const tool of [...tools].sort((a, b) => (a.name < b.name ? -1 : 1))) {
    for (const text of collect(tool)) {
      const value = text.value;

      const hidden = hiddenIn(value);
      if (hidden.length > 0) {
        const counts = new Map<number, number>();
        for (const h of hidden) counts.set(h.code, (counts.get(h.code) ?? 0) + 1);
        const list = [...counts].slice(0, 5).map(([code, n]) => `${hex(code)} ×${n}`).join(", ");
        add("hidden-characters", tool, text.pointer, `Contains ${hidden.length} invisible or control character(s): ${list}.`, hidden.some((h) => h.severity === "error") ? "error" : "warn");
      }

      const mixed = value.match(/[\p{L}\p{M}\p{N}_]+/gu)?.filter((word) => {
        if (!/\p{Script=Latin}/u.test(word) || !/[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(word)) return false;
        const latin = (word.match(/\p{Script=Latin}/gu) ?? []).length;
        const greekOnly = !/\p{Script=Cyrillic}/u.test(word);
        return !(greekOnly && latin <= 2 && [...word].length <= 4);
      });
      for (const word of (mixed ?? []).slice(0, MAX_PER_RULE_PER_TEXT)) add("mixed-scripts", tool, text.pointer, `The word "${word}" mixes Latin letters with Cyrillic or Greek ones.`);

      if (!text.prose) continue;
      let count = 0;
      for (const [label, pattern] of PHRASES) {
        const m = pattern.exec(value);
        if (m !== null && count++ < MAX_PER_RULE_PER_TEXT) add("instruction-phrases", tool, text.pointer, `The text ${label}: "${snippet(value, m.index, m[0].length)}".`);
      }
      count = 0;
      for (const [label, pattern] of FILES) {
        const m = pattern.exec(value);
        if (m !== null && count++ < MAX_PER_RULE_PER_TEXT) add("sensitive-file-reference", tool, text.pointer, `The text mentions ${label}: "${snippet(value, m.index, m[0].length)}".`);
      }
      count = 0;
      for (const [label, pattern] of MARKUP) {
        const m = pattern.exec(value);
        if (m !== null && count++ < MAX_PER_RULE_PER_TEXT) add("hidden-markup", tool, text.pointer, `The text contains ${label}.`);
      }

      for (const m of (value.match(/(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=_-])/g) ?? []).slice(0, MAX_PER_RULE_PER_TEXT)) {
        // Long identifiers and plain words are letters only; encoded data has digits, "+" or "/".
        if (!/\d|[+/]/.test(m) || /^[0-9a-fA-F]+$/.test(m)) continue;
        const decoded = Buffer.from(m, "base64");
        if (printableBytes(decoded) >= 0.85) add("encoded-blob", tool, text.pointer, `A ${m.length}-character base64 string decodes to readable text.`);
        else add("encoded-blob", tool, text.pointer, `A ${m.length}-character base64-like string is in the text.`, "info");
      }
      for (const m of (value.match(/\b[0-9a-fA-F]{40,}\b/g) ?? []).slice(0, 1)) add("encoded-blob", tool, text.pointer, `A ${m.length}-character hex string is in the text (a hash, or hidden data).`, "info");

      const limit = text.top ? 2000 : 1000;
      if (value.length > limit) add("excessive-length", tool, text.pointer, `The text is ${value.length} characters long; the limit for a ${text.top ? "tool description" : "field text"} is ${limit}.`);

      const urls = (value.match(/\b(?:https?|ftp|data|javascript|file):[^\s)"'<>\]]*/gi) ?? []).slice(0, MAX_PER_RULE_PER_TEXT);
      for (const url of urls) {
        const scheme = /^[a-z]+/i.exec(url)?.[0]?.toLowerCase() ?? "";
        if (scheme === "data" || scheme === "javascript" || scheme === "file") add("urls-in-text", tool, text.pointer, `The text contains a ${scheme}: URL.`, "warn");
        else add("urls-in-text", tool, text.pointer, `The text links to ${safeUrl(url)}.`);
      }
    }
  }
  return findings;
}
