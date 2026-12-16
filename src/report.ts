import { VERSION } from "./version.js";
import { atLeast, type Finding, type Severity } from "./types.js";

export interface SuppressedFinding {
  finding: Finding;
  reason: string;
}

/** What every command hands to the formatters. */
export interface Output {
  command: "scan" | "verify" | "lint-tools";
  /** Files that were read. */
  files: string[];
  skipped: Array<{ path: string; reason: string }>;
  /** Extra facts for the header, for example the number of servers. */
  stats: string;
  findings: Finding[];
  suppressed: SuppressedFinding[];
}

export interface Summary {
  error: number;
  warn: number;
  info: number;
  suppressed: number;
}

export function summarise(output: Output): Summary {
  const summary: Summary = { error: 0, warn: 0, info: 0, suppressed: output.suppressed.length };
  for (const finding of output.findings) summary[finding.severity]++;
  return summary;
}

/** 1 when any finding reaches the threshold, otherwise 0. */
export function exitCodeFor(output: Output, failOn: Severity): 0 | 1 {
  return output.findings.some((f) => atLeast(f.severity, failOn)) ? 1 : 0;
}

/**
 * Text that came from a scanned file (server names, tool names, descriptions) is untrusted.
 * Control characters could move the cursor, recolour the terminal or hide text, and bidi
 * controls could reorder it, so they are shown as visible escapes instead.
 */
export function printable(text: string, keepNewlines = false): string {
  let out = "";
  for (const ch of text) {
    const code = ch.codePointAt(0) as number;
    if (ch === "\n" && keepNewlines) out += ch;
    else if (ch === "\t") out += "  ";
    else if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) out += `\\x${code.toString(16).padStart(2, "0")}`;
    else if ((code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2060 && code <= 0x2064) || (code >= 0x2066 && code <= 0x2069) || code === 0xfeff || code === 0xad || (code >= 0xe0000 && code <= 0xe007f)) {
      out += `\\u{${code.toString(16)}}`;
    } else out += ch;
  }
  return out;
}

const LABEL: Record<Severity, string> = { error: "error", warn: "warn ", info: "info " };

export function formatTable(output: Output): string {
  const lines: string[] = [];
  lines.push(`mcp-guard ${VERSION} · ${output.command} · ${output.stats}`);
  for (const skipped of output.skipped) lines.push(`skipped ${printable(skipped.path)}: ${printable(skipped.reason)}`);
  const byFile = new Map<string, Finding[]>();
  for (const finding of output.findings) {
    const list = byFile.get(finding.file);
    if (list === undefined) byFile.set(finding.file, [finding]);
    else list.push(finding);
  }
  for (const [file, findings] of byFile) {
    lines.push("", printable(file));
    for (const f of findings) {
      lines.push(`  ${LABEL[f.severity]}  ${f.ruleId}  ${printable(f.target)}  ${printable(f.pointer)}`);
      lines.push(`         ${printable(f.message)}`);
      if (f.detail !== undefined) for (const line of printable(f.detail, true).split("\n")) lines.push(`         ${line}`);
      lines.push(`         fix: ${printable(f.fix)}`);
    }
  }
  const s = summarise(output);
  lines.push("");
  if (output.findings.length > 0) lines.push(`${s.error} error(s), ${s.warn} warning(s), ${s.info} info`);
  else if (output.command === "scan" && output.files.length === 0) lines.push("No MCP config files were found, so nothing was checked. Pass a path to a config file to read it.");
  else lines.push(`No findings in ${output.stats}.`);
  if (s.suppressed > 0) lines.push(`${s.suppressed} finding(s) allowed by the config (see --json for the reasons).`);
  return `${lines.join("\n")}\n`;
}

export function formatJson(output: Output): string {
  return `${JSON.stringify(
    {
      tool: "mcp-guard",
      version: VERSION,
      command: output.command,
      files: output.files,
      skipped: output.skipped,
      summary: summarise(output),
      findings: output.findings,
      suppressed: output.suppressed.map((s) => ({ ...s.finding, reason: s.reason })),
    },
    null,
    2,
  )}\n`;
}

function escapeData(text: string): string {
  return text.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeProperty(text: string): string {
  return escapeData(text).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

/** GitHub Actions workflow commands, one annotation per finding. */
export function formatGithub(output: Output): string {
  const lines = output.findings.map((f) => {
    const level = f.severity === "error" ? "error" : f.severity === "warn" ? "warning" : "notice";
    const body = `${f.message} (${f.target} ${f.pointer}) Fix: ${f.fix}${f.detail !== undefined ? `\n${f.detail}` : ""}`;
    return `::${level} file=${escapeProperty(printable(f.file))},title=${escapeProperty(f.ruleId)}::${escapeData(printable(body, true))}`;
  });
  return lines.length === 0 ? "" : `${lines.join("\n")}\n`;
}
