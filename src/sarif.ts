import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { printable, type Output } from "./report.js";
import { VERSION } from "./version.js";
import type { Finding, RuleInfo, Severity } from "./types.js";

const LEVEL: Record<Severity, "error" | "warning" | "note"> = { error: "error", warn: "warning", info: "note" };
const INFORMATION_URI = "https://github.com/lazy-ants/mcp-guard";

/** A relative path becomes a relative URI; an absolute one becomes a file URI. */
export function artifactUri(file: string): string {
  const normal = file.replace(/\\/g, "/");
  if (isAbsolute(file) || /^[A-Za-z]:\//.test(normal)) return pathToFileURL(file).href;
  return normal.split("/").map((part) => encodeURIComponent(part)).join("/");
}

/** Stable across runs and unaffected by message wording, so alerts are not reopened by rewording. */
export function fingerprintOf(finding: Finding): string {
  return createHash("sha256").update([finding.ruleId, finding.file, finding.target, finding.pointer].join("\u0000")).digest("hex");
}

function resultOf(finding: Finding, ruleIndex: number, reason: string | undefined) {
  return {
    ruleId: finding.ruleId,
    ...(ruleIndex >= 0 ? { ruleIndex } : {}),
    level: LEVEL[finding.severity],
    message: { text: printable(`${finding.message} Fix: ${finding.fix}${finding.detail !== undefined ? `\n${finding.detail}` : ""}`, true) },
    locations: [
      {
        physicalLocation: { artifactLocation: { uri: artifactUri(finding.file) } },
        logicalLocations: [{ name: printable(finding.target), fullyQualifiedName: printable(finding.pointer), kind: "member" }],
      },
    ],
    partialFingerprints: { "mcpGuard/v1": fingerprintOf(finding) },
    ...(reason !== undefined ? { suppressions: [{ kind: "external", justification: reason }] } : {}),
  };
}

/** SARIF 2.1.0. Locations are JSON pointers (logical locations); the files have no line numbers here. */
export function formatSarif(output: Output, rules: RuleInfo[]): string {
  const index = new Map(rules.map((rule, i) => [rule.id, i]));
  const used = new Set([...output.findings, ...output.suppressed.map((s) => s.finding)].map((f) => f.file));
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-guard",
            version: VERSION,
            informationUri: INFORMATION_URI,
            rules: rules.map((rule) => ({
              id: rule.id,
              name: rule.id,
              shortDescription: { text: rule.summary },
              fullDescription: { text: rule.rationale },
              help: { text: `${rule.fix}${rule.source === "heuristic" ? "" : ` Source: ${rule.source}`}` },
              ...(rule.source.startsWith("https://") ? { helpUri: rule.source } : {}),
              defaultConfiguration: { level: LEVEL[rule.severity] },
            })),
          },
        },
        artifacts: [...used].sort().map((file) => ({ location: { uri: artifactUri(file) } })),
        results: [
          ...output.findings.map((f) => resultOf(f, index.get(f.ruleId) ?? -1, undefined)),
          ...output.suppressed.map((s) => resultOf(s.finding, index.get(s.finding.ruleId) ?? -1, s.reason)),
        ],
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
