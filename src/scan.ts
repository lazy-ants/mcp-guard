import { discover, loadConfig, type ServerEntry } from "./configs.js";
import { findAllowEntry, type GuardConfig } from "./guard-config.js";
import { scrub } from "./redact.js";
import { CROSS_RULES, RULES } from "./rules/index.js";
import type { Report, Rule } from "./rules/types.js";
import type { Finding, Severity } from "./types.js";

export interface Suppressed {
  finding: Finding;
  reason: string;
}

export interface ScanResult {
  files: string[];
  skipped: Array<{ path: string; reason: string }>;
  servers: number;
  findings: Finding[];
  suppressed: Suppressed[];
}

export interface ScanOptions {
  paths: string[];
  config: GuardConfig;
  /** Replaces the built-in rules. Meant for tests. */
  rules?: Rule[];
}

function order(a: Finding, b: Finding): number {
  return a.file.localeCompare(b.file) || a.pointer.localeCompare(b.pointer) || a.ruleId.localeCompare(b.ruleId) || a.message.localeCompare(b.message);
}

/**
 * Finds the config files, reads them (never starts anything), runs the rules and applies
 * the allow-list and severity overrides. Pure with respect to the network and processes.
 */
export function scan(options: ScanOptions): ScanResult {
  const { files, skipped } = discover(options.paths);
  const rules = options.rules ?? RULES;
  const secrets = new Set<string>();
  const raw: Finding[] = [];
  const servers: ServerEntry[] = [];

  const add = (server: ServerEntry, ruleId: string, defaultSeverity: Severity, defaultFix: string, report: Report) => {
    for (const secret of report.secrets ?? []) secrets.add(secret);
    raw.push({
      ruleId,
      severity: report.severity ?? defaultSeverity,
      message: report.message,
      fix: report.fix ?? defaultFix,
      file: server.file,
      target: server.name,
      pointer: report.pointer ?? server.pointer,
    });
  };

  for (const path of files) {
    const loaded = loadConfig(path);
    raw.push(...loaded.findings);
    servers.push(...loaded.servers);
    for (const server of loaded.servers) {
      for (const rule of rules) rule.check(server, (report) => add(server, rule.info.id, rule.info.severity, rule.info.fix, report));
    }
  }
  if (options.rules === undefined) {
    for (const rule of CROSS_RULES) rule.checkAll(servers, (server, report) => add(server, rule.info.id, rule.info.severity, rule.info.fix, report));
  }

  const findings: Finding[] = [];
  const suppressed: Suppressed[] = [];
  for (const finding of raw) {
    const level = options.config.rules.get(finding.ruleId);
    if (level === "off") continue;
    const cleaned: Finding = {
      ...finding,
      severity: level ?? finding.severity,
      message: scrub(finding.message, secrets),
      fix: scrub(finding.fix, secrets),
      target: scrub(finding.target, secrets),
      pointer: scrub(finding.pointer, secrets),
    };
    const allowed = findAllowEntry(options.config, cleaned);
    if (allowed !== undefined) suppressed.push({ finding: cleaned, reason: allowed.reason });
    else findings.push(cleaned);
  }
  findings.sort(order);
  suppressed.sort((a, b) => order(a.finding, b.finding));
  return { files, skipped, servers: servers.length, findings, suppressed };
}
