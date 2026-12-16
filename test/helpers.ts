import type { Pair, ServerEntry } from "../src/configs.js";
import type { Report, Rule } from "../src/rules/types.js";
import type { Severity } from "../src/types.js";

export interface ServerInput {
  name?: string;
  type?: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  envFile?: string;
  url?: string;
  headers?: Record<string, string>;
  oauth?: boolean;
  file?: string;
}

function toPairs(map: Record<string, string> | undefined, base: string): Pair[] {
  return Object.entries(map ?? {}).map(([key, value]) => ({ key, value, pointer: `${base}/${key}` }));
}

/** Builds a normalised server entry without going through a file. */
export function server(input: ServerInput): ServerEntry {
  const name = input.name ?? "srv";
  const pointer = `/mcpServers/${name}`;
  const remote = input.url !== undefined && input.command === undefined;
  return {
    name,
    file: input.file ?? ".mcp.json",
    pointer,
    kind: remote ? "remote" : "stdio",
    type: input.type,
    command: input.command,
    args: input.args ?? [],
    env: toPairs(input.env, `${pointer}/env`),
    envFile: input.envFile,
    url: input.url,
    headers: toPairs(input.headers, `${pointer}/headers`),
    hasOAuth: input.oauth ?? false,
  };
}

/** Runs one rule on one server and returns what it reported. */
export function run(rule: Rule, input: ServerInput): Array<Report & { severity: Severity }> {
  const reports: Array<Report & { severity: Severity }> = [];
  rule.check(server(input), (r) => reports.push({ ...r, severity: r.severity ?? rule.info.severity }));
  return reports;
}
