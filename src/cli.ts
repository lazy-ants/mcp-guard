import { readFileSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { catalog, catalogIds } from "./catalog.js";
import { UsageError } from "./configs.js";
import { loadGuardConfig, suggest, type GuardConfig } from "./guard-config.js";
import { lintTools } from "./lint.js";
import { buildLock, DEFAULT_LOCK_NAME, parseLock, serializeLock, verifyTools } from "./lock.js";
import { exitCodeFor, formatGithub, formatJson, formatTable, printable, type Output } from "./report.js";
import { formatSarif } from "./sarif.js";
import { applyGuardConfig, scan } from "./scan.js";
import { readToolList, TOOL_LIST_LIMITS } from "./tools.js";
import { isSeverity, type Severity } from "./types.js";
import { VERSION } from "./version.js";

export interface Io {
  out(text: string): void;
  err(text: string): void;
  readStdin(): string;
  cwd(): string;
}

const USAGE = `mcp-guard ${VERSION}: a static, offline checker for MCP client configs and tool definitions.
It reads files. It never starts, connects to or runs an MCP server, and makes no network calls.

Usage:
  mcp-guard scan [paths...]        Check MCP client config files (default: the current directory)
  mcp-guard pin <tools.json>       Write a lock file with a SHA-256 per tool (from a saved tools/list result)
  mcp-guard verify <tools.json>    Compare a saved tools/list result with the lock file
  mcp-guard lint-tools <tools.json>  Look for hidden or steering text in tool definitions
  mcp-guard rules                  List every rule
  mcp-guard explain <rule-id>      Explain one rule

Options:
  --format <table|json|sarif|github>   Output format (default: table); --json and --sarif are shortcuts
  --fail-on <error|warn|info>          Exit 1 at or above this severity (default: error; warn for verify)
  --config <file>                      Config file (default: .mcp-guard.json in the current directory, if present)
  --lock <file>                        Lock file for verify (default: ${DEFAULT_LOCK_NAME})
  --out <file>                         Lock file written by pin (default: ${DEFAULT_LOCK_NAME})
  --force                              Let pin overwrite an existing lock file
  --require-files                      scan: exit 2 when no config file is found, so a moved config cannot pass silently
  --version, --help

Use "-" as the tools file to read it from standard input.
Exit codes: 0 no findings at or above the threshold, 1 findings, 2 usage or input error.
`;

type Format = "table" | "json" | "sarif" | "github";

interface Options {
  command: string | undefined;
  args: string[];
  format: Format | undefined;
  failOn: Severity | undefined;
  config: string | undefined;
  lock: string | undefined;
  out: string | undefined;
  force: boolean;
  requireFiles: boolean;
  help: boolean;
  version: boolean;
}

const VALUE_FLAGS = new Set(["--format", "--fail-on", "--config", "--lock", "--out"]);
const BOOLEAN_FLAGS = new Set(["--json", "--sarif", "--force", "--require-files", "--help", "-h", "--version", "-v"]);
const ALL_FLAGS = [...VALUE_FLAGS, ...BOOLEAN_FLAGS];
const COMMANDS = ["scan", "pin", "verify", "lint-tools", "rules", "explain"];

export function parseOptions(argv: string[]): Options {
  const options: Options = { command: undefined, args: [], format: undefined, failOn: undefined, config: undefined, lock: undefined, out: undefined, force: false, requireFiles: false, help: false, version: false };
  let shortcut: Format | undefined;
  let rest = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (rest || !arg.startsWith("-") || arg === "-") {
      if (options.command === undefined && arg !== "-") options.command = arg;
      else options.args.push(arg);
      continue;
    }
    if (arg === "--") {
      rest = true;
      continue;
    }
    const eq = arg.indexOf("=");
    const name = eq > 0 ? arg.slice(0, eq) : arg;
    let value = eq > 0 ? arg.slice(eq + 1) : undefined;
    if (!VALUE_FLAGS.has(name) && !BOOLEAN_FLAGS.has(name)) throw new UsageError(`Unknown option ${printable(name)}.${suggest(name, ALL_FLAGS)}`);
    if (VALUE_FLAGS.has(name)) {
      if (value === undefined) {
        value = argv[++i];
        if (value === undefined) throw new UsageError(`Option ${name} needs a value.`);
      }
      if (name === "--format") {
        if (value !== "table" && value !== "json" && value !== "sarif" && value !== "github") throw new UsageError(`--format must be table, json, sarif or github.`);
        options.format = value;
      } else if (name === "--fail-on") {
        if (!isSeverity(value)) throw new UsageError(`--fail-on must be error, warn or info.`);
        options.failOn = value;
      } else if (name === "--config") options.config = value;
      else if (name === "--lock") options.lock = value;
      else options.out = value;
      continue;
    }
    if (value !== undefined) throw new UsageError(`Option ${name} does not take a value.`);
    if (name === "--json" || name === "--sarif") {
      const wanted: Format = name === "--json" ? "json" : "sarif";
      if (shortcut !== undefined && shortcut !== wanted) throw new UsageError("Use only one of --json and --sarif.");
      shortcut = wanted;
    } else if (name === "--force") options.force = true;
    else if (name === "--require-files") options.requireFiles = true;
    else if (name === "--help" || name === "-h") options.help = true;
    else options.version = true;
  }
  if (shortcut !== undefined) {
    if (options.format !== undefined && options.format !== shortcut) throw new UsageError("--format conflicts with --json/--sarif.");
    options.format = shortcut;
  }
  return options;
}

function render(output: Output, format: Format): string {
  switch (format) {
    case "json":
      return formatJson(output);
    case "sarif":
      return formatSarif(output, catalog());
    case "github":
      return formatGithub(output);
    default:
      return formatTable(output);
  }
}

function readTools(arg: string | undefined, io: Io): { text: string; file: string } {
  if (arg === undefined) throw new UsageError("Missing the tools file. Pass a saved tools/list result, or - for standard input.");
  if (arg === "-") return { text: io.readStdin(), file: "<stdin>" };
  const path = resolve(io.cwd(), arg);
  try {
    if (statSync(path).size > TOOL_LIST_LIMITS.maxBytes) throw new UsageError(`${arg}: file is larger than ${TOOL_LIST_LIMITS.maxBytes} bytes.`);
    return { text: readFileSync(path, "utf8"), file: arg };
  } catch (error) {
    if (error instanceof UsageError) throw error;
    throw new UsageError(`Cannot read ${arg}.`);
  }
}

function toOutput(command: Output["command"], file: string, stats: string, raw: Parameters<typeof applyGuardConfig>[0], config: GuardConfig): Output {
  const { findings, suppressed } = applyGuardConfig(raw, config);
  return { command, files: [file], skipped: [], stats, findings, suppressed };
}

function explain(id: string | undefined): string {
  if (id === undefined) throw new UsageError("Missing the rule id. Run `mcp-guard rules` for the list.");
  const rule = catalog().find((r) => r.id === id);
  if (rule === undefined) throw new UsageError(`Unknown rule "${printable(id)}".${suggest(id, catalogIds())}`);
  return `${rule.id} (${rule.group}, default severity: ${rule.severity})\n\n${rule.summary}\n\nWhy: ${rule.rationale}\n\nFix: ${rule.fix}\n\nSource: ${rule.source === "heuristic" ? "heuristic (no official page makes this claim)" : rule.source}\n`;
}

function listRules(): string {
  const rows = catalog();
  const width = Math.max(...rows.map((r) => r.id.length));
  const lines = ["Rules (run `mcp-guard explain <id>` for the reasoning):", ""];
  for (const group of ["scan", "verify", "lint-tools"] as const) {
    lines.push(`${group}:`);
    for (const r of rows.filter((x) => x.group === group)) lines.push(`  ${r.id.padEnd(width)}  ${r.severity.padEnd(5)}  ${r.summary}`);
    lines.push("");
  }
  return `${lines.join("\n")}`;
}

/** Runs one command line and returns the exit code. Never throws. */
export function main(argv: string[], io: Io): number {
  try {
    const options = parseOptions(argv);
    if (options.version) {
      io.out(`${VERSION}\n`);
      return 0;
    }
    if (options.help || options.command === undefined) {
      (options.command === undefined && !options.help ? io.err : io.out)(USAGE);
      return options.command === undefined && !options.help ? 2 : 0;
    }
    if (!COMMANDS.includes(options.command)) throw new UsageError(`Unknown command "${printable(options.command)}".${suggest(options.command, COMMANDS)} Run mcp-guard --help.`);

    if (options.command === "rules") {
      if (options.format !== undefined && options.format !== "json" && options.format !== "table") throw new UsageError("rules supports --format table or json.");
      io.out(options.format === "json" ? `${JSON.stringify(catalog(), null, 2)}\n` : listRules());
      return 0;
    }
    if (options.command === "explain") {
      io.out(explain(options.args[0]));
      return 0;
    }

    const config = loadGuardConfig(options.config, io.cwd(), catalogIds());
    const format = options.format ?? "table";

    if (options.command === "scan") {
      const result = scan({ paths: options.args.length > 0 ? options.args : ["."], config, cwd: io.cwd() });
      const output: Output = {
        command: "scan",
        files: result.files,
        skipped: result.skipped,
        stats: `${result.files.length} file(s), ${result.servers} server(s)`,
        findings: result.findings,
        suppressed: result.suppressed,
      };
      if (options.requireFiles && result.files.length === 0) throw new UsageError("--require-files: no MCP config files were found.");
      io.out(render(output, format));
      return exitCodeFor(output, options.failOn ?? "error");
    }

    const tools = readTools(options.args[0], io);

    if (options.command === "pin") {
      const lock = buildLock(readToolList(tools.text, tools.file));
      const target = resolve(io.cwd(), options.out ?? DEFAULT_LOCK_NAME);
      try {
        writeFileSync(target, serializeLock(lock), { flag: options.force ? "w" : "wx", mode: 0o644 });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") throw new UsageError(`${options.out ?? DEFAULT_LOCK_NAME} already exists. Run \`mcp-guard verify\` to see what changed, or use --force to replace it after review.`);
        throw new UsageError(`Cannot write ${options.out ?? DEFAULT_LOCK_NAME}.`);
      }
      io.out(`Pinned ${lock.tools.size} tool(s) to ${options.out ?? DEFAULT_LOCK_NAME}.\n`);
      return 0;
    }

    const list = readToolList(tools.text, tools.file);

    if (options.command === "verify") {
      const lockName = options.lock ?? DEFAULT_LOCK_NAME;
      let lockText: string;
      try {
        lockText = readFileSync(resolve(io.cwd(), lockName), "utf8");
      } catch {
        throw new UsageError(`Cannot read the lock file ${lockName}. Create it with \`mcp-guard pin\` first.`);
      }
      const lock = parseLock(lockText, lockName);
      const output = toOutput("verify", tools.file, `${list.length} tool(s) checked against ${lock.tools.size} pinned`, verifyTools(list, lock, tools.file), config);
      io.out(render(output, format));
      return exitCodeFor(output, options.failOn ?? "warn");
    }

    const output = toOutput("lint-tools", tools.file, `${list.length} tool(s)`, lintTools(list, tools.file), config);
    io.out(render(output, format));
    return exitCodeFor(output, options.failOn ?? "error");
  } catch (error) {
    if (error instanceof UsageError) {
      io.err(`mcp-guard: ${printable(error.message)}\n`);
      return 2;
    }
    io.err("mcp-guard: unexpected internal error.\n");
    return 2;
  }
}
