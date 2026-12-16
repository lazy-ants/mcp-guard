import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import { DEFAULT_LIMITS, InputError, isObject, parseJsonc, type JsonObject } from "./json.js";
import type { Finding, RuleInfo } from "./types.js";

/** A key and value from `env` or `headers`, with the pointer of the value. */
export interface Pair {
  key: string;
  value: string;
  pointer: string;
}

export interface ServerEntry {
  name: string;
  file: string;
  /** Pointer to the server object, for example `/mcpServers/memory`. */
  pointer: string;
  kind: "stdio" | "remote";
  /** The `type` field as written, lowercased. */
  type: string | undefined;
  command: string | undefined;
  args: string[];
  env: Pair[];
  envFile: string | undefined;
  url: string | undefined;
  headers: Pair[];
  /** True when the entry carries an `oauth` object, which the client uses for the sign-in flow. */
  hasOAuth: boolean;
}

export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}

export const STRUCTURAL_RULES: RuleInfo[] = [
  {
    id: "config-parse-error",
    severity: "error",
    summary: "A config file could not be read or parsed.",
    rationale: "A file that cannot be parsed cannot be checked, so a clean result would be misleading. The message never repeats file content.",
    source: "heuristic",
    fix: "Fix the syntax, or remove the file from the scan.",
  },
  {
    id: "unrecognized-config",
    severity: "info",
    summary: "The file has no `mcpServers` or `servers` object.",
    rationale: "Only the shapes listed in the README are understood. Other layouts are not covered, so nothing was checked in this file.",
    source: "heuristic",
    fix: "Pass the file that holds the server definitions, or use a supported layout.",
  },
  {
    id: "invalid-server-entry",
    severity: "warn",
    summary: "A server entry has neither a usable `command` nor a `url`.",
    rationale: "Clients skip or reject entries they cannot start, so the entry is either dead or checked by nobody.",
    source: "heuristic",
    fix: "Give the entry a `command` for a local server or a `url` for a remote one, or delete it.",
  },
];

/** Files looked up inside a directory that is passed to `scan`. */
export const KNOWN_FILES = [".mcp.json", "mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", "claude_desktop_config.json"];

/** Keys that hold a map of server definitions. */
const SERVER_MAP_KEYS = ["mcpServers", "servers"] as const;

export function escapePointer(segment: string): string {
  return segment.replace(/~/g, "~0").replace(/\//g, "~1");
}

export interface Discovered {
  files: string[];
  /** Candidates that were left out on purpose, with the reason. */
  skipped: Array<{ path: string; reason: string }>;
}

function display(path: string, cwd: string): string {
  const rel = relative(cwd, path);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel) ? rel : path;
}

function isInside(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Resolves the paths given on the command line into config files.
 * A file is taken as is. A directory is searched for the known file names only;
 * it is never walked, and a symlink that leaves the directory is skipped.
 */
export function discover(paths: string[], cwd: string = process.cwd()): Discovered {
  const files: string[] = [];
  const skipped: Discovered["skipped"] = [];
  const targets = paths.length > 0 ? paths : ["."];
  for (const target of targets) {
    const absolute = resolve(cwd, target);
    let info;
    try {
      info = statSync(absolute);
    } catch {
      throw new UsageError(`Path not found: ${target}`);
    }
    if (info.isFile()) {
      files.push(absolute);
      continue;
    }
    if (!info.isDirectory()) throw new UsageError(`Not a file or directory: ${target}`);
    const root = realpathSync(absolute);
    for (const known of KNOWN_FILES) {
      const candidate = join(absolute, ...known.split("/"));
      let link;
      try {
        link = lstatSync(candidate);
      } catch {
        continue;
      }
      if (link.isSymbolicLink()) {
        let real: string;
        try {
          real = realpathSync(candidate);
        } catch {
          skipped.push({ path: display(candidate, cwd), reason: "broken symlink" });
          continue;
        }
        if (!isInside(root, real)) {
          skipped.push({ path: display(candidate, cwd), reason: "symlink points outside the scanned directory" });
          continue;
        }
        if (!statSync(real).isFile()) continue;
        files.push(real);
        continue;
      }
      if (link.isFile()) files.push(candidate);
    }
  }
  const seen = new Set<string>();
  const unique = files.filter((f) => {
    if (seen.has(f)) return false;
    seen.add(f);
    return true;
  });
  return { files: unique.map((f) => display(f, cwd)), skipped };
}

export interface LoadedConfig {
  file: string;
  servers: ServerEntry[];
  findings: Finding[];
}

function structural(file: string, ruleId: string, severity: Finding["severity"], message: string, fix: string, pointer = ""): Finding {
  return { ruleId, severity, message, fix, file, target: basename(file), pointer };
}

function asString(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

function pairs(value: unknown, base: string): Pair[] {
  if (!isObject(value)) return [];
  const out: Pair[] = [];
  for (const [key, raw] of Object.entries(value)) {
    const text = asString(raw);
    if (text !== undefined) out.push({ key, value: text, pointer: `${base}/${escapePointer(key)}` });
  }
  return out;
}

function normalise(name: string, raw: unknown, file: string, pointer: string): ServerEntry | undefined {
  if (!isObject(raw)) return undefined;
  const type = typeof raw["type"] === "string" ? raw["type"].toLowerCase() : undefined;
  const command = typeof raw["command"] === "string" ? raw["command"] : undefined;
  const url = typeof raw["url"] === "string" ? raw["url"] : typeof raw["serverUrl"] === "string" ? raw["serverUrl"] : undefined;
  const remoteType = type === "http" || type === "sse" || type === "ws" || type === "streamable-http" || type === "streamablehttp";
  let kind: ServerEntry["kind"];
  if (url !== undefined && (remoteType || command === undefined)) kind = "remote";
  else if (command !== undefined) kind = "stdio";
  else return undefined;
  const args = Array.isArray(raw["args"]) ? raw["args"].map(asString).filter((a): a is string => a !== undefined) : [];
  return {
    name,
    file,
    pointer,
    kind,
    type,
    command,
    args,
    env: pairs(raw["env"], `${pointer}/env`),
    envFile: typeof raw["envFile"] === "string" ? raw["envFile"] : undefined,
    url,
    headers: pairs(raw["headers"], `${pointer}/headers`),
    hasOAuth: isObject(raw["oauth"]),
  };
}

/** Reads one file and normalises every server in it. Problems become findings; nothing throws. */
export function loadConfig(path: string, maxBytes: number = DEFAULT_LIMITS.maxBytes, cwd: string = process.cwd()): LoadedConfig {
  const absolutePath = resolve(cwd, path);
  const file = display(absolutePath, cwd);
  const result: LoadedConfig = { file, servers: [], findings: [] };
  let text: string;
  try {
    const size = statSync(absolutePath).size;
    if (size > maxBytes) {
      result.findings.push(structural(file, "config-parse-error", "error", `File is larger than ${maxBytes} bytes and was not read.`, "Scan a smaller file."));
      return result;
    }
    text = readFileSync(absolutePath, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "unknown";
    result.findings.push(structural(file, "config-parse-error", "error", `File could not be read (${code}).`, "Check the path and permissions."));
    return result;
  }
  let root: unknown;
  try {
    root = parseJsonc(text, { ...DEFAULT_LIMITS, maxBytes });
  } catch (error) {
    const message = error instanceof InputError ? error.message : "File could not be parsed.";
    result.findings.push(structural(file, "config-parse-error", "error", message, "Fix the syntax, or remove the file from the scan."));
    return result;
  }
  if (!isObject(root)) {
    result.findings.push(structural(file, "unrecognized-config", "info", "The top level is not an object, so no servers were read.", "Pass a file that holds an `mcpServers` or `servers` object."));
    return result;
  }
  let foundMap = false;
  for (const key of SERVER_MAP_KEYS) {
    const map = (root as JsonObject)[key];
    if (!isObject(map)) continue;
    foundMap = true;
    for (const [name, rawEntry] of Object.entries(map)) {
      const pointer = `/${key}/${escapePointer(name)}`;
      const entry = normalise(name, rawEntry, file, pointer);
      if (entry === undefined) {
        result.findings.push({
          ruleId: "invalid-server-entry",
          severity: "warn",
          message: `Server "${name}" has neither a usable command nor a url.`,
          fix: "Give the entry a `command` for a local server or a `url` for a remote one, or delete it.",
          file,
          target: name,
          pointer,
        });
        continue;
      }
      result.servers.push(entry);
    }
  }
  if (!foundMap) {
    result.findings.push(structural(file, "unrecognized-config", "info", "No `mcpServers` or `servers` object found; nothing in this file was checked.", "Pass the file that holds the server definitions, or use a supported layout."));
  }
  return result;
}

