import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { UsageError } from "./configs.js";
import { compileGlob, matchesGlob } from "./glob.js";
import { DEFAULT_LIMITS, InputError, isObject, parseJsonc } from "./json.js";
import { isSeverity, type Finding, type Severity } from "./types.js";

export const CONFIG_FILE_NAME = ".mcp-guard.json";
const MIN_REASON_LENGTH = 8;

export interface AllowEntry {
  rule: string;
  target: string | undefined;
  file: string | undefined;
  pointer: string | undefined;
  reason: string;
}

export interface GuardConfig {
  allow: AllowEntry[];
  /** `off` removes a rule, a severity replaces the default. */
  rules: Map<string, Severity | "off">;
  source: string | undefined;
}

export const EMPTY_CONFIG: GuardConfig = { allow: [], rules: new Map(), source: undefined };

function distance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      row[j] = Math.min((previous[j] as number) + 1, (row[j - 1] as number) + 1, (previous[j - 1] as number) + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    previous = row;
  }
  return previous[b.length] as number;
}

export function suggest(word: string, options: readonly string[]): string {
  const best = [...options].sort((x, y) => distance(word, x) - distance(word, y))[0];
  return best !== undefined && distance(word, best) <= Math.max(3, Math.floor(word.length / 3)) ? ` Did you mean "${best}"?` : "";
}

function fail(source: string, message: string): never {
  throw new UsageError(`${source}: ${message}`);
}

function textField(source: string, where: string, value: unknown, optional: boolean): string | undefined {
  if (value === undefined && optional) return undefined;
  if (typeof value !== "string" || value.trim() === "") fail(source, `${where} must be a non-empty string.`);
  return value;
}

/** Reads and validates a config file. Mistakes are errors, because a silent typo would hide findings. */
export function parseGuardConfig(text: string, source: string, knownRules: readonly string[]): GuardConfig {
  let root: unknown;
  try {
    root = parseJsonc(text, DEFAULT_LIMITS);
  } catch (error) {
    fail(source, error instanceof InputError ? error.message : "could not be parsed.");
  }
  if (!isObject(root)) fail(source, "the top level must be an object.");
  for (const key of Object.keys(root)) {
    if (key !== "allow" && key !== "rules") fail(source, `unknown key "${key}".${suggest(key, ["allow", "rules"])}`);
  }
  const config: GuardConfig = { allow: [], rules: new Map(), source };

  const rules = root["rules"];
  if (rules !== undefined) {
    if (!isObject(rules)) fail(source, '"rules" must be an object of rule id to "off", "error", "warn" or "info".');
    for (const [id, level] of Object.entries(rules)) {
      if (!knownRules.includes(id)) fail(source, `"rules" names an unknown rule "${id}".${suggest(id, knownRules)}`);
      if (level !== "off" && !isSeverity(level)) fail(source, `"rules.${id}" must be "off", "error", "warn" or "info".`);
      config.rules.set(id, level as Severity | "off");
    }
  }

  const allow = root["allow"];
  if (allow !== undefined) {
    if (!Array.isArray(allow)) fail(source, '"allow" must be an array.');
    allow.forEach((entry, i) => {
      const where = `allow[${i}]`;
      if (!isObject(entry)) fail(source, `${where} must be an object.`);
      for (const key of Object.keys(entry)) {
        if (!["rule", "target", "file", "pointer", "reason"].includes(key)) fail(source, `${where} has an unknown key "${key}".${suggest(key, ["rule", "target", "file", "pointer", "reason"])}`);
      }
      const rule = textField(source, `${where}.rule`, entry["rule"], false) as string;
      if (!knownRules.includes(rule)) fail(source, `${where}.rule names an unknown rule "${rule}".${suggest(rule, knownRules)}`);
      const reason = textField(source, `${where}.reason`, entry["reason"], false) as string;
      if (reason.trim().length < MIN_REASON_LENGTH) fail(source, `${where}.reason must explain the decision (at least ${MIN_REASON_LENGTH} characters).`);
      const file = textField(source, `${where}.file`, entry["file"], true);
      if (file !== undefined) {
        try {
          compileGlob(file);
        } catch (error) {
          fail(source, `${where}.file: ${error instanceof Error ? error.message : "invalid glob."}`);
        }
      }
      config.allow.push({ rule, target: textField(source, `${where}.target`, entry["target"], true), file, pointer: textField(source, `${where}.pointer`, entry["pointer"], true), reason: reason.trim() });
    });
  }
  return config;
}

/** Uses `--config` when given, otherwise `.mcp-guard.json` in the working directory if it exists. */
export function loadGuardConfig(explicit: string | undefined, cwd: string, knownRules: readonly string[]): GuardConfig {
  const path = explicit !== undefined ? resolve(cwd, explicit) : resolve(cwd, CONFIG_FILE_NAME);
  if (explicit === undefined && !existsSync(path)) return EMPTY_CONFIG;
  let text: string;
  try {
    if (statSync(path).size > DEFAULT_LIMITS.maxBytes) throw new UsageError(`${explicit ?? CONFIG_FILE_NAME}: file is too large.`);
    text = readFileSync(path, "utf8");
  } catch (error) {
    if (error instanceof UsageError) throw error;
    throw new UsageError(`Cannot read config file: ${explicit ?? CONFIG_FILE_NAME}`);
  }
  return parseGuardConfig(text, explicit ?? CONFIG_FILE_NAME, knownRules);
}

export function findAllowEntry(config: GuardConfig, finding: Finding): AllowEntry | undefined {
  return config.allow.find((entry) => {
    if (entry.rule !== finding.ruleId) return false;
    if (entry.target !== undefined && entry.target !== finding.target) return false;
    if (entry.pointer !== undefined && finding.pointer !== entry.pointer && !finding.pointer.startsWith(`${entry.pointer}/`)) return false;
    if (entry.file !== undefined && !matchesGlob(entry.file, finding.file)) return false;
    return true;
  });
}
