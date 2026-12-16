import { UsageError } from "./configs.js";
import { InputError, isObject, parseJsonc, type JsonObject } from "./json.js";
import { canonicalJson, sha256Hex } from "./canonical.js";

export const TOOL_LIST_LIMITS = { maxBytes: 5 * 1_048_576, maxDepth: 64 };
const MAX_TOOLS = 5000;

export interface Tool {
  name: string;
  description: unknown;
  inputSchema: unknown;
  /** Fields that are shown to people or are hints: title, outputSchema, annotations, icons. */
  meta: JsonObject;
  hasDescription: boolean;
  hasInputSchema: boolean;
}

function fail(source: string, message: string): never {
  throw new UsageError(`${source}: ${message}`);
}

function toolArray(root: unknown, source: string): unknown[] {
  if (Array.isArray(root)) return root;
  if (isObject(root)) {
    if (isObject(root["error"])) fail(source, "this is an error response, not a tools/list result.");
    if (Array.isArray(root["tools"])) return root["tools"];
    const result = root["result"];
    if (isObject(result) && Array.isArray(result["tools"])) return result["tools"];
  }
  return fail(source, 'expected a tools/list result: an array of tools, {"tools": [...]} or a JSON-RPC response with result.tools.');
}

/** Reads a saved `tools/list` result. Several pages must be merged by the caller. */
export function readToolList(text: string, source: string): Tool[] {
  let root: unknown;
  try {
    root = parseJsonc(text, TOOL_LIST_LIMITS);
  } catch (error) {
    return fail(source, error instanceof InputError ? error.message : "could not be parsed.");
  }
  const list = toolArray(root, source);
  if (list.length > MAX_TOOLS) fail(source, `more than ${MAX_TOOLS} tools.`);
  const seen = new Set<string>();
  return list.map((entry, i) => {
    if (!isObject(entry)) return fail(source, `tools[${i}] is not an object.`);
    const name = entry["name"];
    if (typeof name !== "string" || name === "") return fail(source, `tools[${i}] has no name.`);
    if (seen.has(name)) fail(source, `two tools are named "${name.replace(/[^\x20-\x7e]/g, "?").slice(0, 60)}"; a duplicate name is ambiguous.`);
    seen.add(name);
    const meta: JsonObject = Object.create(null) as JsonObject;
    for (const key of ["title", "outputSchema", "annotations", "icons"]) if (Object.hasOwn(entry, key)) meta[key] = entry[key];
    return {
      name,
      description: entry["description"],
      inputSchema: entry["inputSchema"],
      meta,
      hasDescription: Object.hasOwn(entry, "description"),
      hasInputSchema: Object.hasOwn(entry, "inputSchema"),
    };
  });
}

/** What a client approves: the name, the text the model reads, and the argument schema. */
export function coreOf(tool: Tool): JsonObject {
  const core: JsonObject = Object.create(null) as JsonObject;
  core["name"] = tool.name;
  if (tool.hasDescription) core["description"] = tool.description;
  if (tool.hasInputSchema) core["inputSchema"] = tool.inputSchema;
  return core;
}

export function coreHash(tool: Tool): string {
  return sha256Hex(canonicalJson(coreOf(tool)));
}

export function metaHash(tool: Tool): string | null {
  return Object.keys(tool.meta).length === 0 ? null : sha256Hex(canonicalJson(tool.meta));
}
