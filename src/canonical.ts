import { createHash } from "node:crypto";

/**
 * Canonical JSON for hashing: object keys sorted by UTF-16 code unit, no whitespace,
 * strings and numbers written the way JSON.stringify writes them (the same rules as
 * RFC 8785 for the values that occur in tool definitions). Text is NOT Unicode-normalised:
 * a look-alike character is a different character and must change the hash.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("Only finite numbers can be hashed.");
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "object": {
      if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
      const entries = Object.keys(value as object)
        .sort()
        .map((key) => `${JSON.stringify(key)}:${canonicalJson((value as Record<string, unknown>)[key])}`);
      return `{${entries.join(",")}}`;
    }
    default:
      throw new TypeError(`Cannot hash a value of type ${typeof value}.`);
  }
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}
