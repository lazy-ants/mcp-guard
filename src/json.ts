/**
 * Defensive JSON / JSONC reading.
 *
 * Everything the scanner reads is untrusted input: a config file from a cloned
 * repository, or a saved `tools/list` result from a server nobody has vetted yet.
 * The parser therefore
 *   - enforces a size cap and a nesting cap *before* handing text to JSON.parse,
 *   - accepts comments and trailing commas (several clients read their config as
 *     JSONC) without ever evaluating anything,
 *   - returns objects with a null prototype so a `__proto__` key stays plain data,
 *   - never repeats input text in an error message, because that text may hold a secret.
 */

export interface ParseLimits {
  /** Maximum size of the text in UTF-16 code units read from disk, or bytes when known. */
  maxBytes: number;
  /** Maximum nesting depth of arrays and objects. */
  maxDepth: number;
}

export const DEFAULT_LIMITS: ParseLimits = { maxBytes: 1_048_576, maxDepth: 64 };

export type InputErrorKind = "too-large" | "too-deep" | "syntax" | "empty";

export class InputError extends Error {
  readonly kind: InputErrorKind;
  constructor(kind: InputErrorKind, message: string) {
    super(message);
    this.name = "InputError";
    this.kind = kind;
  }
}

export type JsonObject = { [key: string]: unknown };

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function lineColumn(text: string, offset: number): { line: number; column: number } {
  let line = 1;
  let column = 1;
  const end = Math.min(offset, text.length);
  for (let i = 0; i < end; i++) {
    if (text[i] === "\n") {
      line++;
      column = 1;
    } else {
      column++;
    }
  }
  return { line, column };
}

/**
 * Replaces comments with spaces (keeping line breaks, so offsets stay valid) and
 * blanks trailing commas. Strings are copied untouched.
 */
export function stripJsonc(text: string, maxDepth: number): string {
  const out: string[] = [];
  let depth = 0;
  let inString = false;
  let pendingComma = -1;
  let i = 0;
  if (text.charCodeAt(0) === 0xfeff) i = 1;

  while (i < text.length) {
    const ch = text[i] as string;
    if (inString) {
      out.push(ch);
      if (ch === "\\") {
        const next = text[i + 1];
        if (next !== undefined) {
          out.push(next);
          i += 2;
          continue;
        }
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }
    if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") {
        out.push(" ");
        i++;
      }
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      const close = text.indexOf("*/", i + 2);
      if (close === -1) {
        const where = lineColumn(text, i);
        throw new InputError("syntax", `Unterminated block comment starting at line ${where.line}, column ${where.column}.`);
      }
      for (let k = i; k < close + 2; k++) out.push(text[k] === "\n" ? "\n" : " ");
      i = close + 2;
      continue;
    }
    if (ch === '"') {
      inString = true;
      pendingComma = -1;
      out.push(ch);
      i++;
      continue;
    }
    if (ch === "{" || ch === "[") {
      depth++;
      if (depth > maxDepth) {
        throw new InputError("too-deep", `Nesting is deeper than ${maxDepth} levels.`);
      }
      pendingComma = -1;
    } else if (ch === "}" || ch === "]") {
      depth--;
      if (pendingComma >= 0) out[pendingComma] = " ";
      pendingComma = -1;
    } else if (ch === ",") {
      pendingComma = out.length;
    } else if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") {
      pendingComma = -1;
    }
    out.push(ch);
    i++;
  }
  return out.join("");
}

function toSafe(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(toSafe);
  if (typeof value === "object" && value !== null) {
    const copy: JsonObject = Object.create(null) as JsonObject;
    for (const [key, inner] of Object.entries(value)) copy[key] = toSafe(inner);
    return copy;
  }
  return value;
}

/** Parses JSON with comments and trailing commas. Throws InputError, never a raw SyntaxError. */
export function parseJsonc(text: string, limits: ParseLimits = DEFAULT_LIMITS): unknown {
  if (text.length > limits.maxBytes) {
    throw new InputError("too-large", `Input is larger than ${limits.maxBytes} bytes.`);
  }
  const clean = stripJsonc(text, limits.maxDepth);
  if (clean.trim() === "") throw new InputError("empty", "Input is empty.");
  try {
    return toSafe(JSON.parse(clean));
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    const position = /position (\d+)/.exec(message);
    if (position?.[1] !== undefined) {
      const where = lineColumn(clean, Number(position[1]));
      throw new InputError("syntax", `Invalid JSON at line ${where.line}, column ${where.column}.`);
    }
    // The engine message may quote the input, so it is never forwarded.
    throw new InputError("syntax", "Invalid JSON syntax.");
  }
}
