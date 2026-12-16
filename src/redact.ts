import { createHash } from "node:crypto";

/**
 * A secret is never printed. This gives the reader enough to recognise it
 * (length and a short hash prefix) without being able to recover it.
 */
export function fingerprint(secret: string): string {
  const digest = createHash("sha256").update(secret, "utf8").digest("hex").slice(0, 6);
  return `[redacted len=${secret.length} sha256:${digest}]`;
}

/**
 * Shows a URL without anything secret in it: no user info, no query values,
 * no fragment. Query keys are kept because they explain a finding.
 */
export function safeUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return stripUserInfo(raw).replace(/[?#].*$/s, (rest) => (rest.startsWith("?") ? "?…" : ""));
  }
  const keys = [...new Set([...url.searchParams.keys()])];
  const query = keys.length > 0 ? `?${keys.map((k) => `${k}=…`).join("&")}` : "";
  return `${url.protocol}//${url.host}${url.pathname === "/" ? "" : url.pathname}${query}`;
}

function stripUserInfo(text: string): string {
  return text.replace(/\/\/[^/@\s]*@/, "//");
}

const MIN_SCRUB_LENGTH = 6;

/**
 * Final safety net: replaces every occurrence of any known secret value.
 * Rules never put a secret in a message on purpose; this guards against mistakes.
 */
export function scrub(text: string, secrets: Iterable<string>): string {
  let result = text;
  const ordered = [...secrets].filter((s) => s.length >= MIN_SCRUB_LENGTH).sort((a, b) => b.length - a.length);
  for (const secret of ordered) {
    if (result.includes(secret)) result = result.split(secret).join(fingerprint(secret));
  }
  return result;
}
