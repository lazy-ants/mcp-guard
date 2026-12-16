import { test } from "node:test";
import assert from "node:assert/strict";
import { fingerprint, safeUrl, scrub } from "../src/redact.js";
import { atLeast, isSeverity } from "../src/types.js";

test("fingerprint shows length and a short hash, never the value", () => {
  const secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
  const text = fingerprint(secret);
  assert.match(text, /^\[redacted len=40 sha256:[0-9a-f]{6}\]$/);
  assert.ok(!text.includes("ghp_"));
  assert.ok(!text.includes("abcdef"));
});

test("fingerprint is deterministic and differs per secret", () => {
  assert.equal(fingerprint("one-secret"), fingerprint("one-secret"));
  assert.notEqual(fingerprint("one-secret"), fingerprint("two-secret"));
});

const urls: Array<[string, string]> = [
  ["https://example.com/mcp", "https://example.com/mcp"],
  ["https://example.com/", "https://example.com"],
  ["https://user:hunter2@example.com/mcp", "https://example.com/mcp"],
  ["https://example.com/mcp?token=abc123&x=1", "https://example.com/mcp?token=…&x=…"],
  ["https://example.com/mcp?token=abc&token=def", "https://example.com/mcp?token=…"],
  ["https://example.com/mcp#frag=secret", "https://example.com/mcp"],
  ["http://localhost:8080/sse", "http://localhost:8080/sse"],
];
for (const [input, expected] of urls) {
  test(`safeUrl(${input})`, () => {
    assert.equal(safeUrl(input), expected);
  });
}

test("safeUrl on a non-URL still drops user info and the query", () => {
  const result = safeUrl("//user:pw@host/path?token=abc");
  assert.ok(!result.includes("pw"));
  assert.ok(!result.includes("abc"));
});

test("scrub replaces every occurrence, longest secret first", () => {
  const out = scrub("a=supersecret-value b=supersecret c=supersecret-value", ["supersecret", "supersecret-value"]);
  assert.ok(!out.includes("supersecret"));
  assert.equal(out.match(/\[redacted/g)?.length, 3);
});

test("scrub ignores values too short to be told apart from ordinary text", () => {
  assert.equal(scrub("a=1 b=abc", ["1", "abc"]), "a=1 b=abc");
});

test("scrub leaves text without secrets unchanged", () => {
  assert.equal(scrub("nothing here", ["not-present-secret"]), "nothing here");
});

test("severity helpers rank error above warn above info", () => {
  assert.equal(atLeast("error", "warn"), true);
  assert.equal(atLeast("warn", "error"), false);
  assert.equal(atLeast("info", "info"), true);
  assert.equal(isSeverity("warn"), true);
  assert.equal(isSeverity("fatal"), false);
});
