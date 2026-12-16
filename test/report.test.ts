import { test } from "node:test";
import assert from "node:assert/strict";
import { exitCodeFor, formatGithub, formatJson, formatTable, printable, summarise, type Output } from "../src/report.js";
import type { Finding } from "../src/types.js";

const finding = (over: Partial<Finding> = {}): Finding => ({
  ruleId: "unpinned-package",
  severity: "warn",
  message: "Package runs without a pinned version.",
  fix: "Pin one version.",
  file: ".mcp.json",
  target: "memory",
  pointer: "/mcpServers/memory/args/1",
  ...over,
});

const output = (findings: Finding[], over: Partial<Output> = {}): Output => ({ command: "scan", files: [".mcp.json"], skipped: [], stats: "1 file, 1 server", findings, suppressed: [], ...over });

test("summarise counts by severity and includes suppressed", () => {
  const o = output([finding({ severity: "error" }), finding(), finding({ severity: "info" }), finding({ severity: "warn" })], { suppressed: [{ finding: finding(), reason: "because it is fine" }] });
  assert.deepEqual(summarise(o), { error: 1, warn: 2, info: 1, suppressed: 1 });
});

const exit: Array<[string, string, "error" | "warn" | "info", number]> = [
  ["warn finding, fail on error", "warn", "error", 0],
  ["warn finding, fail on warn", "warn", "warn", 1],
  ["info finding, fail on warn", "info", "warn", 0],
  ["info finding, fail on info", "info", "info", 1],
  ["error finding, fail on error", "error", "error", 1],
];
for (const [name, severity, failOn, code] of exit) {
  test(`exit code: ${name}`, () => assert.equal(exitCodeFor(output([finding({ severity: severity as "warn" })]), failOn), code));
}

test("no findings never fails", () => assert.equal(exitCodeFor(output([]), "info"), 0));

test("table output shows header, location, message and fix", () => {
  const text = formatTable(output([finding()]));
  assert.match(text, /^mcp-guard \d+\.\d+\.\d+ · scan · 1 file, 1 server/);
  assert.match(text, /unpinned-package {2}memory {2}\/mcpServers\/memory\/args\/1/);
  assert.match(text, /fix: Pin one version\./);
  assert.match(text, /0 error\(s\), 1 warning\(s\), 0 info/);
});

test("table output for a clean scan says so", () => {
  assert.match(formatTable(output([])), /No findings in /);
});

test("a clean scan names what was checked, and a scan that found no files does not claim a pass", () => {
  assert.match(formatTable(output([], { stats: "1 file(s), 4 server(s)" })), /No findings in 1 file\(s\), 4 server\(s\)\./);
  const empty = formatTable(output([], { files: [], stats: "0 file(s), 0 server(s)" }));
  assert.match(empty, /No MCP config files were found, so nothing was checked/);
  assert.ok(!/No findings/.test(empty));
  assert.match(formatTable(output([], { command: "lint-tools", files: ["tools.json"], stats: "3 tool(s)" })), /No findings in 3 tool\(s\)\./);
});

test("table output mentions skipped files and suppressed findings", () => {
  const text = formatTable(output([], { skipped: [{ path: ".mcp.json", reason: "symlink points outside" }], suppressed: [{ finding: finding(), reason: "because it is fine" }] }));
  assert.match(text, /skipped \.mcp\.json: symlink points outside/);
  assert.match(text, /1 finding\(s\) allowed by the config/);
});

test("table output prints a detail block under the message", () => {
  const text = formatTable(output([finding({ detail: "- old text\n+ new text" })]));
  assert.match(text, /\n {9}- old text\n {9}\+ new text\n/);
});

test("json output is valid and complete", () => {
  const parsed = JSON.parse(formatJson(output([finding()], { suppressed: [{ finding: finding({ ruleId: "missing-auth" }), reason: "Handled by the gateway." }] })));
  assert.equal(parsed.tool, "mcp-guard");
  assert.equal(parsed.command, "scan");
  assert.equal(parsed.findings[0].ruleId, "unpinned-package");
  assert.equal(parsed.suppressed[0].reason, "Handled by the gateway.");
  assert.deepEqual(parsed.summary, { error: 0, warn: 1, info: 0, suppressed: 1 });
});

test("github output uses workflow commands with escaped properties and data", () => {
  const text = formatGithub(output([finding({ file: "a,b:c.json", message: "100% bad\nsecond line" })]));
  assert.match(text, /^::warning file=a%2Cb%3Ac\.json,title=unpinned-package::100%25 bad%0Asecond line/);
  assert.equal(text.trimEnd().split("\n").length, 1);
});

test("github severity mapping", () => {
  assert.match(formatGithub(output([finding({ severity: "error" })])), /^::error /);
  assert.match(formatGithub(output([finding({ severity: "info" })])), /^::notice /);
});

test("github output is empty without findings", () => assert.equal(formatGithub(output([])), ""));

const hostile: Array<[string, string, string]> = [
  ["escape sequence", "a\u001b[31mred\u001b[0m", "a\\x1b[31mred\\x1b[0m"],
  ["carriage return", "a\rb", "a\\x0db"],
  ["bell and null", "a\u0007b\u0000", "a\\x07b\\x00"],
  ["C1 control", "a\u009bb", "a\\x9bb"],
  ["zero width space", "a​b", "a\\u{200b}b"],
  ["right-to-left override", "a‮b", "a\\u{202e}b"],
  ["BOM", "﻿a", "\\u{feff}a"],
  ["tag character", "a\u{e0041}", "a\\u{e0041}"],
  ["soft hyphen", "a­b", "a\\u{ad}b"],
  ["tab becomes spaces", "a\tb", "a  b"],
  ["plain text and emoji stay", "héllo 👍", "héllo 👍"],
];
for (const [name, input, expected] of hostile) test(`printable: ${name}`, () => assert.equal(printable(input), expected));

test("printable keeps newlines only when asked", () => {
  assert.equal(printable("a\nb"), "a\\x0ab");
  assert.equal(printable("a\nb", true), "a\nb");
});

test("hostile text in a finding cannot reach the terminal or an annotation as a control character", () => {
  const evil = finding({ target: "x\u001b]0;pwned\u0007", message: "m\u001b[2J", pointer: "/a‮b", file: "f\u0000.json" });
  for (const text of [formatTable(output([evil])), formatGithub(output([evil]))]) {
    assert.ok(!/[\u0000-\u0008\u000b-\u001f\u007f-\u009f‪-‮]/.test(text.replace(/\n/g, "")), JSON.stringify(text));
  }
});
