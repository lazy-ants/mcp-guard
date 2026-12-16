import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UsageError } from "../src/configs.js";
import { compileGlob, matchesGlob } from "../src/glob.js";
import { EMPTY_CONFIG, findAllowEntry, loadGuardConfig, parseGuardConfig, suggest } from "../src/guard-config.js";
import { allRuleInfos, knownRuleIds } from "../src/rules/index.js";
import type { Rule } from "../src/rules/types.js";
import { scan } from "../src/scan.js";

const known = knownRuleIds();

const globs: Array<[string, string, boolean]> = [
  [".mcp.json", ".mcp.json", true],
  [".mcp.json", "sub/.mcp.json", true],
  ["*.json", "a/b/c.json", true],
  ["*.json", "a/b/c.txt", false],
  ["examples/*.json", "examples/a.json", true],
  ["examples/*.json", "examples/deep/a.json", false],
  ["examples/**", "examples/deep/a.json", true],
  ["**/mcp.json", ".vscode/mcp.json", true],
  ["**/mcp.json", "mcp.json", true],
  ["./examples/*.json", "examples/a.json", true],
  ["a?c.json", "abc.json", true],
  ["a?c.json", "a/c.json", false],
  ["a.b", "axb", false],
  ["x+(y).json", "x+(y).json", true],
  ["examples/*.json", "examples\\a.json", true],
];
for (const [pattern, path, expected] of globs) test(`matchesGlob(${pattern}, ${path}) = ${expected}`, () => assert.equal(matchesGlob(pattern, path), expected));

test("an over-long glob is refused", () => assert.throws(() => compileGlob("a".repeat(500))));

test("a hostile glob does not hang, however many wildcards it has", () => {
  const start = Date.now();
  assert.equal(matchesGlob("**/**/**/**/**/**/x", "a/".repeat(500) + "y"), false);
  assert.equal(matchesGlob("*a*a*a*a*a*a*a*a*b", "a".repeat(2000)), false);
  assert.equal(matchesGlob("a*".repeat(60) + "b", "a".repeat(5000)), false);
  assert.ok(Date.now() - start < 2000);
});

test("consecutive ** collapse and still match", () => {
  assert.equal(matchesGlob("a/**/**/c", "a/b/b/c"), true);
  assert.equal(matchesGlob("a/**/c", "a/c"), true);
});

test("rule ids are unique and every rule has documentation", () => {
  const ids = allRuleInfos().map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const info of allRuleInfos()) {
    assert.ok(info.summary.length > 10, info.id);
    assert.ok(info.rationale.length > 40, info.id);
    assert.ok(info.fix.length > 10, info.id);
    assert.ok(info.source === "heuristic" || info.source.startsWith("https://"), info.id);
  }
});

const goodConfig = JSON.stringify({
  rules: { "missing-auth": "off", "unpinned-package": "info" },
  allow: [{ rule: "unpinned-package", target: "memory", file: ".mcp.json", pointer: "/mcpServers/memory", reason: "Pinned by the lockfile in CI." }],
});

test("a valid config is read", () => {
  const config = parseGuardConfig(goodConfig, "c.json", known);
  assert.equal(config.rules.get("missing-auth"), "off");
  assert.equal(config.rules.get("unpinned-package"), "info");
  assert.equal(config.allow.length, 1);
  assert.equal(config.allow[0]?.target, "memory");
});

const badConfigs: Array<[string, unknown, RegExp]> = [
  ["top level array", [], /top level/],
  ["unknown top key", { alow: [] }, /unknown key "alow".*allow/],
  ["rules not an object", { rules: [] }, /"rules" must be an object/],
  ["unknown rule in rules", { rules: { "unpined-package": "off" } }, /unknown rule "unpined-package".*unpinned-package/],
  ["bad level", { rules: { "missing-auth": "ignore" } }, /must be "off"/],
  ["allow not an array", { allow: {} }, /"allow" must be an array/],
  ["allow entry not an object", { allow: ["x"] }, /allow\[0\] must be an object/],
  ["allow unknown key", { allow: [{ rule: "missing-auth", reason: "because it is fine", servr: "x" }] }, /unknown key "servr".*/],
  ["allow without rule", { allow: [{ reason: "because it is fine" }] }, /allow\[0\]\.rule/],
  ["allow unknown rule", { allow: [{ rule: "nope", reason: "because it is fine" }] }, /unknown rule "nope"/],
  ["allow without reason", { allow: [{ rule: "missing-auth" }] }, /allow\[0\]\.reason/],
  ["allow with empty reason", { allow: [{ rule: "missing-auth", reason: "   " }] }, /reason/],
  ["allow with a one-word reason", { allow: [{ rule: "missing-auth", reason: "ok" }] }, /at least 8/],
  ["allow with a numeric target", { allow: [{ rule: "missing-auth", reason: "because it is fine", target: 5 }] }, /target/],
  ["allow with a long glob", { allow: [{ rule: "missing-auth", reason: "because it is fine", file: "a".repeat(400) }] }, /longer than/],
];
for (const [name, value, message] of badConfigs) {
  test(`config error: ${name}`, () => {
    assert.throws(() => parseGuardConfig(JSON.stringify(value), "c.json", known), (error: unknown) => error instanceof UsageError && message.test(error.message));
  });
}

test("a config that is not JSON is a usage error without the content", () => {
  assert.throws(() => parseGuardConfig('{"allow": [secret-token-value', "c.json", known), (error: unknown) => error instanceof UsageError && !error.message.includes("secret-token-value"));
});

test("suggest finds a close name and stays quiet otherwise", () => {
  assert.match(suggest("unpined-package", known), /unpinned-package/);
  assert.equal(suggest("zzzzzzzzzzzz", known), "");
});

function project(files: Record<string, string>): { dir: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-scan-"));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(join(dir, ...name.split("/").slice(0, -1)), { recursive: true });
    writeFileSync(join(dir, name), content);
  }
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

const token = "ghp_" + "Q1w2E3r4T5".repeat(4);
const sample = JSON.stringify({
  mcpServers: {
    memory: { command: "npx", args: ["-y", "@modelcontextprotocol/server-memory"] },
    github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github@1.0.0"], env: { GITHUB_TOKEN: token } },
    remote: { type: "http", url: "http://example.com/mcp" },
    safe: { command: "node", args: ["server.js"] },
  },
});

test("scan finds the expected problems in a project directory", () => {
  const { dir, done } = project({ ".mcp.json": sample });
  try {
    const result = scan({ paths: [dir], config: EMPTY_CONFIG });
    assert.equal(result.servers, 4);
    const ids = result.findings.map((f) => `${f.target}:${f.ruleId}`).sort();
    assert.deepEqual(ids, ["github:inline-secret", "memory:unpinned-package", "remote:insecure-transport", "remote:missing-auth"]);
  } finally {
    done();
  }
});

test("no output of scan contains the secret", () => {
  const { dir, done } = project({ ".mcp.json": sample });
  try {
    const text = JSON.stringify(scan({ paths: [dir], config: EMPTY_CONFIG }));
    assert.ok(!text.includes(token));
    assert.ok(!text.includes("Q1w2E3r4T5"));
  } finally {
    done();
  }
});

test("the scrub net catches a rule that leaks on purpose", () => {
  const leaky: Rule = {
    info: { id: "leaky", severity: "warn", summary: "x", rationale: "x", source: "heuristic", fix: "x" },
    check(_server, report) {
      report({ message: `value is ${token} here`, fix: `remove ${token}`, secrets: [token] });
    },
  };
  const { dir, done } = project({ ".mcp.json": sample });
  try {
    const result = scan({ paths: [dir], config: EMPTY_CONFIG, rules: [leaky] });
    assert.ok(result.findings.length > 0);
    assert.ok(!JSON.stringify(result).includes(token));
    assert.match(result.findings[0]?.message ?? "", /\[redacted/);
  } finally {
    done();
  }
});

test("severity overrides and `off` apply", () => {
  const { dir, done } = project({ ".mcp.json": sample });
  try {
    const config = parseGuardConfig(JSON.stringify({ rules: { "missing-auth": "off", "unpinned-package": "info" } }), "c", known);
    const result = scan({ paths: [dir], config });
    assert.ok(!result.findings.some((f) => f.ruleId === "missing-auth"));
    assert.equal(result.findings.find((f) => f.ruleId === "unpinned-package")?.severity, "info");
  } finally {
    done();
  }
});

test("an allow entry suppresses a finding and keeps it, with its reason, in `suppressed`", () => {
  const { dir, done } = project({ ".mcp.json": sample });
  try {
    const config = parseGuardConfig(JSON.stringify({ allow: [{ rule: "unpinned-package", target: "memory", reason: "Runs only in a throwaway sandbox." }] }), "c", known);
    const result = scan({ paths: [dir], config });
    assert.ok(!result.findings.some((f) => f.ruleId === "unpinned-package"));
    assert.equal(result.suppressed.length, 1);
    assert.equal(result.suppressed[0]?.reason, "Runs only in a throwaway sandbox.");
  } finally {
    done();
  }
});

test("an allow entry only matches what it names", () => {
  const finding = { ruleId: "unpinned-package", severity: "warn" as const, message: "m", fix: "f", file: "a/.mcp.json", target: "memory", pointer: "/mcpServers/memory/args/1" };
  const base = { rule: "unpinned-package", target: undefined as string | undefined, file: undefined as string | undefined, pointer: undefined as string | undefined, reason: "a good reason" };
  const config = (entry: Partial<typeof base>) => ({ ...EMPTY_CONFIG, allow: [{ ...base, ...entry }] });
  assert.ok(findAllowEntry(config({}), finding));
  assert.ok(findAllowEntry(config({ target: "memory" }), finding));
  assert.equal(findAllowEntry(config({ target: "other" }), finding), undefined);
  assert.ok(findAllowEntry(config({ pointer: "/mcpServers/memory" }), finding));
  assert.equal(findAllowEntry(config({ pointer: "/mcpServers/mem" }), finding), undefined);
  assert.ok(findAllowEntry(config({ file: "**/.mcp.json" }), finding));
  assert.equal(findAllowEntry(config({ file: "other.json" }), finding), undefined);
  assert.equal(findAllowEntry(config({ rule: "inline-secret" }), finding), undefined);
});

test("scan covers several files and reports duplicate names across them", () => {
  const a = JSON.stringify({ mcpServers: { db: { command: "npx", args: ["a@1.0.0"] } } });
  const b = JSON.stringify({ servers: { db: { command: "npx", args: ["b@1.0.0"] } } });
  const { dir, done } = project({ ".mcp.json": a, ".vscode/mcp.json": b });
  try {
    const result = scan({ paths: [dir], config: EMPTY_CONFIG });
    assert.equal(result.files.length, 2);
    assert.ok(result.findings.some((f) => f.ruleId === "duplicate-server-names"));
  } finally {
    done();
  }
});

test("a broken file is a finding and the other files are still scanned", () => {
  const { dir, done } = project({ ".mcp.json": "{ nope", ".cursor/mcp.json": sample });
  try {
    const result = scan({ paths: [dir], config: EMPTY_CONFIG });
    assert.ok(result.findings.some((f) => f.ruleId === "config-parse-error"));
    assert.ok(result.findings.some((f) => f.ruleId === "inline-secret"));
  } finally {
    done();
  }
});

test("findings come out in a stable order", () => {
  const { dir, done } = project({ ".mcp.json": sample });
  try {
    const one = JSON.stringify(scan({ paths: [dir], config: EMPTY_CONFIG }).findings);
    const two = JSON.stringify(scan({ paths: [dir], config: EMPTY_CONFIG }).findings);
    assert.equal(one, two);
  } finally {
    done();
  }
});

test("scan of a missing path is a usage error", () => {
  assert.throws(() => scan({ paths: [join(tmpdir(), "mcp-guard-missing-dir")], config: EMPTY_CONFIG }), UsageError);
});

test("loadGuardConfig: no file means an empty config; an explicit missing file is an error", () => {
  const { dir, done } = project({ "x.txt": "" });
  try {
    assert.equal(loadGuardConfig(undefined, dir, known).allow.length, 0);
    assert.throws(() => loadGuardConfig("missing.json", dir, known), UsageError);
  } finally {
    done();
  }
});

test("loadGuardConfig reads .mcp-guard.json from the working directory", () => {
  const { dir, done } = project({ ".mcp-guard.json": goodConfig });
  try {
    assert.equal(loadGuardConfig(undefined, dir, known).allow.length, 1);
  } finally {
    done();
  }
});
