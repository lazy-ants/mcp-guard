import { test } from "node:test";
import assert from "node:assert/strict";
import type { Output } from "../src/report.js";
import { artifactUri, fingerprintOf, formatSarif } from "../src/sarif.js";
import { allRuleInfos } from "../src/rules/index.js";
import type { Finding } from "../src/types.js";

const finding = (over: Partial<Finding> = {}): Finding => ({
  ruleId: "inline-secret",
  severity: "error",
  message: "A GitHub token is written into env.",
  fix: "Use a reference.",
  file: ".mcp.json",
  target: "github",
  pointer: "/mcpServers/github/env/GITHUB_TOKEN",
  ...over,
});

const output = (findings: Finding[], suppressed: Output["suppressed"] = []): Output => ({ command: "scan", files: [".mcp.json"], skipped: [], stats: "x", findings, suppressed });

function parse(o: Output) {
  return JSON.parse(formatSarif(o, allRuleInfos()));
}

test("top level matches the SARIF 2.1.0 required shape", () => {
  const sarif = parse(output([finding()]));
  assert.equal(sarif.version, "2.1.0");
  assert.match(sarif.$schema, /sarif-2\.1\.0/);
  assert.equal(sarif.runs.length, 1);
  const driver = sarif.runs[0].tool.driver;
  assert.equal(driver.name, "mcp-guard");
  assert.match(driver.version, /^\d+\.\d+\.\d+$/);
  assert.ok(Array.isArray(driver.rules));
});

test("every rule has the fields a viewer needs", () => {
  for (const rule of parse(output([])).runs[0].tool.driver.rules) {
    assert.ok(rule.id);
    assert.ok(rule.shortDescription.text.length > 0);
    assert.ok(rule.fullDescription.text.length > 0);
    assert.ok(["error", "warning", "note"].includes(rule.defaultConfiguration.level));
  }
});

test("rules with an official source get a helpUri, heuristic ones do not", () => {
  const rules = parse(output([])).runs[0].tool.driver.rules as Array<{ id: string; helpUri?: string }>;
  assert.match(rules.find((r) => r.id === "inline-secret")?.helpUri ?? "", /^https:\/\/modelcontextprotocol\.io\//);
  assert.equal(rules.find((r) => r.id === "duplicate-server-names")?.helpUri, undefined);
});

test("a result points at its rule by id and index, with a level and a location", () => {
  const sarif = parse(output([finding(), finding({ ruleId: "unpinned-package", severity: "warn", pointer: "/mcpServers/x/args/1" }), finding({ ruleId: "missing-auth", severity: "info" })]));
  const rules = sarif.runs[0].tool.driver.rules as Array<{ id: string }>;
  const results = sarif.runs[0].results;
  assert.equal(results.length, 3);
  for (const r of results) {
    assert.equal(rules[r.ruleIndex]?.id, r.ruleId);
    assert.ok(["error", "warning", "note"].includes(r.level));
    assert.ok(r.message.text.length > 0);
    assert.equal(r.locations[0].physicalLocation.artifactLocation.uri, ".mcp.json");
    assert.equal(r.locations[0].logicalLocations[0].fullyQualifiedName.startsWith("/mcpServers/"), true);
  }
  assert.deepEqual(results.map((r: { level: string }) => r.level), ["error", "warning", "note"]);
});

test("the message carries the fix", () => {
  assert.match(parse(output([finding()])).runs[0].results[0].message.text, /Fix: Use a reference\./);
});

test("suppressed findings are kept as suppressed results with their justification", () => {
  const sarif = parse(output([], [{ finding: finding(), reason: "Handled by the gateway." }]));
  assert.deepEqual(sarif.runs[0].results[0].suppressions, [{ kind: "external", justification: "Handled by the gateway." }]);
});

test("an unknown rule id still produces a result, without a ruleIndex", () => {
  const result = parse(output([finding({ ruleId: "custom-rule" })])).runs[0].results[0];
  assert.equal(result.ruleId, "custom-rule");
  assert.equal("ruleIndex" in result, false);
});

test("fingerprints are stable, ignore the message text, and differ by location", () => {
  const a = fingerprintOf(finding());
  assert.equal(a, fingerprintOf(finding({ message: "different words" })));
  assert.notEqual(a, fingerprintOf(finding({ pointer: "/mcpServers/github/env/OTHER" })));
  assert.notEqual(a, fingerprintOf(finding({ file: "other.json" })));
  assert.match(a, /^[0-9a-f]{64}$/);
});

test("artifacts list each file once", () => {
  const sarif = parse(output([finding(), finding({ pointer: "/b" })]));
  assert.deepEqual(sarif.runs[0].artifacts, [{ location: { uri: ".mcp.json" } }]);
});

const uris: Array<[string, string]> = [
  [".vscode/mcp.json", ".vscode/mcp.json"],
  ["dir with space/mcp.json", "dir%20with%20space/mcp.json"],
  ["a\\b\\c.json", "a/b/c.json"],
  ["ünï/mcp.json", "%C3%BCn%C3%AF/mcp.json"],
  ["a#b/c?.json", "a%23b/c%3F.json"],
];
for (const [input, expected] of uris) test(`artifactUri(${JSON.stringify(input)})`, () => assert.equal(artifactUri(input), expected));

test("an absolute path becomes a file URI", () => assert.match(artifactUri("/tmp/x/mcp.json"), /^file:\/\/\/tmp\/x\/mcp\.json$/));

test("control characters from a scanned file cannot reach the SARIF text as raw control characters", () => {
  const text = formatSarif(output([finding({ target: "x\u001b[2J", message: "m‮" })]), allRuleInfos());
  assert.ok(!text.includes("\u001b"));
  assert.ok(!text.includes("‮"));
});

test("the output never contains a secret that was scrubbed upstream", () => {
  assert.ok(!formatSarif(output([finding({ message: "A token [redacted len=40 sha256:abc123]." })]), allRuleInfos()).includes("ghp_"));
});
