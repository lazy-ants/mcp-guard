import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { EMPTY_CONFIG } from "../src/guard-config.js";
import { lintTools } from "../src/lint.js";
import { buildLock, verifyTools } from "../src/lock.js";
import { scan } from "../src/scan.js";
import { readToolList } from "../src/tools.js";
import { VERSION } from "../src/version.js";

const root = process.cwd();
const rulesAt = (path: string) => scan({ paths: [path], config: EMPTY_CONFIG, cwd: root }).findings.map((f) => `${f.ruleId}:${f.target}`);
const tools = (name: string) => readToolList(readFileSync(join(root, "examples", "tools", name), "utf8"), name);

test("examples/project: the findings the README describes", () => {
  assert.deepEqual(rulesAt("examples/project").sort(), ["broad-filesystem-access:filesystem", "inline-secret:github", "shell-wrapper:installer", "unpinned-package:memory"]);
});

test("examples/vscode-project: JSONC is read, input references are not secrets", () => {
  assert.deepEqual(rulesAt("examples/vscode-project").sort(), ["insecure-transport:internal", "missing-auth:local-tools"]);
});

test("examples/cursor-project: a URL token, and a misspelt package", () => {
  assert.deepEqual(rulesAt("examples/cursor-project").sort(), ["inline-secret:search", "missing-auth:search", "typosquat-name:browser", "unpinned-package:browser"]);
});

test("examples/desktop-style: pinned cmd /c npx and a digest-pinned read-only container are clean", () => {
  const targets = new Set(rulesAt("examples/desktop-style/config.json").map((r) => r.split(":")[1]));
  assert.deepEqual([...targets], ["sandboxed"]);
  assert.deepEqual(rulesAt("examples/desktop-style"), [], "a file with an unknown name is only read when it is named");
});

test("examples/tools: the clean list lints clean, the drifted list is caught by pin and verify", () => {
  assert.deepEqual(lintTools(tools("tools.json"), "tools.json"), []);
  const lock = buildLock(tools("tools.json"));
  assert.deepEqual(verifyTools(tools("tools.json"), lock, "tools.json"), []);
  const found = verifyTools(tools("tools.drifted.json"), lock, "tools.drifted.json").map((f) => `${f.ruleId}:${f.target}`).sort();
  assert.deepEqual(found, ["tool-added:send_report", "tool-changed:read_file", "tool-metadata-changed:search_docs"]);
  const lint = lintTools(tools("tools.drifted.json"), "x").map((f) => f.ruleId).sort();
  assert.deepEqual(lint, ["instruction-phrases", "sensitive-file-reference"]);
});

test("example secrets are obviously fake", () => {
  for (const file of ["project/.mcp.json", "cursor-project/.cursor/mcp.json"]) {
    const text = readFileSync(join(root, "examples", file), "utf8");
    assert.match(text, /example-literal-value-do-not-use|\$\{/);
  }
});

test("the sample output in the README has the version and the totals of a real run", () => {
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const { findings, servers } = scan({ paths: ["examples/project"], config: EMPTY_CONFIG, cwd: root });
  const count = (severity: string) => findings.filter((f) => f.severity === severity).length;
  assert.ok(readme.includes(`mcp-guard ${VERSION} · scan · 1 file(s), ${servers} server(s)`));
  assert.ok(readme.includes(`${count("error")} error(s), ${count("warn")} warning(s), ${count("info")} info`));
});
