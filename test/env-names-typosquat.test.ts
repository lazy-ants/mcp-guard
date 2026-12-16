import { test } from "node:test";
import assert from "node:assert/strict";
import { duplicateServerNames } from "../src/rules/duplicate-server-names.js";
import { sensitiveEnvPassthrough } from "../src/rules/sensitive-env-passthrough.js";
import { editDistance, OFFICIAL_PACKAGES, typosquatName } from "../src/rules/typosquat-name.js";
import { run, server, type ServerInput } from "./helpers.js";

test("envFile is reported at its own pointer", () => {
  const reports = run(sensitiveEnvPassthrough, { command: "node", args: ["s.js"], envFile: "${workspaceFolder}/.env" });
  assert.equal(reports.length, 1);
  assert.equal(reports[0]?.pointer, "/mcpServers/srv/envFile");
});

test("docker --env-file, both spellings", () => {
  const a = run(sensitiveEnvPassthrough, { command: "docker", args: ["run", "--env-file", ".env", "img:1"] });
  const b = run(sensitiveEnvPassthrough, { command: "docker", args: ["run", "--env-file=.env", "img:1"] });
  assert.equal(a.length, 1);
  assert.equal(a[0]?.pointer, "/mcpServers/srv/args/2");
  assert.equal(b.length, 1);
  assert.equal(b[0]?.pointer, "/mcpServers/srv/args/1");
});

test("printenv and a bare env dump the environment", () => {
  assert.deepEqual(run(sensitiveEnvPassthrough, { command: "printenv" }).map((r) => r.severity), ["error"]);
  assert.deepEqual(run(sensitiveEnvPassthrough, { command: "env" }).map((r) => r.severity), ["error"]);
});

test("printenv NAME and env with a program are fine", () => {
  assert.equal(run(sensitiveEnvPassthrough, { command: "printenv", args: ["HOME"] }).length, 0);
  assert.equal(run(sensitiveEnvPassthrough, { command: "env", args: ["A=1", "node", "s.js"] }).length, 0);
});

test("docker -e forwarding a secret-named host variable is an info; a named plain variable is not", () => {
  assert.deepEqual(run(sensitiveEnvPassthrough, { command: "docker", args: ["run", "-e", "GITHUB_TOKEN", "img:1"] }).map((r) => r.severity), ["info"]);
  assert.deepEqual(run(sensitiveEnvPassthrough, { command: "docker", args: ["run", "-e", "GITHUB_TOKEN=${GITHUB_TOKEN}", "img:1"] }).map((r) => r.severity), ["info"]);
  assert.equal(run(sensitiveEnvPassthrough, { command: "docker", args: ["run", "-e", "LOG_LEVEL", "img:1"] }).length, 0);
  assert.equal(run(sensitiveEnvPassthrough, { command: "docker", args: ["run", "-e", "MODE=fast", "img:1"] }).length, 0);
});

test("an env object with named references is the recommended form and is fine", () => {
  assert.equal(run(sensitiveEnvPassthrough, { command: "npx", args: ["pkg@1.0.0"], env: { TOKEN: "${TOKEN}" } }).length, 0);
});

test("remote servers are ignored by the env rule", () => {
  assert.equal(run(sensitiveEnvPassthrough, { url: "https://e.com/mcp" }).length, 0);
});

const distances: Array<[string, string, number]> = [
  ["", "", 0],
  ["abc", "abc", 0],
  ["abc", "abd", 1],
  ["abc", "ab", 1],
  ["abc", "abcd", 1],
  ["kitten", "sitting", 3],
  ["mcp-server-git", "mcp-server-gti", 2],
  ["flaw", "lawn", 2],
];
for (const [a, b, d] of distances) test(`editDistance(${JSON.stringify(a)}, ${JSON.stringify(b)}) = ${d}`, () => assert.equal(editDistance(a, b), d));

const exact: ServerInput[] = OFFICIAL_PACKAGES.map((name) => ({ command: name.startsWith("@") ? "npx" : "uvx", args: ["-y", `${name}@1.0.0`] }));
exact.forEach((input, i) =>
  test(`the official package is never reported: ${OFFICIAL_PACKAGES[i]}`, () => assert.equal(run(typosquatName, input).length, 0)),
);

const squats: Array<[string, string, string[], string]> = [
  ["npm one letter off", "npx", ["@modelcontextprotocol/server-memry@1.0.0"], "warn"],
  ["npm scope typo", "npx", ["@modelcontextprotcol/server-memory@1.0.0"], "warn"],
  ["npm swapped letters", "npx", ["@modelcontextprotocol/server-filesytem@1.0.0"], "warn"],
  ["pypi one letter off", "uvx", ["mcp-server-gti==1.0.0"], "warn"],
  ["pypi extra letter", "uvx", ["mcp-server-fetchh==1.0.0"], "warn"],
  ["unscoped look-alike of a scoped package is not matched by basename", "npx", ["server-memory@1.0.0"], ""],
  ["same name under a close scope", "npx", ["@modelcontextprotocal/server-memory@1.0.0"], "warn"],
  ["same name under a different scope", "npx", ["@acme/server-memory@1.0.0"], "info"],
];
for (const [name, command, args, severity] of squats) {
  test(`typosquat: ${name}`, () => {
    const reports = run(typosquatName, { command, args });
    if (severity === "") assert.equal(reports.length, 0);
    else assert.deepEqual(reports.map((r) => r.severity), [severity]);
  });
}

const unrelated: Array<[string, string[]]> = [
  ["npx", ["@modelcontextprotocol/server-everything@1.0.0"]],
  ["npx", ["@modelcontextprotocol/server-time@1.0.0"]],
  ["npx", ["left-pad@1.3.0"]],
  ["uvx", ["mcp-server-time==1.0.0"]],
  ["uvx", ["black==24.0.0"]],
  ["npx", ["@playwright/mcp@1.0.0"]],
];
for (const [command, args] of unrelated) test(`typosquat: unrelated package ${args[0]} is silent`, () => assert.equal(run(typosquatName, { command, args }).length, 0));

test("short names are not compared by edit distance", () => {
  assert.equal(run(typosquatName, { command: "npx", args: ["abc@1.0.0"] }).length, 0);
});

test("git and URL specs are skipped", () => {
  assert.equal(run(typosquatName, { command: "npx", args: ["github:o/mcp-server-gti"] }).length, 0);
});

test("typosquat message names the real package, and the match works with a missing version", () => {
  const [report] = run(typosquatName, { command: "npx", args: ["-y", "@modelcontextprotocol/server-memry"] });
  assert.match(report?.message ?? "", /@modelcontextprotocol\/server-memory/);
});

function dup(list: Array<ServerInput & { name: string; file: string }>) {
  const servers = list.map((s) => server(s));
  const reports: Array<{ name: string; file: string; message: string; pointer: string | undefined }> = [];
  duplicateServerNames.checkAll(servers, (s, r) => reports.push({ name: s.name, file: s.file, message: r.message, pointer: r.pointer }));
  return reports;
}

test("same name, different definition in two files is reported on the later one", () => {
  const reports = dup([
    { name: "db", file: "a.json", command: "npx", args: ["pkg-a@1.0.0"] },
    { name: "db", file: "b.json", command: "npx", args: ["pkg-b@1.0.0"] },
  ]);
  assert.equal(reports.length, 1);
  assert.equal(reports[0]?.file, "b.json");
  assert.match(reports[0]?.message ?? "", /a\.json/);
});

test("same name and same definition is not reported", () => {
  assert.equal(dup([
    { name: "db", file: "a.json", command: "npx", args: ["pkg@1.0.0"] },
    { name: "db", file: "b.json", command: "npx", args: ["pkg@1.0.0"] },
  ]).length, 0);
});

test("names that differ only by case or separators are look-alikes", () => {
  const reports = dup([
    { name: "github", file: "a.json", command: "node" },
    { name: "Git-Hub", file: "a.json", command: "node" },
    { name: "git_hub", file: "a.json", command: "node" },
  ]);
  assert.equal(reports.length, 2);
  assert.match(reports[0]?.message ?? "", /looks like/);
});

test("different names are left alone", () => {
  assert.equal(dup([
    { name: "github", file: "a.json", command: "node" },
    { name: "gitlab", file: "a.json", command: "node" },
  ]).length, 0);
});

test("a single server is never a duplicate", () => {
  assert.equal(dup([{ name: "x", file: "a.json", command: "node" }]).length, 0);
});

test("same name in the same file under both maps mentions the pointer", () => {
  const reports = dup([
    { name: "x", file: "a.json", command: "node", args: ["a"] },
    { name: "x", file: "a.json", command: "node", args: ["b"] },
  ]);
  assert.match(reports[0]?.message ?? "", /same file/);
});
