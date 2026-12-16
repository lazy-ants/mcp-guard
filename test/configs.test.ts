import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { discover, escapePointer, loadConfig, UsageError } from "../src/configs.js";

function workdir(): { dir: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-"));
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

function load(content: string) {
  const { dir, done } = workdir();
  try {
    const file = join(dir, "config.json");
    writeFileSync(file, content);
    return loadConfig(file);
  } finally {
    done();
  }
}

test("Claude Code style .mcp.json: stdio and http servers", () => {
  const result = load(
    JSON.stringify({
      mcpServers: {
        memory: { command: "npx", args: ["-y", "@modelcontextprotocol/server-memory"], env: { A: "1" } },
        api: { type: "http", url: "https://example.com/mcp", headers: { Authorization: "Bearer ${TOKEN}" } },
        legacy: { type: "sse", url: "https://example.com/sse" },
      },
    }),
  );
  assert.equal(result.findings.length, 0);
  assert.deepEqual(result.servers.map((s) => [s.name, s.kind]), [["memory", "stdio"], ["api", "remote"], ["legacy", "remote"]]);
  const memory = result.servers[0];
  assert.deepEqual(memory?.args, ["-y", "@modelcontextprotocol/server-memory"]);
  assert.deepEqual(memory?.env, [{ key: "A", value: "1", pointer: "/mcpServers/memory/env/A" }]);
  assert.equal(result.servers[1]?.headers[0]?.pointer, "/mcpServers/api/headers/Authorization");
});

test("VS Code style mcp.json uses `servers` and ignores `inputs`", () => {
  const result = load(
    `{
      // comments are allowed in this file
      "inputs": [{ "type": "promptString", "id": "api-key", "password": true }],
      "servers": {
        "docs": { "type": "http", "url": "https://example.com/mcp", "headers": { "X-Api-Key": "\${input:api-key}" } },
        "local": { "type": "stdio", "command": "node", "args": ["server.js"], },
      },
    }`,
  );
  assert.equal(result.findings.length, 0);
  assert.deepEqual(result.servers.map((s) => [s.name, s.kind, s.pointer]), [
    ["docs", "remote", "/servers/docs"],
    ["local", "stdio", "/servers/local"],
  ]);
});

test("Cursor style config with ${env:NAME} references", () => {
  const result = load(JSON.stringify({ mcpServers: { x: { url: "https://example.com/mcp", headers: { Authorization: "Bearer ${env:TOKEN}" } } } }));
  assert.equal(result.servers[0]?.kind, "remote");
});

test("a url with no type is remote, a command with no type is stdio", () => {
  const result = load(JSON.stringify({ mcpServers: { a: { url: "https://e.com" }, b: { command: "node" } } }));
  assert.deepEqual(result.servers.map((s) => s.kind), ["remote", "stdio"]);
});

test("oauth object is recorded", () => {
  const result = load(JSON.stringify({ mcpServers: { a: { type: "http", url: "https://e.com", oauth: { clientId: "x" } } } }));
  assert.equal(result.servers[0]?.hasOAuth, true);
});

test("type is lowercased and numbers/booleans in env become strings", () => {
  const result = load(JSON.stringify({ mcpServers: { a: { type: "HTTP", url: "https://e.com", headers: { N: 5, B: true, O: { x: 1 } } } } }));
  assert.equal(result.servers[0]?.type, "http");
  assert.deepEqual(result.servers[0]?.headers.map((h) => h.value), ["5", "true"]);
});

test("a server entry with neither command nor url is reported", () => {
  const result = load(JSON.stringify({ mcpServers: { broken: { args: ["x"] }, notAnObject: 5 } }));
  assert.equal(result.servers.length, 0);
  assert.deepEqual(result.findings.map((f) => [f.ruleId, f.target, f.pointer]), [
    ["invalid-server-entry", "broken", "/mcpServers/broken"],
    ["invalid-server-entry", "notAnObject", "/mcpServers/notAnObject"],
  ]);
});

test("a file without a server map is reported as not covered", () => {
  const result = load(JSON.stringify({ editor: { fontSize: 12 } }));
  assert.deepEqual(result.findings.map((f) => f.ruleId), ["unrecognized-config"]);
});

test("a top-level array is reported as not covered", () => {
  assert.deepEqual(load("[]").findings.map((f) => f.ruleId), ["unrecognized-config"]);
});

test("malformed JSON becomes a finding that never quotes the content", () => {
  const secret = "ghp_" + "Z9y8X7w6V5".repeat(4);
  const result = load(`{"mcpServers": {"a": {"env": {"T": "${secret}"}}}`);
  assert.equal(result.findings[0]?.ruleId, "config-parse-error");
  assert.ok(!JSON.stringify(result.findings).includes(secret));
});

test("a file over the size cap is not read", () => {
  const { dir, done } = workdir();
  try {
    const file = join(dir, "big.json");
    writeFileSync(file, JSON.stringify({ mcpServers: {}, pad: "x".repeat(200) }));
    const result = loadConfig(file, 100);
    assert.equal(result.findings[0]?.ruleId, "config-parse-error");
    assert.match(result.findings[0]?.message ?? "", /larger than 100 bytes/);
  } finally {
    done();
  }
});

test("a missing file is a finding when loaded directly", () => {
  const result = loadConfig(join(tmpdir(), "mcp-guard-does-not-exist.json"));
  assert.equal(result.findings[0]?.ruleId, "config-parse-error");
  assert.match(result.findings[0]?.message ?? "", /ENOENT/);
});

test("server names with slashes and tildes produce valid JSON pointers", () => {
  assert.equal(escapePointer("a/b~c"), "a~1b~0c");
  const result = load(JSON.stringify({ mcpServers: { "a/b~c": { command: "node" } } }));
  assert.equal(result.servers[0]?.pointer, "/mcpServers/a~1b~0c");
});

test("a server named __proto__ is read as an ordinary server", () => {
  const result = load('{"mcpServers": {"__proto__": {"command": "node"}}}');
  assert.equal(result.servers[0]?.name, "__proto__");
  assert.equal(({} as Record<string, unknown>)["command"], undefined);
});

test("both maps in one file are read", () => {
  const result = load(JSON.stringify({ mcpServers: { a: { command: "x" } }, servers: { b: { command: "y" } } }));
  assert.deepEqual(result.servers.map((s) => s.name), ["a", "b"]);
});

test("discover: a directory yields only the known file names", () => {
  const { dir, done } = workdir();
  try {
    writeFileSync(join(dir, ".mcp.json"), "{}");
    mkdirSync(join(dir, ".vscode"));
    writeFileSync(join(dir, ".vscode", "mcp.json"), "{}");
    mkdirSync(join(dir, ".cursor"));
    writeFileSync(join(dir, ".cursor", "mcp.json"), "{}");
    writeFileSync(join(dir, "other.json"), "{}");
    mkdirSync(join(dir, "nested"));
    writeFileSync(join(dir, "nested", ".mcp.json"), "{}");
    const found = discover([dir]).files.map((f) => relative(dir, f).split(sep).join("/")).sort();
    assert.deepEqual(found, [".cursor/mcp.json", ".mcp.json", ".vscode/mcp.json"]);
  } finally {
    done();
  }
});

test("discover: an explicit file is used whatever its name", () => {
  const { dir, done } = workdir();
  try {
    const file = join(dir, "anything.json");
    writeFileSync(file, "{}");
    assert.equal(discover([file]).files.length, 1);
  } finally {
    done();
  }
});

test("discover: a missing path is a usage error", () => {
  assert.throws(() => discover([join(tmpdir(), "mcp-guard-nope")]), UsageError);
});

test("discover: a symlink inside the directory to a file inside it is followed", () => {
  const { dir, done } = workdir();
  try {
    writeFileSync(join(dir, "real.json"), "{}");
    symlinkSync(join(dir, "real.json"), join(dir, ".mcp.json"));
    const result = discover([dir]);
    assert.equal(result.files.length, 1);
    assert.equal(result.skipped.length, 0);
  } finally {
    done();
  }
});

test("discover: a symlink that leaves the directory is skipped and reported", () => {
  const outside = workdir();
  const { dir, done } = workdir();
  try {
    writeFileSync(join(outside.dir, "secret.json"), "{}");
    symlinkSync(join(outside.dir, "secret.json"), join(dir, ".mcp.json"));
    const result = discover([dir]);
    assert.equal(result.files.length, 0);
    assert.match(result.skipped[0]?.reason ?? "", /outside/);
  } finally {
    done();
    outside.done();
  }
});

test("discover: a broken symlink is skipped", () => {
  const { dir, done } = workdir();
  try {
    symlinkSync(join(dir, "missing.json"), join(dir, ".mcp.json"));
    const result = discover([dir]);
    assert.equal(result.files.length, 0);
    assert.match(result.skipped[0]?.reason ?? "", /broken/);
  } finally {
    done();
  }
});

test("discover: the same file given twice is read once", () => {
  const { dir, done } = workdir();
  try {
    writeFileSync(join(dir, ".mcp.json"), "{}");
    assert.equal(discover([dir, join(dir, ".mcp.json")]).files.length, 1);
  } finally {
    done();
  }
});
