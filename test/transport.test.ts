import { test } from "node:test";
import assert from "node:assert/strict";
import { isLocalHost, parseRemote } from "../src/net.js";
import { insecureTransport } from "../src/rules/insecure-transport.js";
import { missingAuth } from "../src/rules/missing-auth.js";
import { run } from "./helpers.js";

const hosts: Array<[string, boolean]> = [
  ["localhost", true],
  ["LOCALHOST", true],
  ["app.localhost", true],
  ["127.0.0.1", true],
  ["127.1.2.3", true],
  ["::1", true],
  ["[::1]", true],
  ["example.com", false],
  ["10.0.0.5", false],
  ["192.168.1.2", false],
  ["0.0.0.0", false],
  ["localhost.example.com", false],
  ["127.0.0.1.evil.com", false],
];
for (const [host, local] of hosts) test(`isLocalHost(${host}) = ${local}`, () => assert.equal(isLocalHost(host), local));

test("parseRemote returns the protocol and host, or nothing", () => {
  assert.deepEqual(parseRemote("https://a.b:8080/x"), { protocol: "https:", hostname: "a.b" });
  assert.equal(parseRemote("not a url"), undefined);
});

const encrypted = ["https://example.com/mcp", "wss://example.com/mcp", "http://localhost:3000/mcp", "http://127.0.0.1/sse", "ws://localhost/x", "http://[::1]:8080/mcp"];
for (const url of encrypted) test(`insecure-transport accepts ${url}`, () => assert.equal(run(insecureTransport, { url }).length, 0));

test("http to a public host is a warning", () => {
  const reports = run(insecureTransport, { url: "http://example.com/mcp" });
  assert.deepEqual(reports.map((r) => r.severity), ["warn"]);
  assert.equal(reports[0]?.pointer, "/mcpServers/srv/url");
});

test("http to a private network address is still not local", () => {
  assert.equal(run(insecureTransport, { url: "http://10.0.0.5/mcp" }).length, 1);
});

test("http with credentials in headers is an error", () => {
  const reports = run(insecureTransport, { url: "http://example.com/mcp", headers: { Authorization: "Bearer ${TOKEN}" } });
  assert.deepEqual(reports.map((r) => r.severity), ["error"]);
});

test("ws:// to a public host is flagged", () => {
  assert.equal(run(insecureTransport, { url: "ws://example.com/mcp" }).length, 1);
});

test("an odd scheme is flagged", () => {
  assert.equal(run(insecureTransport, { url: "ftp://example.com/mcp" }).length, 1);
});

test("an unparsable url gives an info, not a crash", () => {
  assert.deepEqual(run(insecureTransport, { url: "::::" }).map((r) => r.severity), ["info"]);
});

test("the message shows the URL without credentials or query values", () => {
  const [report] = run(insecureTransport, { url: "http://user:hunter2@example.com/mcp?token=abc123" });
  const text = JSON.stringify(report);
  assert.ok(!text.includes("hunter2"));
  assert.ok(!text.includes("abc123"));
});

const tlsOff: Array<[string, Record<string, string>]> = [
  ["NODE_TLS_REJECT_UNAUTHORIZED=0", { NODE_TLS_REJECT_UNAUTHORIZED: "0" }],
  ["PYTHONHTTPSVERIFY=0", { PYTHONHTTPSVERIFY: "0" }],
  ["GIT_SSL_NO_VERIFY=true", { GIT_SSL_NO_VERIFY: "true" }],
];
for (const [name, env] of tlsOff) {
  test(`TLS check switched off by env: ${name}`, () => {
    assert.deepEqual(run(insecureTransport, { command: "node", args: ["s.js"], env }).map((r) => r.severity), ["error"]);
  });
}

test("NODE_TLS_REJECT_UNAUTHORIZED=1 is fine", () => {
  assert.equal(run(insecureTransport, { command: "node", env: { NODE_TLS_REJECT_UNAUTHORIZED: "1" } }).length, 0);
});

test("--insecure style flags are errors", () => {
  assert.equal(run(insecureTransport, { command: "npx", args: ["pkg@1.0.0", "--insecure"] }).length, 1);
  assert.equal(run(insecureTransport, { command: "node", args: ["s.js", "--no-check-certificate"] }).length, 1);
});

test("-k only counts for curl", () => {
  assert.equal(run(insecureTransport, { command: "curl", args: ["-k", "https://e.com"] }).length, 1);
  assert.equal(run(insecureTransport, { command: "node", args: ["s.js", "-k", "3"] }).length, 0);
});

test("missing-auth: https server without credential is an info", () => {
  const reports = run(missingAuth, { url: "https://example.com/mcp" });
  assert.deepEqual(reports.map((r) => r.severity), ["info"]);
  assert.match(reports[0]?.message ?? "", /OAuth/);
});

test("missing-auth: a local http server without credential is a warning", () => {
  assert.deepEqual(run(missingAuth, { url: "http://localhost:8080/mcp" }).map((r) => r.severity), ["warn"]);
});

const authed: Array<[string, Record<string, string>]> = [
  ["Authorization", { Authorization: "Bearer ${TOKEN}" }],
  ["X-API-Key", { "X-API-Key": "${KEY}" }],
  ["Api-Key", { "Api-Key": "${KEY}" }],
  ["a secret-named header", { "X-Service-Token": "${T}" }],
  ["Cookie", { Cookie: "s=${S}" }],
];
for (const [name, headers] of authed) {
  test(`missing-auth accepts ${name}`, () => assert.equal(run(missingAuth, { url: "https://example.com/mcp", headers }).length, 0));
}

test("missing-auth accepts an oauth block", () => {
  assert.equal(run(missingAuth, { url: "https://example.com/mcp", oauth: true }).length, 0);
});

test("missing-auth: a harmless header is not a credential", () => {
  assert.equal(run(missingAuth, { url: "https://example.com/mcp", headers: { "X-Request-Source": "editor" } }).length, 1);
});

test("missing-auth ignores stdio servers", () => {
  assert.equal(run(missingAuth, { command: "node", args: ["s.js"] }).length, 0);
});
