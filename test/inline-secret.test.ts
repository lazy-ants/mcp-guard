import { test } from "node:test";
import assert from "node:assert/strict";
import { inlineSecret, isReference, isSecretName } from "../src/rules/inline-secret.js";
import { run, type ServerInput } from "./helpers.js";

// Token-shaped strings are assembled at run time so this file contains no real-looking secrets.
const gh = "ghp_" + "a1B2c3D4e5".repeat(4);
const pat = "github_pat_" + "A1b2C3d4E5".repeat(6);
const aws = "AKIA" + "ABCDEFGHIJKLMNOP";
const slack = "xoxb-" + "1234567890-abcdefghij";
const stripe = "sk_live_" + "abcdefghijklmnop1234";
const google = "AIza" + "Sy" + "A".repeat(33);
const npmTok = "npm_" + "a1B2c3D4e5".repeat(3) + "a1B2c3";
const sk = "sk-" + "proj".padEnd(8, "x") + "AbCdEfGhIjKlMnOpQrSt";
const jwt = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmnop";
const pem = "-----BEGIN " + "RSA PRIVATE KEY-----";
const literal = "hunter2-correct-horse-battery";

function leaks(input: ServerInput, secrets: string[]): void {
  // `secrets` is the internal scrub list; everything else is what reaches the user.
  const text = JSON.stringify(run(inlineSecret, input).map(({ secrets: _secrets, ...shown }) => shown));
  for (const secret of secrets) assert.ok(!text.includes(secret), `output leaked ${secret.slice(0, 6)}…`);
}

const shapes: Array<[string, string]> = [
  ["GitHub classic token", gh],
  ["GitHub fine-grained token", pat],
  ["AWS access key id", aws],
  ["Slack token", slack],
  ["Stripe key", stripe],
  ["Google API key", google],
  ["npm token", npmTok],
  ["sk- API key", sk],
  ["JWT", jwt],
  ["private key header", pem],
];
for (const [name, value] of shapes) {
  test(`recognises by shape, under an innocent env name: ${name}`, () => {
    const reports = run(inlineSecret, { command: "node", args: ["s.js"], env: { SOME_SETTING: value } });
    assert.equal(reports.length, 1);
    assert.equal(reports[0]?.pointer, "/mcpServers/srv/env/SOME_SETTING");
    leaks({ command: "node", env: { SOME_SETTING: value } }, [value]);
  });
  test(`recognises by shape in an argument: ${name}`, () => {
    assert.equal(run(inlineSecret, { command: "node", args: ["s.js", value] }).length, 1);
  });
  test(`recognises by shape in a header: ${name}`, () => {
    assert.equal(run(inlineSecret, { url: "https://e.com/mcp", headers: { "X-Custom": value } }).length, 1);
  });
}

const secretNames = ["GITHUB_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN", "API_KEY", "MY_API_KEY", "apiKey", "clientSecret", "DB_PASSWORD", "AWS_SECRET_ACCESS_KEY", "x-api-key", "PRIVATE_KEY", "AUTH_TOKEN", "SIGNING_KEY", "passphrase", "CREDENTIALS"];
for (const name of secretNames) {
  test(`secret-like name with a literal value is flagged: ${name}`, () => {
    assert.equal(run(inlineSecret, { command: "node", env: { [name]: literal } }).length, 1);
    leaks({ command: "node", env: { [name]: literal } }, [literal]);
  });
}

const notSecretNames = ["TOKEN_FILE", "API_KEY_FILE", "SECRET_PATH", "AUTH_URL", "TOKEN_URL", "ACCESS_KEY_ID", "CLIENT_ID", "PASSWORD_PROMPT_ENABLED", "NODE_ENV", "PORT", "LOG_LEVEL", "TOKEN_TYPE", "SECRET_NAME", "KEY_ID"];
for (const name of notSecretNames) {
  test(`name that only mentions a secret is not flagged: ${name}`, () => {
    assert.equal(isSecretName(name), false);
    assert.equal(run(inlineSecret, { command: "node", env: { [name]: "some-long-literal-value-123" } }).length, 0);
  });
}

const references = ["${GITHUB_TOKEN}", "${env:GITHUB_TOKEN}", "${input:api-key}", "$GITHUB_TOKEN", "%GITHUB_TOKEN%", "Bearer ${TOKEN}", "Bearer ${env:TOKEN}", "", "<your-token>", "YOUR_API_KEY_HERE", "changeme", "xxxxxxxxxxxx", "****", "${A}${B}", "[redacted]"];
for (const value of references) {
  test(`reference or placeholder is accepted: ${JSON.stringify(value)}`, () => {
    assert.equal(isReference(value), true);
    assert.equal(run(inlineSecret, { command: "node", env: { API_KEY: value } }).length, 0);
  });
}

test("a short value under a secret name is not flagged", () => {
  assert.equal(run(inlineSecret, { command: "node", env: { TOKEN_MODE: "on", API_KEY: "1234" } }).length, 0);
});

test("a path under a secret name is not flagged", () => {
  assert.equal(run(inlineSecret, { command: "node", env: { SECRET: "/run/secrets/token", KEY: "~/keys/x" } }).length, 0);
});

test("Authorization header with a literal bearer token is flagged, the reference form is not", () => {
  assert.equal(run(inlineSecret, { url: "https://e.com/mcp", headers: { Authorization: `Bearer ${literal}` } }).length, 1);
  assert.equal(run(inlineSecret, { url: "https://e.com/mcp", headers: { Authorization: "Bearer ${TOKEN}" } }).length, 0);
  leaks({ url: "https://e.com/mcp", headers: { Authorization: `Bearer ${literal}` } }, [literal]);
});

test("X-API-Key header with a literal value is flagged", () => {
  assert.equal(run(inlineSecret, { url: "https://e.com/mcp", headers: { "X-API-Key": literal } }).length, 1);
});

test("Authorization header with Basic credentials is flagged", () => {
  assert.equal(run(inlineSecret, { url: "https://e.com", headers: { Authorization: "Basic dXNlcjpwYXNzd29yZA==" } }).length, 1);
});

test("an unrelated header with an ordinary value is fine", () => {
  assert.equal(run(inlineSecret, { url: "https://e.com", headers: { "Content-Type": "application/json", "X-Request-Source": "editor" } }).length, 0);
});

test("--token=value and --token value in args", () => {
  assert.equal(run(inlineSecret, { command: "node", args: ["s.js", `--token=${literal}`] }).length, 1);
  assert.equal(run(inlineSecret, { command: "node", args: ["s.js", "--api-key", literal] }).length, 1);
  assert.equal(run(inlineSecret, { command: "node", args: ["s.js", "--token", "${TOKEN}"] }).length, 0);
  assert.equal(run(inlineSecret, { command: "node", args: ["s.js", "--token-file", "/run/secrets/t"] }).length, 0);
  leaks({ command: "node", args: ["s.js", "--api-key", literal] }, [literal]);
});

test("docker -e NAME=value with a secret name is flagged; -e NAME alone is not", () => {
  assert.equal(run(inlineSecret, { command: "docker", args: ["run", "-e", `GITHUB_TOKEN=${literal}`, "img:1.0"] }).length, 1);
  assert.equal(run(inlineSecret, { command: "docker", args: ["run", "-e", "GITHUB_TOKEN", "img:1.0"] }).length, 0);
});

test("an Authorization header passed as an argument", () => {
  assert.equal(run(inlineSecret, { command: "node", args: ["s.js", `Authorization: Bearer ${literal}`] }).length, 1);
});

test("password in a URL", () => {
  const reports = run(inlineSecret, { url: `https://user:${literal}@example.com/mcp` });
  assert.equal(reports.length, 1);
  assert.equal(reports[0]?.pointer, "/mcpServers/srv/url");
  leaks({ url: `https://user:${literal}@example.com/mcp` }, [literal]);
});

test("a user name that is the token in the URL", () => {
  assert.equal(run(inlineSecret, { url: `https://${literal}@example.com/mcp` }).length, 1);
});

test("token in the URL query is flagged and the message cites the rule that tokens do not belong there", () => {
  const reports = run(inlineSecret, { url: `https://example.com/mcp?access_token=${literal}&x=1` });
  assert.equal(reports.length, 1);
  assert.match(reports[0]?.message ?? "", /access_token/);
  leaks({ url: `https://example.com/mcp?access_token=${literal}&x=1` }, [literal]);
});

test("a query value that is a reference is fine", () => {
  assert.equal(run(inlineSecret, { url: "https://example.com/mcp?token=${TOKEN}" }).length, 0);
});

test("a plain query is fine", () => {
  assert.equal(run(inlineSecret, { url: "https://example.com/mcp?region=eu&page=2" }).length, 0);
});

test("a token-shaped query value is flagged under any key", () => {
  assert.equal(run(inlineSecret, { url: `https://example.com/mcp?x=${gh}` }).length, 1);
});

test("a URL in args with a password", () => {
  assert.equal(run(inlineSecret, { command: "node", args: ["s.js", `https://u:${literal}@e.com`] }).length, 1);
});

test("the same secret in two places is reported twice, at each pointer", () => {
  const reports = run(inlineSecret, { command: "node", args: ["--token=" + literal], env: { TOKEN: literal } });
  assert.deepEqual(reports.map((r) => r.pointer).sort(), ["/mcpServers/srv/args/0", "/mcpServers/srv/env/TOKEN"]);
});

test("a secret that matches both by name and by shape is reported once", () => {
  assert.equal(run(inlineSecret, { command: "node", env: { GITHUB_TOKEN: gh } }).length, 1);
});

test("the report carries the secret only in the scrub list", () => {
  const [report] = run(inlineSecret, { command: "node", env: { API_KEY: literal } });
  assert.deepEqual(report?.secrets, [literal]);
  assert.ok(!(report?.message ?? "").includes(literal));
  assert.match(report?.message ?? "", /\[redacted len=\d+ sha256:[0-9a-f]{6}\]/);
});

test("nothing to report for an entry without credentials", () => {
  assert.equal(run(inlineSecret, { command: "npx", args: ["-y", "pkg@1.0.0", "--port", "3000"], env: { LOG_LEVEL: "debug" } }).length, 0);
});

test("a stray % in the user info of a URL is a secret like any other, not a crash", () => {
  const hits = run(inlineSecret, { url: "https://user:50%off-zz@h.example/mcp" });
  assert.equal(hits.length, 1);
  assert.deepEqual(hits[0]?.secrets, ["50%off-zz"]);
  assert.doesNotMatch(hits[0]?.message ?? "", /off-zz/);
  assert.equal(run(inlineSecret, { command: "npx", args: ["https://%zz-token-%@h.example/mcp"] }).length, 1);
});

test("the default of a variable is a literal", () => {
  const secret = "hunter2-prod-9931";
  for (const value of [`\${DB_PASSWORD:-${secret}}`, `Bearer \${DB_PASSWORD:-${secret}}`]) {
    const hits = run(inlineSecret, { command: "node", env: { DB_PASSWORD: value } });
    assert.deepEqual(hits.map((h) => h.secrets), [[secret]], value);
    assert.doesNotMatch(hits[0]?.message ?? "", /hunter2/);
  }
  assert.equal(run(inlineSecret, { url: `https://h.example/mcp?token=\${T:-${secret}}` }).length, 1);
  for (const value of ["${DB_PASSWORD:-}", "${DB_PASSWORD:-changeme}", "${DB_PASSWORD:-${OTHER_PASSWORD}}", "${input:db-password-prod}", "${env:DB_PASSWORD}"]) {
    assert.equal(run(inlineSecret, { command: "node", env: { DB_PASSWORD: value } }).length, 0, value);
  }
});
