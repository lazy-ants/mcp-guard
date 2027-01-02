import { test } from "node:test";
import assert from "node:assert/strict";
import { unpinnedPackage } from "../src/rules/unpinned-package.js";
import { run } from "./helpers.js";

const flagged: Array<[string, string, string[]]> = [
  ["npx without version", "npx", ["-y", "@modelcontextprotocol/server-memory"]],
  ["npx @latest", "npx", ["-y", "pkg@latest"]],
  ["npx range", "npx", ["pkg@^1.0.0"]],
  ["npx -p unpinned", "npx", ["-p", "a", "a-cli"]],
  ["bunx unpinned", "bunx", ["pkg"]],
  ["pnpm dlx unpinned", "pnpm", ["dlx", "pkg"]],
  ["uvx unpinned", "uvx", ["mcp-server-git"]],
  ["uvx @latest", "uvx", ["mcp-server-git@latest"]],
  ["pipx run unpinned", "pipx", ["run", "pkg"]],
  ["docker no tag", "docker", ["run", "-i", "--rm", "img"]],
  ["docker latest", "docker", ["run", "img:latest"]],
  ["git branch", "npx", ["github:o/r#main"]],
  ["sh -c wrapped", "sh", ["-c", "npx -y pkg"]],
  ["cmd /c wrapped", "cmd", ["/c", "npx", "-y", "pkg"]],
];
for (const [name, command, args] of flagged) {
  test(`flags: ${name}`, () => {
    const reports = run(unpinnedPackage, { command, args });
    assert.equal(reports.length, 1, JSON.stringify(reports));
    assert.ok(reports[0]?.pointer?.startsWith("/mcpServers/srv/"));
  });
}

const quiet: Array<[string, string, string[]]> = [
  ["npx exact", "npx", ["-y", "pkg@1.2.3"]],
  ["npx scoped exact", "npx", ["-y", "@modelcontextprotocol/server-memory@1.2.3"]],
  ["uvx exact", "uvx", ["mcp-server-git==1.2.3"]],
  ["uvx --from exact", "uvx", ["--from", "pkg==1.2.3", "pkg"]],
  ["docker tag", "docker", ["run", "img:1.2.3"]],
  ["docker digest", "docker", ["run", "img@sha256:" + "a".repeat(64)]],
  ["local path", "npx", ["./local-server"]],
  ["plain node", "node", ["server.js"]],
  ["commit pinned git", "npx", ["github:o/r#0123456789abcdef0123456789abcdef01234567"]],
  ["cmd /c exact", "cmd", ["/c", "npx", "-y", "pkg@1.2.3"]],
];
for (const [name, command, args] of quiet) {
  test(`silent: ${name}`, () => assert.equal(run(unpinnedPackage, { command, args }).length, 0));
}

test("a remote server has nothing to pin", () => {
  assert.equal(run(unpinnedPackage, { url: "https://example.com/mcp" }).length, 0);
});

test("the message names the package and the runner, and the fix shows the shape of a pinned spec", () => {
  const [report] = run(unpinnedPackage, { command: "npx", args: ["-y", "@modelcontextprotocol/server-memory"] });
  assert.match(report?.message ?? "", /@modelcontextprotocol\/server-memory/);
  assert.match(report?.message ?? "", /npx/);
  assert.match(report?.fix ?? "", /@<exact version>/);
});

test("a URL spec never leaks its credentials into the message", () => {
  const [report] = run(unpinnedPackage, { command: "npx", args: ["https://user:hunter2@example.com/p.tgz?token=abc123"] });
  const text = JSON.stringify(report);
  assert.ok(!text.includes("hunter2"));
  assert.ok(!text.includes("abc123"));
});

test("two packages in one entry are reported separately", () => {
  const reports = run(unpinnedPackage, { command: "npx", args: ["-p", "a", "-p", "b", "cli"] });
  assert.equal(reports.length, 2);
});

test("the fragment of a git source does not hide its commit", () => {
  const commit = "0123456789abcdef".repeat(3).slice(0, 40);
  const from = (spec: string) => run(unpinnedPackage, { command: "uvx", args: ["--from", spec, "mcp-server-git"] });
  const repo = "git+https://github.com/o/servers";
  for (const fragment of ["#subdirectory=src/git", "#egg=mcp-server-git", "#egg=x&subdirectory=src/git"]) {
    assert.equal(from(`${repo}@${commit}${fragment}`).length, 0, fragment);
    for (const ref of ["", "@main", "@v1.2.3"]) {
      const hits = from(`${repo}${ref}${fragment}`);
      assert.equal(hits.length, 1, `${ref}${fragment}`);
      assert.match(hits[0]?.message ?? "", /"https:\/\/github\.com\/o\/servers"/);
    }
  }
  assert.equal(from(`${repo}#${commit}`).length, 1, "a commit in the fragment pins nothing");
});
