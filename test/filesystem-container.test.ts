import { test } from "node:test";
import assert from "node:assert/strict";
import { inspectLaunch } from "../src/launch.js";
import { classifyPath, looksLikePath, normalisePath, parseMount } from "../src/paths.js";
import { broadFilesystemAccess } from "../src/rules/broad-filesystem-access.js";
import { privilegedContainer } from "../src/rules/privileged-container.js";
import { run, server } from "./helpers.js";

const classes: Array<[string, string]> = [
  ["/", "root"],
  ["/*", "root"],
  ["C:\\", "root"],
  ["c:/", "root"],
  ["D:", "root"],
  ["~", "home"],
  ["~/", "home"],
  ["$HOME", "home"],
  ["${HOME}", "home"],
  ["${env:HOME}", "home"],
  ["%USERPROFILE%", "home"],
  ["${userHome}", "home"],
  ["/Users/alex", "home"],
  ["/home/alex", "home"],
  ["/root", "home"],
  ["C:\\Users\\alex", "home"],
  ["/Users", "all-homes"],
  ["/home", "all-homes"],
  ["~/.ssh", "sensitive"],
  ["~/.ssh/id_rsa", "sensitive"],
  ["$HOME/.aws", "sensitive"],
  ["/Users/alex/.gnupg", "sensitive"],
  ["/home/alex/.kube/config", "sensitive"],
  ["%USERPROFILE%\\.azure", "sensitive"],
  ["~/.config/gcloud", "sensitive"],
  ["~/Library/Keychains", "sensitive"],
  ["~/.npmrc", "sensitive"],
  ["/etc", "system"],
  ["/etc/nginx", "system"],
  ["/var/run/docker.sock", "system"],
  ["/usr", "system"],
  ["C:\\Windows\\System32", "system"],
  ["/proc", "system"],
  ["/Users/alex/projects/app", "ok"],
  ["~/projects/app", "ok"],
  ["./data", "ok"],
  ["/srv/app", "ok"],
  ["/tmp/work", "ok"],
  ["/var/www/site", "ok"],
  ["$HOME/work/repo", "ok"],
  ["/home/alex/.config/app", "ok"],
  ["/home/alex/my.ssh.notes", "ok"],
];
for (const [path, level] of classes) test(`classifyPath(${path}) = ${level}`, () => assert.equal(classifyPath(path).level, level));

test("normalisePath handles quotes, backslashes and trailing slashes", () => {
  assert.equal(normalisePath('"C:\\Users\\x\\"'), "C:/Users/x");
  assert.equal(normalisePath("/a/b///"), "/a/b");
});

test("looksLikePath", () => {
  for (const p of ["/a", "~", "./a", "../a", "$HOME", "%X%", "C:\\a", "${HOME}"]) assert.equal(looksLikePath(p), true, p);
  for (const p of ["pkg", "--flag", "name:tag", "a/b"]) assert.equal(looksLikePath(p), false, p);
});

test("parseMount: short form, with options, and Windows drive", () => {
  assert.deepEqual(parseMount("--volume", "/a:/b:ro"), { source: "/a", target: "/b", flag: "--volume" });
  assert.deepEqual(parseMount("--volume", "C:\\data:/b"), { source: "C:\\data", target: "/b", flag: "--volume" });
  assert.equal(parseMount("--volume", "namedvolume:/b"), undefined);
  assert.equal(parseMount("--volume", "/only-one"), undefined);
});

test("parseMount: --mount bind form and source alias, volume type ignored", () => {
  assert.deepEqual(parseMount("--mount", "type=bind,source=/a,target=/b"), { source: "/a", target: "/b", flag: "--mount" });
  assert.deepEqual(parseMount("--mount", "type=bind,src=/a,dst=/b"), { source: "/a", target: "/b", flag: "--mount" });
  assert.equal(parseMount("--mount", "type=volume,source=v,target=/b"), undefined);
});

const fsServer = (path: string) => ({ command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", path] });

const fsFlagged: Array<[string, string, string]> = [
  ["root", "/", "error"],
  ["home with ~", "~", "error"],
  ["home with $HOME", "$HOME", "error"],
  ["a literal home", "/Users/alex", "error"],
  ["all homes", "/home", "error"],
  ["ssh folder", "~/.ssh", "error"],
  ["etc", "/etc", "warn"],
];
for (const [name, path, severity] of fsFlagged) {
  test(`file server pointed at ${name} is ${severity}`, () => {
    const reports = run(broadFilesystemAccess, fsServer(path));
    assert.equal(reports.length, 1);
    assert.equal(reports[0]?.severity, severity);
    assert.equal(reports[0]?.pointer, "/mcpServers/srv/args/2");
  });
}

test("file server with a project directory is fine", () => {
  assert.equal(run(broadFilesystemAccess, fsServer("/Users/alex/projects/app")).length, 0);
  assert.equal(run(broadFilesystemAccess, fsServer("./workspace")).length, 0);
});

test("several allowed directories are all checked", () => {
  const reports = run(broadFilesystemAccess, { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/tmp/work", "/", "~/.aws"] });
  assert.equal(reports.length, 2);
});

test("a server that is not a file server is not judged by its path arguments, apart from credential folders", () => {
  assert.equal(run(broadFilesystemAccess, { command: "node", args: ["s.js", "--root", "/"] }).length, 0);
  assert.equal(run(broadFilesystemAccess, { command: "node", args: ["s.js", "~/.ssh"] }).length, 1);
});

test("docker bind mount of the home directory and of root", () => {
  assert.equal(run(broadFilesystemAccess, { command: "docker", args: ["run", "-v", "/Users/alex:/data", "img:1.0"] }).length, 1);
  assert.equal(run(broadFilesystemAccess, { command: "docker", args: ["run", "--volume=/:/host:ro", "img:1.0"] }).length, 1);
});

test("docker --mount bind of a credentials folder points at the mount value", () => {
  const reports = run(broadFilesystemAccess, { command: "docker", args: ["run", "--mount", "type=bind,source=/home/alex/.ssh,target=/root/.ssh", "img:1.0"] });
  assert.equal(reports.length, 1);
  assert.equal(reports[0]?.pointer, "/mcpServers/srv/args/2");
});

test("docker --mount=… in one word points at that word", () => {
  const reports = run(broadFilesystemAccess, { command: "docker", args: ["run", "--mount=type=bind,source=/,target=/h", "img:1.0"] });
  assert.equal(reports[0]?.pointer, "/mcpServers/srv/args/1");
});

test("docker named volumes and project mounts are fine", () => {
  assert.equal(run(broadFilesystemAccess, { command: "docker", args: ["run", "-v", "data:/data", "-v", "/Users/alex/app:/app:ro", "img:1.0"] }).length, 0);
});

test("remote servers are ignored", () => {
  assert.equal(run(broadFilesystemAccess, { url: "https://e.com/mcp" }).length, 0);
});

const flags: Array<[string, string[], string]> = [
  ["--privileged", ["run", "--privileged", "img:1"], "error"],
  ["--privileged=true", ["run", "--privileged=true", "img:1"], "error"],
  ["--network host", ["run", "--network", "host", "img:1"], "warn"],
  ["--net=host", ["run", "--net=host", "img:1"], "warn"],
  ["--pid host", ["run", "--pid", "host", "img:1"], "error"],
  ["--ipc=host", ["run", "--ipc=host", "img:1"], "warn"],
  ["--userns host", ["run", "--userns", "host", "img:1"], "warn"],
  ["--cap-add ALL", ["run", "--cap-add", "ALL", "img:1"], "error"],
  ["--cap-add SYS_ADMIN", ["run", "--cap-add=SYS_ADMIN", "img:1"], "error"],
  ["--cap-add CAP_SYS_ADMIN", ["run", "--cap-add", "CAP_SYS_ADMIN", "img:1"], "error"],
  ["--cap-add NET_ADMIN", ["run", "--cap-add", "NET_ADMIN", "img:1"], "warn"],
  ["seccomp unconfined", ["run", "--security-opt", "seccomp=unconfined", "img:1"], "warn"],
  ["apparmor unconfined", ["run", "--security-opt=apparmor=unconfined", "img:1"], "warn"],
  ["--device", ["run", "--device", "/dev/mem", "img:1"], "warn"],
  ["docker socket", ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img:1"], "error"],
  ["docker socket via --mount", ["run", "--mount", "type=bind,source=/run/docker.sock,target=/s", "img:1"], "error"],
];
for (const [name, args, severity] of flags) {
  test(`container option ${name} is ${severity}`, () => {
    const reports = run(privilegedContainer, { command: "docker", args });
    assert.equal(reports.length, 1, JSON.stringify(reports));
    assert.equal(reports[0]?.severity, severity);
  });
}

test("a normal container run is fine", () => {
  assert.equal(run(privilegedContainer, { command: "docker", args: ["run", "-i", "--rm", "--network", "bridge", "--cap-drop", "ALL", "-e", "TOKEN", "img:1.0"] }).length, 0);
});

test("--privileged=false is not a finding", () => {
  assert.equal(run(privilegedContainer, { command: "docker", args: ["run", "--privileged=false", "img:1"] }).length, 0);
});

test("podman and nerdctl are covered, and so is a docker call wrapped in sh -c", () => {
  assert.equal(run(privilegedContainer, { command: "podman", args: ["run", "--privileged", "img:1"] }).length, 1);
  assert.equal(run(privilegedContainer, { command: "nerdctl", args: ["run", "--privileged", "img:1"] }).length, 1);
  assert.equal(run(privilegedContainer, { command: "sh", args: ["-c", "docker run --privileged img:1"] }).length, 1);
});

test("flags after the image belong to the container program, not to docker", () => {
  assert.equal(run(privilegedContainer, { command: "docker", args: ["run", "img:1", "--privileged"] }).length, 0);
});

test("several dangerous options are all reported with their own pointer", () => {
  const reports = run(privilegedContainer, { command: "docker", args: ["run", "--privileged", "--pid=host", "img:1"] });
  assert.deepEqual(reports.map((r) => r.pointer), ["/mcpServers/srv/args/1", "/mcpServers/srv/args/2"]);
});

test("non-container servers are ignored", () => {
  assert.equal(run(privilegedContainer, { command: "node", args: ["s.js", "--privileged"] }).length, 0);
});

const hiddenMounts: Array<[string, string[], string]> = [
  ["joined short options", ["run", "-itv", "/:/host", "img:1.0"], "/mcpServers/srv/args/2"],
  ["a value attached to the option", ["run", "-v/:/host", "img:1.0"], "/mcpServers/srv/args/1"],
  ["a value attached with =", ["run", "-v=/:/host", "img:1.0"], "/mcpServers/srv/args/1"],
  ["joined options and an attached value", ["run", "-itv/:/host", "img:1.0"], "/mcpServers/srv/args/1"],
  ["an option whose value is easy to take for the image", ["run", "--log-opt", "max-size=1m", "-v", "/:/host", "img:1.0"], "/mcpServers/srv/args/4"],
  ["a global option with a value before run", ["--context", "remote", "run", "-v", "/:/host", "img:1.0"], "/mcpServers/srv/args/4"],
  ["a global option before container run", ["-H", "tcp://h:1", "container", "run", "-v", "/:/host", "img:1.0"], "/mcpServers/srv/args/5"],
];
for (const [name, args, pointer] of hiddenMounts) {
  test(`a bind mount of the whole disk is found with ${name}`, () => {
    const reports = run(broadFilesystemAccess, { command: "docker", args });
    assert.equal(reports.length, 1);
    assert.equal(reports[0]?.severity, "error");
    assert.equal(reports[0]?.pointer, pointer);
    assert.deepEqual(inspectLaunch(server({ command: "docker", args })).packages.map((p) => p.spec), ["img:1.0"]);
  });
}

test("every docker run option that takes a value leaves the options after it visible", () => {
  // From `docker run --help`.
  const options = "add-host annotation attach blkio-weight blkio-weight-device cap-add cap-drop cgroup-parent cgroupns cidfile cpu-period cpu-quota cpu-rt-period cpu-rt-runtime cpu-shares cpus cpuset-cpus cpuset-mems detach-keys device device-cgroup-rule device-read-bps device-read-iops device-write-bps device-write-iops dns dns-option dns-search domainname entrypoint env env-file expose gpus group-add health-cmd health-interval health-retries health-start-interval health-start-period health-timeout hostname ip ip6 ipc isolation label label-file link link-local-ip log-driver log-opt mac-address memory memory-reservation memory-swap memory-swappiness mount name network network-alias oom-score-adj pid pids-limit platform publish pull restart runtime security-opt shm-size stop-signal stop-timeout storage-opt sysctl tmpfs ulimit umask user userns uts volume volume-driver volumes-from workdir";
  for (const option of options.split(" ")) {
    const reports = run(privilegedContainer, { command: "docker", args: ["run", `--${option}`, "value", "--privileged", "img:1.0"] });
    assert.ok(reports.some((r) => r.message.startsWith("--privileged")), option);
  }
});

test("--use-api-socket is reported like a mounted runtime socket", () => {
  assert.deepEqual(run(privilegedContainer, { command: "docker", args: ["run", "--use-api-socket", "img:1.0"] }).map((r) => r.severity), ["error"]);
  assert.deepEqual(run(privilegedContainer, { command: "docker", args: ["run", "--use-api-socket=false", "img:1.0"] }), []);
});

test("a container command other than run starts nothing", () => {
  for (const args of [["ps"], ["--context", "run", "ps"], ["exec", "-it", "box", "run"], ["run"], ["--context"]]) {
    assert.deepEqual(inspectLaunch(server({ command: "docker", args })).packages, [], args.join(" "));
  }
});

const dotted: Array<[string, string, string]> = [
  ["/home/me/projects/..", "/home/me", "home"],
  ["/home/me/.", "/home/me", "home"],
  ["/home//me", "/home/me", "home"],
  ["/srv/../..", "/", "root"],
  ["//", "/", "root"],
  ["~/.", "~", "home"],
  ["~/work/../.ssh", "~/.ssh", "sensitive"],
  ["~/..", "/home", "all-homes"],
  ["~/../..", "/", "root"],
  ["~/../../etc", "/etc", "system"],
  ["~/../other", "/home/other", "home"],
  ["C:\\Users\\me\\app\\..", "C:/Users/me", "home"],
  ["C:\\app\\..", "C:/", "root"],
  ["./data", "data", "ok"],
  ["../..", "../..", "ok"],
  [".", ".", "ok"],
  ["${workspaceFolder}/src/..", "${workspaceFolder}", "ok"],
  ["${workspaceFolder}/..", "${workspaceFolder}/..", "ok"],
  ["/srv/app..old/data", "/srv/app..old/data", "ok"],
];
for (const [raw, path, level] of dotted) {
  test(`dots in a path: ${raw}`, () => {
    assert.equal(normalisePath(raw), path);
    assert.equal(classifyPath(raw).level, level);
  });
}

test("a file server and a bind mount are judged by where the path leads", () => {
  const files = run(broadFilesystemAccess, { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/me/projects/.."] });
  assert.deepEqual(files.map((h) => h.severity), ["error"]);
  const mount = run(broadFilesystemAccess, { command: "docker", args: ["run", "-v", "/srv/..:/host", "x:1.0"] });
  assert.deepEqual(mount.map((h) => h.severity), ["error"]);
});
