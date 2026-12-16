import type { ServerEntry } from "./configs.js";

/** Splits a command line into words the way a POSIX shell would, without expanding anything. */
export function shellSplit(text: string): string[] {
  const words: string[] = [];
  let current = "";
  let started = false;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] as string;
    if (quote === "'") {
      if (ch === "'") quote = null;
      else current += ch;
    } else if (quote === '"') {
      if (ch === '"') quote = null;
      else if (ch === "\\" && i + 1 < text.length && '"\\$`'.includes(text[i + 1] as string)) current += text[++i];
      else current += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
    } else if (ch === "\\" && i + 1 < text.length) {
      current += text[++i];
      started = true;
    } else if (/\s/.test(ch)) {
      if (started || current !== "") words.push(current);
      current = "";
      started = false;
    } else {
      current += ch;
      started = true;
    }
  }
  if (started || current !== "") words.push(current);
  return words;
}

/** `C:\Tools\NPX.CMD` and `/usr/bin/npx` both become `npx`. */
export function baseName(command: string): string {
  const last = command.split(/[\\/]/).pop() ?? command;
  return last.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, "");
}

export interface ParsedArgs {
  flags: Array<{ name: string; value: string | undefined; index: number }>;
  positionals: Array<{ value: string; index: number }>;
}

/**
 * Reads flags and positionals. Flags in `valueFlags` take the next word as their value.
 * Parsing stops at the first positional unless `all` is set, because everything after
 * it belongs to the program being launched.
 */
export function parseArgs(tokens: string[], valueFlags: ReadonlySet<string>, all = false): ParsedArgs {
  const out: ParsedArgs = { flags: [], positionals: [] };
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i] as string;
    if (token === "--") {
      if (i + 1 < tokens.length) out.positionals.push({ value: tokens[i + 1] as string, index: i + 1 });
      break;
    }
    if (token.startsWith("-") && token.length > 1) {
      const eq = token.indexOf("=");
      if (eq > 0) {
        out.flags.push({ name: token.slice(0, eq), value: token.slice(eq + 1), index: i });
      } else if (valueFlags.has(token) && i + 1 < tokens.length) {
        out.flags.push({ name: token, value: tokens[i + 1] as string, index: i });
        i++;
      } else {
        out.flags.push({ name: token, value: undefined, index: i });
      }
      continue;
    }
    out.positionals.push({ value: token, index: i });
    if (!all) break;
  }
  return out;
}

export type WrapperKind = "cmd" | "sh" | "powershell" | "inline";

export interface Invocation {
  /** The program and its arguments after unwrapping shells and `env`. */
  tokens: string[];
  /** Pointer for each token, so findings point at the exact value. */
  origin: string[];
  wrapper: WrapperKind | undefined;
  /** The shell text that is interpreted, when there is a wrapper. */
  script: string | undefined;
  /** Pointer to the shell text. */
  scriptPointer: string;
  /** Name of the wrapping program, for messages. */
  wrapperName: string | undefined;
}

const POSIX_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "busybox"]);
const SHELL_OPERATORS = /&&|\|\||[;|`]|\$\(|>\s*\S|<\s*\S/;

export function hasShellSyntax(text: string): boolean {
  return SHELL_OPERATORS.test(text);
}

function skipEnvPrefix(tokens: string[], origin: string[]): { tokens: string[]; origin: string[] } {
  let start = 0;
  if (tokens[0] !== undefined && baseName(tokens[0]) === "env") {
    start = 1;
    while (start < tokens.length) {
      const word = tokens[start] as string;
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word) || word === "-i" || word === "-u" || word.startsWith("--")) start++;
      else break;
    }
  }
  return { tokens: tokens.slice(start), origin: origin.slice(start) };
}

/**
 * Works out what a server entry really runs: unwraps `cmd /c`, `sh -c`,
 * `powershell -Command` and `env VAR=1`, and notices shell syntax that sits
 * directly in the `command` field.
 */
export function inspectInvocation(server: ServerEntry): Invocation {
  const empty: Invocation = { tokens: [], origin: [], wrapper: undefined, script: undefined, scriptPointer: `${server.pointer}/command`, wrapperName: undefined };
  if (server.command === undefined) return empty;
  const command = server.command;
  const name = baseName(command);
  const argPointer = (i: number) => `${server.pointer}/args/${i}`;
  const direct = (): Invocation => {
    const base = skipEnvPrefix([command, ...server.args], [`${server.pointer}/command`, ...server.args.map((_, i) => argPointer(i))]);
    return { ...empty, tokens: base.tokens, origin: base.origin };
  };

  if (name === "cmd") {
    const at = server.args.findIndex((a) => /^\/[cks]$/i.test(a));
    if (at < 0) return direct();
    const rest = server.args.slice(at + 1);
    const script = rest.join(" ");
    const tokens = rest.length === 1 ? shellSplit(rest[0] as string) : rest;
    const origin = rest.length === 1 ? tokens.map(() => argPointer(at + 1)) : rest.map((_, i) => argPointer(at + 1 + i));
    const inner = skipEnvPrefix(tokens, origin);
    return { tokens: inner.tokens, origin: inner.origin, wrapper: "cmd", script, scriptPointer: argPointer(at + 1), wrapperName: command };
  }
  if (POSIX_SHELLS.has(name)) {
    const at = server.args.findIndex((a) => /^-[a-z]*c[a-z]*$/.test(a));
    if (at < 0 || server.args[at + 1] === undefined) return direct();
    const script = server.args[at + 1] as string;
    const tokens = shellSplit(script);
    const inner = skipEnvPrefix(tokens, tokens.map(() => argPointer(at + 1)));
    return { tokens: inner.tokens, origin: inner.origin, wrapper: "sh", script, scriptPointer: argPointer(at + 1), wrapperName: command };
  }
  if (name === "powershell" || name === "pwsh") {
    const at = server.args.findIndex((a) => /^-(c|command|encodedcommand|enc|e|ec)$/i.test(a));
    if (at < 0) return direct();
    const rest = server.args.slice(at + 1);
    const script = rest.join(" ");
    const tokens = rest.length === 1 ? shellSplit(rest[0] as string) : rest;
    const origin = tokens.map((_, i) => argPointer(Math.min(at + 1 + (rest.length === 1 ? 0 : i), server.args.length - 1)));
    const flag = (server.args[at] as string).toLowerCase();
    const encoded = flag === "-encodedcommand" || flag === "-enc" || flag === "-ec" || flag === "-e";
    return { tokens: encoded ? [] : tokens, origin: encoded ? [] : origin, wrapper: "powershell", script: encoded ? `${flag} ${script}` : script, scriptPointer: argPointer(at + 1), wrapperName: command };
  }
  // A command field that holds a whole command line.
  if (/\s/.test(command.trim()) && hasShellSyntax(command)) {
    const script = [command, ...server.args].join(" ");
    return { ...empty, tokens: shellSplit(command), origin: shellSplit(command).map(() => `${server.pointer}/command`), wrapper: "inline", script, scriptPointer: `${server.pointer}/command`, wrapperName: command };
  }
  return direct();
}

export type Ecosystem = "npm" | "pypi" | "image";

export interface PackageRef {
  ecosystem: Ecosystem;
  /** The program that fetches and runs it: npx, uvx, docker, … */
  runner: string;
  /** The text as written, for spec parsing. May hold a secret in a URL, so never print it raw. */
  spec: string;
  pointer: string;
}

const NPX_VALUE_FLAGS = new Set(["-p", "--package", "-c", "--call", "--registry", "--cache", "--node-options", "-w", "--workspace", "--userconfig", "--prefix"]);
const UVX_VALUE_FLAGS = new Set(["--from", "--with", "--with-requirements", "--with-editable", "--python", "-p", "--index", "--index-url", "-i", "--extra-index-url", "--default-index", "--directory", "--config-file", "--env-file", "-c", "--constraints", "--overrides", "--reinstall-package", "-w", "--refresh-package", "--cache-dir", "--project", "--python-platform", "--exclude-newer", "--resolution", "--prerelease", "--index-strategy", "--keyring-provider", "--link-mode", "--build-constraints", "--compile-bytecode", "--allow-insecure-host", "--fork-strategy", "--no-binary-package", "--no-build-package", "--upgrade-package", "-P", "--torch-backend"]);
const PIPX_VALUE_FLAGS = new Set(["--spec", "--python", "--index-url", "--pip-args", "--path", "--suffix"]);

export const DOCKER_VALUE_FLAGS = new Set([
  "-e", "--env", "-v", "--volume", "--mount", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user", "--network", "--net", "--pid", "--ipc", "--uts", "--cap-add", "--cap-drop", "--security-opt", "--device", "--entrypoint", "-l", "--label", "--env-file", "--add-host", "-m", "--memory", "--cpus", "--restart", "--platform", "--pull", "--userns", "-h", "--hostname", "--tmpfs", "--log-driver", "--ulimit", "--group-add", "--dns", "--shm-size", "--cidfile", "--gpus", "--runtime", "--stop-signal", "--read-only-tmpfs", "--cgroupns", "--label-file", "--expose", "--ip", "--mac-address", "--cpuset-cpus", "--memory-swap", "--pids-limit", "--sysctl", "--annotation", "--volumes-from", "--health-cmd",
]);

export interface Launch extends Invocation {
  packages: PackageRef[];
  /** For container runs: the parsed flags before the image name. */
  container: { runner: string; flags: ParsedArgs["flags"]; imageIndex: number } | undefined;
}

function at(tokens: string[], i: number): string | undefined {
  return tokens[i];
}

/** Finds the packages and container images a server entry would fetch and run. */
export function inspectLaunch(server: ServerEntry): Launch {
  const inv = inspectInvocation(server);
  const launch: Launch = { ...inv, packages: [], container: undefined };
  const tokens = inv.tokens;
  if (tokens.length === 0) return launch;
  const runner = baseName(tokens[0] as string);
  const sub = at(tokens, 1)?.toLowerCase();
  const pointer = (i: number) => inv.origin[i] ?? `${server.pointer}/command`;

  let ecosystem: Ecosystem | undefined;
  let rest: number | undefined;
  let valueFlags = NPX_VALUE_FLAGS;
  let fromFlags: string[] = ["-p", "--package"];

  if (runner === "npx" || runner === "bunx" || runner === "pnpx") {
    ecosystem = "npm";
    rest = 1;
  } else if (runner === "npm" && (sub === "exec" || sub === "x")) {
    ecosystem = "npm";
    rest = 2;
  } else if (runner === "pnpm" && (sub === "dlx" || sub === "exec")) {
    ecosystem = "npm";
    rest = 2;
  } else if (runner === "yarn" && sub === "dlx") {
    ecosystem = "npm";
    rest = 2;
  } else if (runner === "bun" && sub === "x") {
    ecosystem = "npm";
    rest = 2;
  } else if (runner === "uvx") {
    ecosystem = "pypi";
    rest = 1;
    valueFlags = UVX_VALUE_FLAGS;
    fromFlags = ["--from"];
  } else if (runner === "uv" && sub === "tool" && at(tokens, 2)?.toLowerCase() === "run") {
    ecosystem = "pypi";
    rest = 3;
    valueFlags = UVX_VALUE_FLAGS;
    fromFlags = ["--from"];
  } else if (runner === "pipx" && sub === "run") {
    ecosystem = "pypi";
    rest = 2;
    valueFlags = PIPX_VALUE_FLAGS;
    fromFlags = ["--spec"];
  }

  if (ecosystem !== undefined && rest !== undefined) {
    const parsed = parseArgs(tokens.slice(rest), valueFlags);
    const shift = rest;
    const named = parsed.flags.filter((f) => fromFlags.includes(f.name) && f.value !== undefined);
    if (named.length > 0) {
      for (const flag of named) launch.packages.push({ ecosystem, runner, spec: flag.value as string, pointer: pointer(shift + flag.index) });
    } else {
      const first = parsed.positionals[0];
      if (first !== undefined) launch.packages.push({ ecosystem, runner, spec: first.value, pointer: pointer(shift + first.index) });
    }
    return launch;
  }

  if (runner === "docker" || runner === "podman" || runner === "nerdctl") {
    let runAt = -1;
    for (let i = 1; i < tokens.length; i++) {
      const word = (tokens[i] as string).toLowerCase();
      if (word === "run") {
        runAt = i;
        break;
      }
      if (word === "container" && (tokens[i + 1] as string | undefined)?.toLowerCase() === "run") {
        runAt = i + 1;
        break;
      }
      if (!word.startsWith("-")) break;
    }
    if (runAt >= 0) {
      const parsed = parseArgs(tokens.slice(runAt + 1), DOCKER_VALUE_FLAGS);
      const image = parsed.positionals[0];
      launch.container = {
        runner,
        flags: parsed.flags.map((f) => ({ ...f, index: f.index + runAt + 1 })),
        imageIndex: image === undefined ? -1 : image.index + runAt + 1,
      };
      if (image !== undefined) launch.packages.push({ ecosystem: "image", runner, spec: image.value, pointer: pointer(image.index + runAt + 1) });
    }
  }
  return launch;
}
