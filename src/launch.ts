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
  /** The program and its arguments after unwrapping shells, `env` and programs like `sudo`. */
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
  /** Programs such as `sudo` and `timeout` that were in front of the program, outermost first. */
  launchers: string[];
}

const POSIX_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "busybox"]);
const SHELL_OPERATORS = /&&|\|\||[;|`]|\$\(|>\s*\S|<\s*\S/;

export function hasShellSyntax(text: string): boolean {
  return SHELL_OPERATORS.test(text);
}

const KNOWN_RUNNERS = new Set(["cmd", "powershell", "pwsh", "npx", "bunx", "pnpx", "npm", "pnpm", "yarn", "bun", "uvx", "uv", "pipx", "docker", "podman", "nerdctl", "rm", "curl", "wget"]);

interface Words {
  tokens: string[];
  origin: string[];
}

/** Shells inside shells, and `env -S` inside `env -S`, are followed this deep; nobody writes a deeper config by hand. */
const MAX_NESTING = 8;

const ENV_LONG_VALUE_OPTIONS = new Set(["--unset", "--chdir", "--argv0"]);

/**
 * Drops a leading `env`, its options and its assignments, and expands `env -S "a command line"`.
 * The short options u, C, P, a and S take a value, attached (`-uNAME`) or as the next word.
 */
function skipEnvPrefix(words: Words): Words {
  if (words.tokens[0] === undefined || baseName(words.tokens[0]) !== "env") return words;
  let { tokens, origin } = words;
  let at = 1; // reading moves an index, so a very long list of assignments stays cheap
  let splits = 0;
  // `-S` puts the words of its value in the place of the option, and `env` goes on reading from there.
  const split = (text: string, consumed: number) => {
    if (++splits > MAX_NESTING) {
      at = tokens.length; // give up: copying the list for every one of thousands of `-S` would take minutes
      return;
    }
    const from = origin[at + consumed - 1] as string;
    const inner = shellSplit(text);
    tokens = [...inner, ...tokens.slice(at + consumed)];
    origin = [...inner.map(() => from), ...origin.slice(at + consumed)];
    at = 0;
  };
  let optionsEnded = false;
  while (at < tokens.length) {
    const word = tokens[at] as string;
    const next = tokens[at + 1];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) {
      optionsEnded = true;
      at += 1;
    } else if (optionsEnded || !word.startsWith("-")) {
      break;
    } else if (word === "--") {
      optionsEnded = true;
      at += 1;
    } else if (word.startsWith("--")) {
      if (word.startsWith("--split-string=")) split(word.slice(word.indexOf("=") + 1), 1);
      else if (word === "--split-string" && next !== undefined) split(next, 2);
      else at += ENV_LONG_VALUE_OPTIONS.has(word) ? 2 : 1;
    } else {
      const letters = /^-([^SuCPa]*)([SuCPa]?)(.*)$/s.exec(word);
      const option = letters?.[2] ?? "";
      const attached = letters?.[3] ?? "";
      if (option === "S" && attached !== "") split(attached, 1);
      else if (option === "S" && next !== undefined) split(next, 2);
      else at += option !== "" && attached === "" ? 2 : 1;
    }
  }
  return { tokens: tokens.slice(at), origin: origin.slice(at) };
}

/** A program whose arguments are another command line. `valued` lists its options that take the next word. */
interface Launcher {
  valued: ReadonlySet<string>;
  /** Words between the options and the program, such as the duration of `timeout`. */
  operands?: number;
  /** `sudo NAME=value program` sets a variable. */
  assignments?: boolean;
}

const LAUNCHERS = new Map<string, Launcher>([
  ["sudo", { valued: new Set(["-C", "-D", "-g", "-h", "-p", "-R", "-r", "-T", "-t", "-U", "-u", "--close-from", "--chdir", "--group", "--host", "--prompt", "--chroot", "--role", "--command-timeout", "--type", "--other-user", "--user"]), assignments: true }],
  ["doas", { valued: new Set(["-C", "-u"]) }],
  ["nohup", { valued: new Set() }],
  ["setsid", { valued: new Set() }],
  ["nice", { valued: new Set(["-n", "--adjustment"]) }],
  ["ionice", { valued: new Set(["-c", "-n", "--class", "--classdata"]) }],
  ["time", { valued: new Set(["-f", "-o", "--format", "--output"]) }],
  ["timeout", { valued: new Set(["-k", "-s", "--kill-after", "--signal"]), operands: 1 }],
  ["stdbuf", { valued: new Set(["-i", "-o", "-e", "--input", "--output", "--error"]) }],
  ["caffeinate", { valued: new Set(["-t", "-w"]) }],
  ["exec", { valued: new Set(["-a"]) }],
  ["xvfb-run", { valued: new Set(["-e", "-f", "-n", "-p", "-s", "-w", "--error-file", "--auth-file", "--server-num", "--xauth-protocol", "--server-args", "--wait"]) }],
]);

/** Programs that run the rest of the line with more rights. */
export const ELEVATING = new Set(["sudo", "doas", "runas"]);

/**
 * Drops `env` and other programs that only start the rest of the line, such as `sudo -u me` or `timeout 60`,
 * and adds the names of those other programs to `launchers`. A launcher without a program after it is left alone.
 */
function skipLaunchers(words: Words, launchers: string[]): Words {
  let current = words;
  for (let depth = 0; depth < MAX_NESTING; depth++) {
    const name = current.tokens[0] === undefined ? "" : baseName(current.tokens[0]);
    if (name === "env") {
      current = skipEnvPrefix(current);
      continue;
    }
    const launcher = LAUNCHERS.get(name);
    if (launcher === undefined) break;
    const { tokens, origin } = current;
    let at = 1;
    while (at < tokens.length) {
      const word = tokens[at] as string;
      if (word === "--") {
        at++;
        break;
      }
      if (word.startsWith("-") && word.length > 1) {
        // The last of joined short options may take the value: `sudo -nu root`.
        const option = word.startsWith("--") ? word : `-${word.at(-1)}`;
        const alone = word.startsWith("--") || word.length === 2 || !launcher.valued.has(word.slice(0, 2));
        at += alone && launcher.valued.has(option) ? 2 : 1;
      } else if (launcher.assignments === true && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) at++;
      else break;
    }
    at += launcher.operands ?? 0;
    if (at >= tokens.length) break;
    launchers.push(name);
    current = { tokens: tokens.slice(at), origin: origin.slice(at) };
  }
  return current;
}

interface Shell {
  wrapper: WrapperKind;
  /** The shell text. */
  script: string;
  scriptPointer: string;
  wrapperName: string;
  /** The command line inside the shell. Empty when it cannot be read, as with an encoded command. */
  inner: Words;
}

/** The words after a shell's "run this" option: one word is a command line, several are already split. */
function shellWords(rest: string[], origin: string[]): Words {
  if (rest.length !== 1) return { tokens: rest, origin };
  const tokens = shellSplit(rest[0] as string);
  return { tokens, origin: tokens.map(() => origin[0] as string) };
}

/** PowerShell parameters that take the next word as their value and do not start a command. */
const POWERSHELL_VALUE_PARAMETER = /^(ep|ex[a-z]*|v|ve[a-z]*|w|wi[a-z]*|wo[a-z]*|wd|if|inp[a-z]*|of?|ou[a-z]*|config[a-z]*|cus[a-z]*|ps[a-z]*|settings[a-z]*)$/;

/**
 * Finds where the command text of a PowerShell command line starts. Parameter names may be shortened to
 * any prefix (`-enco`, `-comm`), and may start with a slash or a typographic dash. Windows PowerShell also
 * takes a first word without a parameter as a command; `pwsh` takes it as a file.
 */
function findPowerShellCommand(args: string[], bareIsCommand: boolean): { at: number; encoded: boolean } | undefined {
  for (let i = 0; i < args.length; i++) {
    const word = args[i] as string;
    const name = /^(?:--?|[/\u2013\u2014\u2015])([a-z]+)$/i.exec(word)?.[1]?.toLowerCase();
    if (name === undefined) {
      return bareIsCommand && !/\.ps1$/i.test(word) ? { at: i, encoded: false } : undefined;
    }
    if ("file".startsWith(name)) return undefined;
    const encoded = name === "ec" || "encodedcommand".startsWith(name);
    if (encoded || name === "cwa" || "commandwithargs".startsWith(name)) {
      return i + 1 < args.length ? { at: i + 1, encoded } : undefined;
    }
    if (POWERSHELL_VALUE_PARAMETER.test(name)) i++;
  }
  return undefined;
}

/** Long options of bash and fish that take the next word. */
const SHELL_VALUE_OPTIONS = new Set(["--rcfile", "--init-file", "--init-command", "--features"]);

/**
 * Index of the text a POSIX-like shell runs, or -1 when it runs a file or standard input. The text is the first
 * word that is not an option, wherever `-c` stands: `bash -c -e 'text'` and `bash -Cc 'text'` both run it.
 */
function findShellScript(args: string[]): number {
  let fromText = false;
  let i = 0;
  for (; i < args.length; i++) {
    const word = args[i] as string;
    if (word === "--" || word === "-") {
      i++;
      break;
    }
    if (word === "--command") fromText = true; // fish
    else if (word.startsWith("--")) i += SHELL_VALUE_OPTIONS.has(word) ? 1 : 0;
    else if (/^[-+]./.test(word)) {
      if (word.startsWith("-") && word.includes("c")) fromText = true;
      if (/[oO]$/.test(word)) i++; // -o pipefail, -O extglob
    } else break;
  }
  return fromText && i < args.length ? i : -1;
}

/** Recognises `cmd /c …`, `sh -c …` and `powershell -Command …` at the start of a command line. */
function readShell(words: Words): Shell | undefined {
  const wrapperName = words.tokens[0];
  if (wrapperName === undefined) return undefined;
  const name = baseName(wrapperName);
  const args = words.tokens.slice(1);
  const origin = words.origin.slice(1);

  if (name === "cmd") {
    const at = args.findIndex((a) => /^\/[cks]$/i.test(a));
    const rest = args.slice(at + 1);
    if (at < 0 || rest.length === 0) return undefined;
    return { wrapper: "cmd", script: rest.join(" "), scriptPointer: origin[at + 1] as string, wrapperName, inner: shellWords(rest, origin.slice(at + 1)) };
  }
  if (POSIX_SHELLS.has(name)) {
    if (name === "busybox") {
      const applet = args[0];
      return applet !== undefined && applet !== "busybox" && POSIX_SHELLS.has(applet) ? readShell({ tokens: args, origin }) : undefined;
    }
    const at = findShellScript(args);
    const script = args[at];
    if (script === undefined) return undefined;
    return { wrapper: "sh", script, scriptPointer: origin[at] as string, wrapperName, inner: shellWords([script], [origin[at] as string]) };
  }
  if (name === "powershell" || name === "pwsh") {
    const found = findPowerShellCommand(args, name === "powershell");
    if (found === undefined) return undefined;
    const { at, encoded } = found;
    const rest = args.slice(at);
    return {
      wrapper: "powershell",
      script: encoded ? `-encodedcommand ${rest.join(" ")}` : rest.join(" "),
      scriptPointer: origin[at] as string,
      wrapperName,
      inner: encoded ? { tokens: [], origin: [] } : shellWords(rest, origin.slice(at)),
    };
  }
  return undefined;
}

/**
 * The words of the `command` field. Several clients accept a whole command line there. A first word with a slash
 * in it may be the start of a path with spaces (`C:\\Program Files\\…`), so then only a known program is split off.
 */
function commandWords(command: string): string[] {
  if (!/\s/.test(command.trim())) return [command];
  const words = shellSplit(command);
  const first = words[0];
  if (first === undefined) return [command];
  const name = baseName(first);
  const known = name === "env" || LAUNCHERS.has(name) || POSIX_SHELLS.has(name) || KNOWN_RUNNERS.has(name);
  return known || !/[\\/]/.test(command.trim().split(/\s/)[0] as string) ? words : [command];
}

/**
 * Works out what a server entry really runs: unwraps `env VAR=1`, `sudo`, `cmd /c`, `sh -c`
 * and `powershell -Command`, in any order and nested, and notices shell syntax that
 * sits directly in the `command` field.
 */
export function inspectInvocation(server: ServerEntry): Invocation {
  const commandPointer = `${server.pointer}/command`;
  const launchers: string[] = [];
  const none = { launchers, wrapper: undefined, script: undefined, scriptPointer: commandPointer, wrapperName: undefined };
  if (server.command === undefined) return { tokens: [], origin: [], ...none };
  const command = server.command;
  const first = commandWords(command);

  let words = skipLaunchers({ tokens: [...first, ...server.args], origin: [...first.map(() => commandPointer), ...server.args.map((_, i) => `${server.pointer}/args/${i}`)] }, launchers);
  // The outermost shell is the one to report, because its text contains the text of the shells inside it.
  // A bare `cmd /c` is the documented Windows form, so there the shell it starts is the interesting one.
  let shell: Shell | undefined;
  for (let depth = 0; depth < MAX_NESTING; depth++) {
    const next = readShell(words);
    if (next === undefined) break;
    if (shell === undefined || (shell.wrapper === "cmd" && !hasShellSyntax(shell.script))) shell = next;
    words = skipLaunchers(next.inner, launchers);
  }
  if (shell !== undefined) {
    return { ...words, launchers, wrapper: shell.wrapper, script: shell.script, scriptPointer: shell.scriptPointer, wrapperName: shell.wrapperName };
  }
  // A command field that holds a whole command line.
  if (/\s/.test(command.trim()) && hasShellSyntax(command)) {
    const tokens = shellSplit(command);
    return { tokens, origin: tokens.map(() => commandPointer), launchers, wrapper: "inline", script: [command, ...server.args].join(" "), scriptPointer: commandPointer, wrapperName: command };
  }
  // `npx -c "text"` and `npm exec -c "text"` give the text to a shell. The packages are still in the other options.
  const call = findNpmCall(words.tokens);
  if (call !== undefined) return { ...words, launchers, wrapper: "sh", script: call.script, scriptPointer: words.origin[call.index] as string, wrapperName: `${baseName(words.tokens[0] as string)} -c` };
  return { ...words, ...none };
}

function findNpmCall(tokens: string[]): { script: string; index: number } | undefined {
  const runner = baseName(tokens[0] ?? "");
  const start = runner === "npx" ? 1 : runner === "npm" && /^(exec|x)$/i.test(tokens[1] ?? "") ? 2 : -1;
  if (start < 0) return undefined;
  const flag = parseArgs(tokens.slice(start), NPX_VALUE_FLAGS).flags.find((f) => (f.name === "-c" || f.name === "--call") && f.value !== undefined);
  if (flag === undefined) return undefined;
  const index = start + flag.index;
  return { script: flag.value as string, index: (tokens[index] as string).includes("=") ? index : index + 1 };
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

/** Options of `docker run` (and of podman and nerdctl) that take a value. A missing one would make its value look like the image. */
const CONTAINER_VALUE_FLAGS = new Set([
  "--add-host", "--annotation", "-a", "--attach", "--blkio-weight", "--blkio-weight-device", "--cap-add", "--cap-drop", "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpu-rt-period", "--cpu-rt-runtime", "-c", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems", "--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops", "--device-write-bps", "--device-write-iops", "--dns", "--dns-option", "--dns-search", "--domainname", "--entrypoint", "-e", "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd", "--health-interval", "--health-retries", "--health-start-interval", "--health-start-period", "--health-timeout", "-h", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "-l", "--label", "--label-file", "--link", "--link-local-ip", "--log-driver", "--log-opt", "--mac-address", "-m", "--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness", "--mount", "--name", "--net", "--network", "--network-alias", "--oom-score-adj", "--pid", "--pids-limit", "--platform", "-p", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit", "--umask", "-u", "--user", "--userns", "--uts", "-v", "--volume", "--volume-driver", "--volumes-from", "-w", "--workdir",
]);

/** Options before the `run` word that take a value. */
const CONTAINER_GLOBAL_VALUE_FLAGS = new Set([
  "-c", "--context", "--config", "-H", "--host", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey", // docker
  "--connection", "--url", "--identity", "--root", "--runroot", "--storage-driver", "--storage-opt", "--cgroup-manager", "--tmpdir", // podman
  "-n", "--namespace", "-a", "--address", "--snapshotter", "--data-root", // nerdctl
]);

export interface ContainerFlag {
  name: string;
  value: string | undefined;
  /** Index of the word that holds the option. */
  index: number;
  /** Index of the word that holds the value: the same word for `--name=value` and `-vSRC:DST`. */
  valueIndex: number;
}

/**
 * Reads the options of a container run up to the image. Short options may be joined, and the last of them
 * may take a value: `-itv /:/host` and `-v/:/host` are both a volume.
 */
function readContainerFlags(tokens: string[], start: number): { flags: ContainerFlag[]; imageIndex: number } {
  const flags: ContainerFlag[] = [];
  let i = start;
  while (i < tokens.length) {
    const token = tokens[i] as string;
    if (token === "--") {
      i++;
      break;
    }
    if (!token.startsWith("-") || token === "-") break;
    let name = token;
    let value: string | undefined;
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      if (eq > 0) {
        name = token.slice(0, eq);
        value = token.slice(eq + 1);
      }
    } else {
      let at = 1;
      while (at < token.length - 1 && token[at + 1] !== "=" && !CONTAINER_VALUE_FLAGS.has(`-${token[at]}`)) {
        flags.push({ name: `-${token[at]}`, value: undefined, index: i, valueIndex: i });
        at++;
      }
      name = `-${token[at]}`;
      if (at < token.length - 1) value = token.slice(at + 1).replace(/^=/, "");
    }
    const flag: ContainerFlag = { name, value, index: i, valueIndex: i };
    if (value === undefined && CONTAINER_VALUE_FLAGS.has(name) && i + 1 < tokens.length) {
      i++;
      flag.value = tokens[i];
      flag.valueIndex = i;
    }
    flags.push(flag);
    i++;
  }
  return { flags, imageIndex: i < tokens.length ? i : -1 };
}

/** Index of the `run` word, or -1 when the command line does not start a container. */
function findContainerRun(tokens: string[]): number {
  let i = 1;
  while (i < tokens.length && (tokens[i] as string).startsWith("-")) i += CONTAINER_GLOBAL_VALUE_FLAGS.has(tokens[i] as string) ? 2 : 1;
  if (tokens[i]?.toLowerCase() === "container") i++;
  return tokens[i]?.toLowerCase() === "run" ? i : -1;
}

export interface Launch extends Invocation {
  packages: PackageRef[];
  /** For container runs: the parsed flags before the image name. */
  container: { runner: string; flags: ContainerFlag[]; imageIndex: number } | undefined;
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
    const runAt = findContainerRun(tokens);
    if (runAt >= 0) {
      const { flags, imageIndex } = readContainerFlags(tokens, runAt + 1);
      launch.container = { runner, flags, imageIndex };
      if (imageIndex >= 0) launch.packages.push({ ecosystem: "image", runner, spec: tokens[imageIndex] as string, pointer: pointer(imageIndex) });
    }
  }
  return launch;
}
