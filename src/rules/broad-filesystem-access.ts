import { inspectLaunch } from "../launch.js";
import { classifyPath, looksLikePath, parseMount, type PathVerdict } from "../paths.js";
import type { Severity } from "../types.js";
import type { Rule } from "./types.js";

const FILESYSTEM_PACKAGE = /(^|[/@-])(server-)?filesystem($|[@-])/i;

function severityFor(verdict: PathVerdict): Severity | undefined {
  switch (verdict.level) {
    case "root":
    case "all-homes":
    case "home":
    case "sensitive":
      return "error";
    case "system":
      return "warn";
    default:
      return undefined;
  }
}

export const broadFilesystemAccess: Rule = {
  info: {
    id: "broad-filesystem-access",
    severity: "error",
    summary: "A server or container is given the whole disk, a home directory or a credentials folder.",
    rationale:
      "A file server pointed at `/` or `~`, or a container with such a bind mount, can read and (unless mounted read-only) change anything the user can, including SSH keys and cloud credentials. The official security guide tells clients to warn about commands that access sensitive locations such as the home directory, SSH keys and system directories, and to run servers with minimal privileges and restricted file system access.",
    source: "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
    fix: "Give the server one project directory, and mount only what it needs, read-only where possible.",
  },
  check(server, report) {
    const launch = inspectLaunch(server);
    const seen = new Set<string>();
    const flag = (path: string, pointer: string, verdict: PathVerdict, via: string) => {
      const severity = severityFor(verdict);
      if (severity === undefined) return;
      const id = `${pointer}|${path}`;
      if (seen.has(id)) return;
      seen.add(id);
      report({ severity, message: `${via} gives access to ${verdict.label} ("${path}").`, pointer });
    };

    const fsPackage = launch.packages.find((p) => p.ecosystem !== "image" && FILESYSTEM_PACKAGE.test(p.spec.replace(/@[^@/]*$/, "")));
    if (fsPackage !== undefined) {
      const at = launch.origin.indexOf(fsPackage.pointer);
      launch.tokens.forEach((token, i) => {
        if (at < 0 || i <= at || token.startsWith("-") || !looksLikePath(token)) return;
        flag(token, launch.origin[i] ?? server.pointer, classifyPath(token), "The file server");
      });
    }

    for (const f of launch.container?.flags ?? []) {
      if (f.value === undefined) continue;
      if (f.name !== "-v" && f.name !== "--volume" && f.name !== "--mount") continue;
      const mount = parseMount(f.name === "-v" ? "--volume" : f.name, f.value);
      if (mount === undefined) continue;
      const inline = (launch.tokens[f.index] ?? "").includes("=");
      const at = inline ? f.index : f.index + 1;
      flag(mount.source, launch.origin[at] ?? server.pointer, classifyPath(mount.source), "A bind mount");
    }

    // A credentials folder is never a legitimate argument, whatever the program is.
    launch.tokens.forEach((token, i) => {
      if (i === 0 || !looksLikePath(token)) return;
      const verdict = classifyPath(token);
      if (verdict.level === "sensitive") flag(token, launch.origin[i] ?? server.pointer, verdict, "An argument");
    });
  },
};
