import { inspectLaunch } from "../launch.js";
import { parseNpmSpec, parsePypiSpec } from "../specs.js";
import type { Rule } from "./types.js";

/**
 * Package names of reference servers, as written in the README of the official
 * servers repository. The list is deliberately short; it is not a registry.
 */
export const OFFICIAL_PACKAGES = ["@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-filesystem", "mcp-server-git", "mcp-server-fetch"];

export function editDistance(a: string, b: string): number {
  if (a === b) return 0;
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      row[j] = Math.min((previous[j] as number) + 1, (row[j - 1] as number) + 1, (previous[j - 1] as number) + cost);
    }
    previous = row;
  }
  return previous[b.length] as number;
}

function scopeOf(name: string): { scope: string | undefined; base: string } {
  if (!name.startsWith("@")) return { scope: undefined, base: name };
  const slash = name.indexOf("/");
  return slash < 0 ? { scope: name, base: "" } : { scope: name.slice(0, slash), base: name.slice(slash + 1) };
}

export const typosquatName: Rule = {
  info: {
    id: "typosquat-name",
    severity: "warn",
    summary: "A package name is one or two characters away from a well-known reference server.",
    rationale:
      "Look-alike package names are a common way to get code onto a machine that was meant to run a well-known server. This check compares only against four reference server packages named in the README of the official servers repository, offline, so it finds close misspellings and look-alike scopes, not every squat. A hit is a prompt to check the name; an exact match is never reported.",
    source: "https://github.com/modelcontextprotocol/servers",
    fix: "Check the package name against the project's own documentation, then pin the exact version.",
  },
  check(server, report) {
    for (const pkg of inspectLaunch(server).packages) {
      if (pkg.ecosystem === "image") continue;
      const parsed = pkg.ecosystem === "npm" ? parseNpmSpec(pkg.spec) : parsePypiSpec(pkg.spec, pkg.runner !== "pipx");
      if (parsed.kind !== "registry") continue;
      const name = parsed.name.replace(/\[.*\]$/, "").toLowerCase();
      if (OFFICIAL_PACKAGES.includes(name)) continue;
      const mine = scopeOf(name);
      for (const official of OFFICIAL_PACKAGES) {
        const theirs = scopeOf(official);
        if (name.length >= 8 && editDistance(name, official) <= 2) {
          report({ message: `Package "${name}" is very close to the reference server "${official}": a misspelling or a look-alike.`, pointer: pkg.pointer });
          break;
        }
        if (mine.scope !== undefined && theirs.scope !== undefined && mine.base === theirs.base && mine.scope !== theirs.scope) {
          const close = editDistance(mine.scope, theirs.scope) <= 3;
          report({
            severity: close ? "warn" : "info",
            message: close
              ? `Package "${name}" has the name of the reference server "${official}" under a scope that is almost "${theirs.scope}".`
              : `Package "${name}" has the same name as the reference server "${official}" but a different scope. It is not the official package.`,
            pointer: pkg.pointer,
          });
          break;
        }
      }
    }
  },
};
