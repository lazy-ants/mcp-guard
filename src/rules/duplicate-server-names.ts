import type { ServerEntry } from "../configs.js";
import type { CrossRule } from "./types.js";

function lookalike(name: string): string {
  return name.toLowerCase().replace(/[\s._-]+/g, "");
}

function definition(s: ServerEntry): string {
  return JSON.stringify([s.kind, s.command, s.args, s.url, s.env.map((e) => e.key).sort(), s.headers.map((h) => h.key).sort(), s.envFile ?? null]);
}

export const duplicateServerNames: CrossRule = {
  info: {
    id: "duplicate-server-names",
    severity: "warn",
    summary: "The same server name, or a look-alike, is defined twice with different content.",
    rationale:
      "When two config files define the same name differently, which one a client runs depends on that client's scope rules, so a project file can quietly replace an entry you approved elsewhere. Names that differ only in case or separators (`github` and `Git-Hub`) are easy to confuse in an approval dialog. This tool reports the situation; it does not claim which definition wins.",
    source: "heuristic",
    fix: "Give each server one name and one definition, or remove the duplicate.",
  },
  checkAll(servers, report) {
    const groups = new Map<string, ServerEntry[]>();
    for (const s of servers) {
      const key = lookalike(s.name);
      const list = groups.get(key);
      if (list === undefined) groups.set(key, [s]);
      else list.push(s);
    }
    for (const list of groups.values()) {
      const first = list[0];
      if (first === undefined) continue;
      for (const later of list.slice(1)) {
        const sameName = later.name === first.name;
        if (sameName && definition(later) === definition(first)) continue;
        const where = later.file === first.file ? `${first.pointer} in the same file` : `${first.file}`;
        report(later, {
          message: sameName
            ? `Server "${later.name}" is also defined in ${where} with different content; which one runs depends on the client.`
            : `Server name "${later.name}" looks like "${first.name}" (${where}); the two are easy to confuse.`,
          pointer: later.pointer,
        });
      }
    }
  },
};
