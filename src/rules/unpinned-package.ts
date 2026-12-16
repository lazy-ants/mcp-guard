import { inspectLaunch } from "../launch.js";
import { parseImage, parseNpmSpec, parsePypiSpec } from "../specs.js";
import type { Rule } from "./types.js";

export const unpinnedPackage: Rule = {
  info: {
    id: "unpinned-package",
    severity: "warn",
    summary: "A server is started from a package or image without an exact version.",
    rationale:
      "`npx`, `uvx`, `pipx run` and `docker run` fetch and execute code every time the client starts the server. Without an exact version, whoever controls the next release (or a look-alike name) controls what runs with your privileges. The official security guide lists a malicious startup command in a client configuration as an attack on local servers.",
    source: "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
    fix: "Pin one exact version (or an image digest) and review upgrades like any other dependency.",
  },
  check(server, report) {
    const launch = inspectLaunch(server);
    for (const pkg of launch.packages) {
      if (pkg.ecosystem === "image") {
        const image = parseImage(pkg.spec);
        if (image.pinned) continue;
        report({
          message: `Image "${image.name}" is started by ${pkg.runner} without a fixed version: ${image.reason}.`,
          fix: `Use a version tag or, better, a digest: "${image.name}@sha256:<digest>".`,
          pointer: pkg.pointer,
        });
        continue;
      }
      const parsed = pkg.ecosystem === "npm" ? parseNpmSpec(pkg.spec) : parsePypiSpec(pkg.spec, pkg.runner !== "pipx");
      if (parsed.pinned) continue;
      const exact = pkg.ecosystem === "npm" ? `"${parsed.name}@<exact version>"` : `"${parsed.name}==<exact version>"`;
      report({
        message: `Package "${parsed.name}" runs through ${pkg.runner} without a pinned version: ${parsed.reason}.`,
        fix: parsed.kind === "git" ? "Reference a full 40-character commit hash." : `Pin one version, for example ${exact}.`,
        pointer: pkg.pointer,
      });
    }
  },
};
