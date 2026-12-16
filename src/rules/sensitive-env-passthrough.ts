import { baseName, inspectInvocation, inspectLaunch } from "../launch.js";
import { isSecretName } from "./inline-secret.js";
import type { Rule } from "./types.js";

export const sensitiveEnvPassthrough: Rule = {
  info: {
    id: "sensitive-env-passthrough",
    severity: "warn",
    summary: "A server receives the whole environment or an env file instead of named variables.",
    rationale:
      "Naming each variable a server needs keeps the credential set visible in review. An `envFile`, a container `--env-file`, or a command that prints the environment hands over every variable in one step, including ones nobody thought about. This follows the least-privilege direction of the official security guide (minimal default privileges, extra access granted explicitly). The contents of an env file are not read by this tool.",
    source: "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
    fix: "List only the variables the server needs in `env`, as references such as `${NAME}`.",
  },
  check(server, report) {
    if (server.envFile !== undefined) {
      report({ message: `\`envFile\` loads every variable of ${server.envFile} into the server; the file is not reviewed with this config.`, pointer: `${server.pointer}/envFile` });
    }
    if (server.command === undefined) return;
    const inv = inspectInvocation(server);
    const launch = inspectLaunch(server);
    const program = baseName(server.command);
    if ((program === "printenv" && server.args.length === 0) || (program === "env" && inv.tokens.length === 0 && inv.wrapper === undefined)) {
      report({ severity: "error", message: `\`${program}\` prints the whole environment, secrets included.`, fix: "Remove it; a server entry should start the server, not dump variables.", pointer: `${server.pointer}/command` });
    }
    for (const flag of launch.container?.flags ?? []) {
      const at = launch.origin[flag.index] ?? server.pointer;
      if (flag.name === "--env-file") {
        report({ message: "`--env-file` passes every variable of the file into the container; the file is not reviewed with this config.", pointer: launch.origin[flag.value !== undefined && !(launch.tokens[flag.index] ?? "").includes("=") ? flag.index + 1 : flag.index] ?? at });
      } else if ((flag.name === "-e" || flag.name === "--env") && flag.value !== undefined) {
        const name = flag.value.split("=")[0] ?? "";
        const forwarded = !flag.value.includes("=") || /^\$\{?[A-Za-z_]/.test(flag.value.split("=")[1] ?? "");
        if (forwarded && isSecretName(name)) {
          report({ severity: "info", message: `The container receives the host variable "${name}". That is expected when the server needs it; make sure it is a credential meant for this server.`, fix: "Use a credential scoped to this server rather than a shared one.", pointer: launch.origin[flag.index + 1] ?? at });
        }
      }
    }
  },
};
