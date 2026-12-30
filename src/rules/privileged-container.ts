import { inspectLaunch } from "../launch.js";
import { parseMount } from "../paths.js";
import type { Severity } from "../types.js";
import type { Rule } from "./types.js";

const DANGEROUS_CAPS = new Set(["ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH"]);
const RISKY_CAPS = new Set(["NET_ADMIN", "SYS_PTRACE", "SYS_TIME", "NET_RAW", "DAC_OVERRIDE"]);
const SOCKET = /(^|\/)(var\/run|run)\/(docker|podman)\.sock$|docker\.sock$|\/\/\.\/pipe\/docker_engine$/i;

interface Hit {
  severity: Severity;
  message: string;
  flagIndex: number;
}

export const privilegedContainer: Rule = {
  info: {
    id: "privileged-container",
    severity: "error",
    summary: "A container is started with options that remove its isolation.",
    rationale:
      "A container is the sandbox the official security guide recommends for local servers. `--privileged`, the host's PID or network namespace, broad capabilities, switched-off seccomp or AppArmor, and the container runtime socket each hand the server (or whoever controls the image) control over the host.",
    source: "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
    fix: "Drop the option. Mount only the folders the server needs, read-only where possible, and add a single capability only when it is proven necessary.",
  },
  check(server, report) {
    const launch = inspectLaunch(server);
    if (launch.container === undefined) return;
    const hits: Hit[] = [];
    for (const f of launch.container.flags) {
      const name = f.name;
      const value = (f.value ?? "").toLowerCase();
      if (name === "--privileged" && value !== "false") hits.push({ severity: "error", message: "--privileged gives the container nearly all the privileges of the host", flagIndex: f.index });
      else if (name === "--use-api-socket" && value !== "false") hits.push({ severity: "error", message: "--use-api-socket hands the container the runtime socket and the registry logins", flagIndex: f.index });
      else if ((name === "--network" || name === "--net") && value === "host") hits.push({ severity: "warn", message: "--network host shares the host's network, including services bound to localhost", flagIndex: f.index });
      else if (name === "--pid" && value === "host") hits.push({ severity: "error", message: "--pid host lets the container see and signal every process on the host", flagIndex: f.index });
      else if (name === "--ipc" && value === "host") hits.push({ severity: "warn", message: "--ipc host shares the host's shared memory", flagIndex: f.index });
      else if (name === "--userns" && value === "host") hits.push({ severity: "warn", message: "--userns host turns off user namespace isolation", flagIndex: f.index });
      else if (name === "--cap-add") {
        const cap = (f.value ?? "").toUpperCase().replace(/^CAP_/, "");
        if (DANGEROUS_CAPS.has(cap)) hits.push({ severity: "error", message: `--cap-add ${cap} grants a capability that is close to full host control`, flagIndex: f.index });
        else if (RISKY_CAPS.has(cap)) hits.push({ severity: "warn", message: `--cap-add ${cap} widens what the container may do`, flagIndex: f.index });
      } else if (name === "--security-opt" && /(seccomp|apparmor|label|systempaths)[=:](unconfined|disable)/.test(value)) {
        hits.push({ severity: "warn", message: `--security-opt ${f.value ?? ""} switches a sandbox layer off`, flagIndex: f.index });
      } else if (name === "--device") {
        hits.push({ severity: "warn", message: `--device ${f.value ?? ""} passes a host device into the container`, flagIndex: f.index });
      } else if ((name === "-v" || name === "--volume" || name === "--mount") && f.value !== undefined) {
        const mount = parseMount(name === "-v" ? "--volume" : name, f.value);
        if (mount !== undefined && SOCKET.test(mount.source.replace(/\\/g, "/"))) {
          hits.push({ severity: "error", message: "The container runtime socket is mounted, which lets the container start other containers with any privileges", flagIndex: f.index });
        }
      }
    }
    for (const hit of hits) {
      report({ severity: hit.severity, message: `${hit.message}.`, pointer: launch.origin[hit.flagIndex] ?? server.pointer });
    }
  },
};
