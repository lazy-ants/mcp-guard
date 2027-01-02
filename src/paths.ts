export type PathLevel = "root" | "all-homes" | "home" | "sensitive" | "system" | "ok";

export interface PathVerdict {
  level: PathLevel;
  /** A short phrase for messages, for example "the whole home directory". */
  label: string;
}

const HOME_VARIABLES = /^(~|\$HOME|\$\{HOME\}|\$\{env:HOME\}|\$USERPROFILE|\$\{USERPROFILE\}|\$\{env:USERPROFILE\}|%USERPROFILE%|%HOMEPATH%|%HOME%|\$\{userHome\}|\$\{env:HOMEPATH\})(?=$|\/)/i;

/** Directories under a home directory that hold credentials. */
const SENSITIVE_SEGMENTS = [".ssh", ".aws", ".gnupg", ".gpg", ".kube", ".docker", ".azure", ".config/gcloud", ".npmrc", ".netrc", ".pgpass", ".git-credentials", "Library/Keychains", ".password-store", ".local/share/keyrings"];

const SYSTEM_TREES = ["/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/System", "/run", "/var/run", "/var/lib/docker", "c:/windows"];
const SYSTEM_EXACT = ["/var", "/usr", "/bin", "/sbin", "/lib", "/opt", "/mnt", "/media", "/private", "/Volumes", "/Library", "c:/program files", "c:/program files (x86)", "c:/programdata"];

export function normalisePath(raw: string): string {
  let path = raw.trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/");
  path = path.replace(HOME_VARIABLES, "~");
  return resolveDots(path);
}

/** Resolves `.`, `..` and repeated slashes, which would hide where a path leads. Links are not followed. */
function resolveDots(path: string): string {
  const root = /^(?:[A-Za-z]:)?\//.exec(path)?.[0] ?? "";
  const out: string[] = [];
  for (const part of path.slice(root.length).split("/")) {
    if (part === "" || part === ".") continue;
    const last = out[out.length - 1];
    if (part !== "..") out.push(part);
    else if (last === "~") out.splice(0, 1, "/home"); // the folder that holds the home directories
    else if (last === "/home") out.splice(0, 1, "/");
    else if (last !== undefined && last !== "/" && last !== ".." && !/^[$%]/.test(last)) out.pop();
    else if (root === "" && last !== "/") out.push("..");
  }
  const joined = root + out.join("/").replace(/^\/\//, "/");
  if (joined === "") return path === "" ? "" : ".";
  return joined.length > 1 && joined.endsWith("/") && !/^[A-Za-z]:\/$/.test(joined) ? joined.slice(0, -1) : joined;
}

export function looksLikePath(raw: string): boolean {
  const p = raw.trim();
  return /^(\/|~|\.{1,2}\/|\$|%|[A-Za-z]:[\\/])/.test(p) || HOME_VARIABLES.test(p);
}

export function classifyPath(raw: string): PathVerdict {
  const path = normalisePath(raw);
  const lower = path.toLowerCase();
  if (path === "/" || path === "/*" || /^[A-Za-z]:$/.test(path) || /^[A-Za-z]:\/\*?$/.test(path)) return { level: "root", label: "the whole file system" };

  const segments = SENSITIVE_SEGMENTS.find((s) => new RegExp(`(^|/)${s.replace(/[.]/g, "\\.")}(/|$)`).test(path));
  if (segments !== undefined) return { level: "sensitive", label: `a credentials location (${segments})` };

  if (path === "~") return { level: "home", label: "the whole home directory" };
  if (/^\/(users|home)$/i.test(path) || /^[a-z]:\/users$/i.test(path)) return { level: "all-homes", label: "every user's home directory" };
  if (/^\/(users|home)\/[^/]+$/i.test(path) || /^[a-z]:\/users\/[^/]+$/i.test(path) || lower === "/root") return { level: "home", label: "a whole home directory" };

  if (SYSTEM_TREES.some((tree) => lower === tree.toLowerCase() || lower.startsWith(`${tree.toLowerCase()}/`))) return { level: "system", label: "a system directory" };
  if (SYSTEM_EXACT.some((dir) => lower === dir.toLowerCase())) return { level: "system", label: "a system directory" };
  return { level: "ok", label: "" };
}

export interface Mount {
  source: string;
  target: string | undefined;
  /** Which flag it came from, for messages. */
  flag: string;
}

/** Reads `-v SRC:DST[:opts]` and `--mount type=bind,source=SRC,target=DST` values. */
export function parseMount(flag: string, value: string): Mount | undefined {
  if (flag === "--mount") {
    const fields = new Map<string, string>();
    for (const part of value.split(",")) {
      const eq = part.indexOf("=");
      if (eq > 0) fields.set(part.slice(0, eq).trim().toLowerCase(), part.slice(eq + 1).trim());
    }
    const type = fields.get("type") ?? "volume";
    const source = fields.get("source") ?? fields.get("src");
    if (type !== "bind" || source === undefined) return undefined;
    return { source, target: fields.get("target") ?? fields.get("destination") ?? fields.get("dst"), flag };
  }
  let rest = value;
  let drive = "";
  if (/^[A-Za-z]:[\\/]/.test(rest)) {
    drive = rest.slice(0, 2);
    rest = rest.slice(2);
  }
  const parts = rest.split(":");
  const source = drive + (parts[0] ?? "");
  if (parts.length < 2) return undefined;
  if (!looksLikePath(source)) return undefined;
  return { source, target: parts[1], flag };
}
