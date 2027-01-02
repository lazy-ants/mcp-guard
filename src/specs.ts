import { safeUrl } from "./redact.js";

export type SpecKind = "registry" | "git" | "url" | "path";

export interface ParsedSpec {
  kind: SpecKind;
  /** Package or image name without the version. For URLs this is a safe form of the URL. */
  name: string;
  version: string | undefined;
  /** True when the spec fixes exactly one artifact. */
  pinned: boolean;
  /** Why it is not pinned; empty when it is. */
  reason: string;
}

const EXACT_VERSION = /^=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const COMMIT = /^[0-9a-f]{40}$/i;

function isPathLike(spec: string): boolean {
  return spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("~") || spec.startsWith("file:") || /^[A-Za-z]:[\\/]/.test(spec);
}

function gitRef(spec: string): string | undefined {
  const hash = spec.indexOf("#");
  if (hash >= 0) return spec.slice(hash + 1);
  const at = spec.lastIndexOf("@");
  if (at > spec.indexOf("://") + 2 && /\/[^/@]+@[^/@]+$/.test(spec)) return spec.slice(at + 1);
  return undefined;
}

export function parseNpmSpec(spec: string): ParsedSpec {
  if (isPathLike(spec)) return { kind: "path", name: spec, version: undefined, pinned: true, reason: "" };
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|gist:)/.test(spec) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) {
    const ref = gitRef(spec);
    const pinned = ref !== undefined && COMMIT.test(ref);
    const name = /^(git\+|git:)/.test(spec) ? safeUrl(spec.replace(/^git\+/, "").replace(/#.*$/, "")) : spec.replace(/#.*$/, "");
    return { kind: "git", name, version: ref, pinned, reason: pinned ? "" : "the git reference is not a full commit hash" };
  }
  if (/^https?:\/\//i.test(spec)) {
    return { kind: "url", name: safeUrl(spec), version: undefined, pinned: false, reason: "a download URL has no integrity check" };
  }
  const versionAt = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  const name = versionAt < 0 ? spec : spec.slice(0, versionAt);
  const version = versionAt < 0 ? undefined : spec.slice(versionAt + 1);
  if (version === undefined || version === "") return { kind: "registry", name, version: undefined, pinned: false, reason: "no version is given, so the newest release is fetched" };
  if (EXACT_VERSION.test(version)) return { kind: "registry", name, version, pinned: true, reason: "" };
  const reason = /^(latest|next|beta|alpha|canary|rc|stable)$/i.test(version) ? `the "${version}" tag moves with every release` : `"${version}" is a range or tag, not one version`;
  return { kind: "registry", name, version, pinned: false, reason };
}

export function parsePypiSpec(spec: string, atVersion = true): ParsedSpec {
  if (isPathLike(spec)) return { kind: "path", name: spec, version: undefined, pinned: true, reason: "" };
  if (/^git\+/.test(spec) || (spec.includes("://") && /\.git(@|#|$)/.test(spec))) {
    const source = spec.replace(/#.*$/s, ""); // "#subdirectory=..." and "#egg=..." say nothing about the version
    const ref = gitRef(source);
    const pinned = ref !== undefined && COMMIT.test(ref);
    return { kind: "git", name: safeUrl(source.replace(/^git\+/, "").replace(/@[^/]*$/, "")), version: ref, pinned, reason: pinned ? "" : "the git reference is not a full commit hash" };
  }
  if (/^https?:\/\//i.test(spec)) return { kind: "url", name: safeUrl(spec), version: undefined, pinned: false, reason: "a download URL has no integrity check" };
  const extras = /\[[^\]]*\]/.exec(spec)?.[0] ?? "";
  const bare = spec.replace(/\[[^\]]*\]/, "");
  const exact = /^([A-Za-z0-9][A-Za-z0-9._-]*)===?\s*([0-9][0-9A-Za-z.+!_-]*)$/.exec(bare);
  if (exact?.[1] !== undefined && exact[2] !== undefined && !exact[2].includes("*")) return { kind: "registry", name: exact[1] + extras, version: exact[2], pinned: true, reason: "" };
  if (atVersion) {
    const at = /^([A-Za-z0-9][A-Za-z0-9._-]*)@(.+)$/.exec(bare);
    if (at?.[1] !== undefined && at[2] !== undefined) {
      const version = at[2];
      if (/^[0-9][0-9A-Za-z.+!_-]*$/.test(version) && !version.includes("*")) return { kind: "registry", name: at[1] + extras, version, pinned: true, reason: "" };
      return { kind: "registry", name: at[1] + extras, version, pinned: false, reason: version.toLowerCase() === "latest" ? 'the "latest" tag moves with every release' : `"${version}" is not one version` };
    }
  }
  const range = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*([<>=!~].*)$/.exec(bare);
  if (range?.[1] !== undefined) return { kind: "registry", name: range[1] + extras, version: range[2], pinned: false, reason: `"${range[2]}" is a range, not one version` };
  return { kind: "registry", name: bare + extras, version: undefined, pinned: false, reason: "no version is given, so the newest release is fetched" };
}

export interface ParsedImage {
  name: string;
  tag: string | undefined;
  digest: string | undefined;
  pinned: boolean;
  reason: string;
}

export function parseImage(spec: string): ParsedImage {
  let rest = spec;
  let digest: string | undefined;
  const at = rest.indexOf("@");
  if (at >= 0) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
  }
  const slash = rest.lastIndexOf("/");
  const colon = rest.indexOf(":", slash + 1);
  const name = colon >= 0 ? rest.slice(0, colon) : rest;
  const tag = colon >= 0 ? rest.slice(colon + 1) : undefined;
  if (digest !== undefined && /^sha256:[0-9a-f]{64}$/i.test(digest)) return { name, tag, digest, pinned: true, reason: "" };
  if (tag === undefined) return { name, tag, digest, pinned: false, reason: "no tag is given, so the image resolves to latest" };
  if (tag.toLowerCase() === "latest") return { name, tag, digest, pinned: false, reason: 'the "latest" tag moves with every push' };
  // A version tag is accepted as pinned. Tags are mutable; only a digest is immutable.
  return { name, tag, digest, pinned: true, reason: "" };
}
