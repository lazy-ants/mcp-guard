import { fingerprint, safeUrl } from "../redact.js";
import type { Reporter, Rule } from "./types.js";

/** Token formats that are recognisable from their shape alone. */
const TOKEN_SHAPES: Array<{ label: string; pattern: RegExp }> = [
  { label: "GitHub token", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/ },
  { label: "AWS access key id", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Slack token", pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "Stripe key", pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { label: "Google API key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: "npm token", pattern: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { label: "API key (sk- prefix)", pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { label: "JSON Web Token", pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { label: "private key", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
];

const SECRET_WORDS = /(?:^|[^a-z])(token|secret|password|passwd|passphrase|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|credentials?|auth[_-]?token|authorization|bearer|session[_-]?key|signing[_-]?key)(?:[^a-z]|$)/;
const NOT_A_SECRET_SUFFIX = /[_-](url|uri|path|file|dir|folder|endpoint|host|name|id|env|var|type|expiry|expires|ttl|enabled|mode|prefix|region|scope|scopes|header|location|source)$/;
const QUERY_KEYS = /^(token|access_token|id_token|refresh_token|auth|auth_token|key|apikey|api_key|api-key|secret|password|pwd|sig|signature|code)$/i;

function normaliseKey(key: string): string {
  return key.replace(/^-+/, "").replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
}

export function isSecretName(key: string): boolean {
  const normal = normaliseKey(key);
  if (NOT_A_SECRET_SUFFIX.test(normal)) return false;
  return SECRET_WORDS.test(normal);
}

/** The user info of a URL may hold a stray `%`, which `decodeURIComponent` refuses. */
function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

const PLACEHOLDER = /^(?:<[^>]*>|\[[^\]]*\]|your[\W_].*|changeme|change[_-]me|placeholder|example|todo|tbd|none|null|undefined|redacted|secret|token|password)$/i;

const WITH_DEFAULT = /\$\{[A-Za-z_][A-Za-z0-9_]*:-((?:[^{}]|\$\{[^{}]*\})*)\}/g;

/** `${NAME:-text}` holds a literal: the text that is used when the variable is not set. */
function withDefaults(value: string): string {
  return value.replace(WITH_DEFAULT, "$1");
}

/**
 * True when the value carries no literal secret: it is empty, a placeholder, or built only
 * from variable references such as `${TOKEN}`, `${env:TOKEN}`, `${input:key}`, `$TOKEN`, `%TOKEN%`.
 */
export function isReference(value: string): boolean {
  const trimmed = withDefaults(value).trim();
  if (trimmed === "" || PLACEHOLDER.test(trimmed)) return true;
  if (/x{6,}|\*{3,}|\.{3}/i.test(trimmed)) return true;
  const rest = trimmed
    .replace(/\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%/g, "")
    .replace(/^(bearer|basic|token)\s+/i, "")
    .trim();
  return rest.length < 4;
}

function stripScheme(value: string): string {
  return value.replace(/^(bearer|basic|token)\s+/i, "").trim();
}

function looksLikeSecretValue(value: string): boolean {
  const literal = stripScheme(value);
  if (literal.length < 8) return false;
  if (/^(\.{0,2}\/|~|[A-Za-z]:[\\/])/.test(literal)) return false;
  if (/^https?:\/\/[^@\s]*$/.test(literal)) return false;
  if (/\s/.test(literal) && !/^(bearer|basic)/i.test(value)) return false;
  return true;
}

const FIX =
  "Keep the value out of this file. Reference an environment variable instead (`${NAME}`, `${env:NAME}` or, in VS Code, `${input:id}`, depending on the client) and rotate this credential, because it is already on disk.";

function shapeOf(value: string): { label: string; secret: string } | undefined {
  for (const { label, pattern } of TOKEN_SHAPES) {
    const match = pattern.exec(value);
    if (match !== null) return { label, secret: match[0] };
  }
  return undefined;
}

export const inlineSecret: Rule = {
  info: {
    id: "inline-secret",
    severity: "error",
    summary: "A credential is written into the config file.",
    rationale:
      "Config files are committed, synced and pasted into tickets. A literal token in `env`, `headers`, `args` or a URL is exposed to everyone who can read the file, and stays in history after removal. The authorization section of the MCP specification says access tokens must travel in the `Authorization` header and must not be in the URI query string. The value is never printed here: only its length and a short hash.",
    source: "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",
    fix: FIX,
  },
  check(server, report: Reporter) {
    const seen = new Set<string>();
    const flag = (where: string, pointer: string, secret: string, label: string) => {
      const id = `${pointer}\u0000${secret}`;
      if (seen.has(id)) return;
      seen.add(id);
      report({ message: `${label} is written into ${where}: ${fingerprint(secret)}.`, fix: FIX, pointer, secrets: [secret] });
    };

    const checkValue = (where: string, pointer: string, key: string, value: string, byName: boolean) => {
      const shape = shapeOf(value);
      if (shape !== undefined) {
        flag(where, pointer, shape.secret, `A ${shape.label}`);
        return;
      }
      const literal = withDefaults(value);
      if (byName && !isReference(literal) && looksLikeSecretValue(literal)) flag(where, pointer, stripScheme(literal), `A literal value for "${key}"`);
    };

    for (const pair of server.env) checkValue(`env "${pair.key}"`, pair.pointer, pair.key, pair.value, isSecretName(pair.key));
    for (const pair of server.headers) {
      const authLike = /^(authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-token|cookie)$/i.test(pair.key);
      checkValue(`header "${pair.key}"`, pair.pointer, pair.key, pair.value, authLike || isSecretName(pair.key));
    }

    const args = server.args;
    const base = `${server.pointer}/args`;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      const where = `argument ${i + 1}`;
      const named = /^(-{1,2}[A-Za-z][\w.-]*)=(.*)$/s.exec(arg) ?? /^([A-Za-z_][\w.-]*)=(.*)$/s.exec(arg);
      if (named?.[1] !== undefined && named[2] !== undefined) {
        checkValue(where, `${base}/${i}`, named[1], named[2], isSecretName(named[1]));
        continue;
      }
      if (/^-{1,2}[A-Za-z][\w.-]*$/.test(arg) && isSecretName(arg) && args[i + 1] !== undefined && !(args[i + 1] as string).startsWith("-")) {
        checkValue(`the value after ${arg}`, `${base}/${i + 1}`, arg, args[i + 1] as string, true);
        i++;
        continue;
      }
      const header = /^(authorization|x-api-key|api-key|proxy-authorization)\s*[:=]\s*(.+)$/i.exec(arg);
      if (header?.[1] !== undefined && header[2] !== undefined) {
        checkValue(where, `${base}/${i}`, header[1], header[2], true);
        continue;
      }
      checkValue(where, `${base}/${i}`, arg, arg, false);
      if (/^https?:\/\//i.test(arg)) checkUrl(arg, `${base}/${i}`, where);
    }
    if (server.command !== undefined && /\s/.test(server.command)) checkValue("the command", `${server.pointer}/command`, "command", server.command, false);

    if (server.url !== undefined) checkUrl(server.url, `${server.pointer}/url`, "the url");

    function checkUrl(raw: string, pointer: string, where: string) {
      let url: URL | undefined;
      try {
        url = new URL(raw);
      } catch {
        url = undefined;
      }
      if (url === undefined) {
        const query = /[?&](token|access_token|api_key|apikey|key|secret|password|sig)=([^&#\s]+)/i.exec(raw);
        if (query?.[2] !== undefined && !isReference(query[2])) flag(where, pointer, query[2], `A "${query[1]}" query value`);
        return;
      }
      const user = decode(url.username);
      const pass = decode(url.password);
      if (pass !== "" && !isReference(pass)) flag(where, pointer, pass, "A password in the URL");
      else if (user !== "" && pass === "" && !isReference(user) && user.length >= 8) flag(where, pointer, user, "A credential in the URL user info");
      for (const [key, value] of url.searchParams) {
        if (!QUERY_KEYS.test(key) && !isSecretName(key)) {
          const shape = shapeOf(value);
          if (shape !== undefined) flag(where, pointer, shape.secret, `A ${shape.label}`);
          continue;
        }
        if (isReference(value) || value.length < 4) continue;
        flag(`${where} (${safeUrl(raw)})`, pointer, value, `A "${key}" query value`);
      }
    }
  },
};

