import { isLocalHost, parseRemote, AUTH_HEADER } from "../net.js";
import { safeUrl } from "../redact.js";
import { baseName, inspectInvocation } from "../launch.js";
import type { Rule } from "./types.js";

const TLS_OFF_ENV: Array<[string, RegExp]> = [
  ["NODE_TLS_REJECT_UNAUTHORIZED", /^\s*0\s*$/],
  ["PYTHONHTTPSVERIFY", /^\s*0\s*$/],
  ["GIT_SSL_NO_VERIFY", /^\s*(1|true|yes)\s*$/i],
];
const TLS_OFF_FLAGS = new Set(["--insecure", "--no-check-certificate", "--no-verify-ssl", "--disable-ssl-verification", "--ignore-certificate-errors", "--tls-no-verify", "--skip-tls-verify", "--insecure-skip-tls-verify"]);

export const insecureTransport: Rule = {
  info: {
    id: "insecure-transport",
    severity: "warn",
    summary: "A remote server is reached over plain http or ws, or TLS checking is switched off.",
    rationale:
      "A plain `http://` or `ws://` URL sends every request, including any Authorization header, in clear text to everyone on the path. The official authorization security considerations require HTTPS for authorization server endpoints and for redirect URIs other than localhost. Switching certificate checks off (for example `NODE_TLS_REJECT_UNAUTHORIZED=0`) has the same effect for an attacker in the middle.",
    source: "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations",
    fix: "Use an https:// or wss:// URL, and keep certificate verification on.",
  },
  check(server, report) {
    if (server.url !== undefined) {
      const remote = parseRemote(server.url);
      if (remote === undefined) {
        report({ message: "The url could not be parsed, so its transport was not checked.", fix: "Write a full URL such as https://host/mcp.", pointer: `${server.pointer}/url`, severity: "info" });
      } else if (remote.protocol === "http:" || remote.protocol === "ws:") {
        if (!isLocalHost(remote.hostname)) {
          const sendsCredentials = server.headers.some((h) => AUTH_HEADER.test(h.key));
          report({
            severity: sendsCredentials ? "error" : "warn",
            message: sendsCredentials
              ? `${safeUrl(server.url)} is not encrypted and the entry sends credentials in headers, so they travel in clear text.`
              : `${safeUrl(server.url)} is not encrypted: requests and responses can be read and changed on the way.`,
            pointer: `${server.pointer}/url`,
          });
        }
      } else if (remote.protocol !== "https:" && remote.protocol !== "wss:") {
        report({ message: `The url uses the "${remote.protocol.replace(":", "")}" scheme, which is not a normal MCP transport.`, fix: "Use an https:// URL.", pointer: `${server.pointer}/url` });
      }
    }
    for (const pair of server.env) {
      const rule = TLS_OFF_ENV.find(([name]) => name === pair.key);
      if (rule !== undefined && rule[1].test(pair.value)) {
        report({ severity: "error", message: `${pair.key} switches certificate checking off for this server.`, fix: `Remove ${pair.key}. If a private CA is needed, trust that CA instead of disabling the check.`, pointer: pair.pointer });
      }
    }
    const inv = inspectInvocation(server);
    inv.tokens.forEach((token, i) => {
      const lower = token.toLowerCase();
      const curl = baseName(inv.tokens[0] ?? "") === "curl";
      if (TLS_OFF_FLAGS.has(lower) || (curl && token === "-k")) {
        report({ severity: "error", message: `The flag ${token} switches certificate checking off.`, fix: "Remove the flag and trust the right CA instead.", pointer: inv.origin[i] ?? `${server.pointer}/command` });
      }
    });
  },
};
