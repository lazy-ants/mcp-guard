import { isLocalHost, parseRemote, AUTH_HEADER } from "../net.js";
import { isSecretName } from "./inline-secret.js";
import type { Rule } from "./types.js";

export const missingAuth: Rule = {
  info: {
    id: "missing-auth",
    severity: "info",
    summary: "A remote server entry sets no credential and no OAuth indication.",
    rationale:
      "The file cannot show whether the server demands authentication, so this is a prompt to check, not proof of a hole. A server on localhost over HTTP can be reached by any process on the machine (and through DNS rebinding); the official security guide says local HTTP servers should require an authorization token or use another restricted channel such as stdio or a unix socket. A public URL without a credential is fine when the server asks clients to sign in with OAuth, and an open door when it does not.",
    source: "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
    fix: "Send a credential from an environment variable in `headers`, rely on OAuth, or use stdio for a local server.",
  },
  check(server, report) {
    if (server.url === undefined || server.kind !== "remote") return;
    const hasCredential = server.headers.some((h) => AUTH_HEADER.test(h.key) || isSecretName(h.key));
    if (hasCredential || server.hasOAuth) return;
    const remote = parseRemote(server.url);
    if (remote === undefined) return;
    if (isLocalHost(remote.hostname)) {
      report({
        severity: "warn",
        message: "A local HTTP server is configured without any credential: other processes on this machine can call it.",
        fix: "Require an authorization token (send it from an environment variable in `headers`), or run the server over stdio.",
        pointer: `${server.pointer}/url`,
      });
      return;
    }
    report({
      message: "No credential or OAuth setting is configured. That is fine if the server asks clients to sign in with OAuth; if it is meant to be private, anyone who can reach the URL can call its tools.",
      pointer: `${server.pointer}/url`,
    });
  },
};
