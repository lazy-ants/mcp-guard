/** True for hosts that only this machine can reach. */
export function isLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host === "::1") return true;
  return /^127(?:\.\d{1,3}){3}$/.test(host);
}

export interface ParsedRemote {
  protocol: string;
  hostname: string;
}

export function parseRemote(raw: string): ParsedRemote | undefined {
  try {
    const url = new URL(raw);
    return { protocol: url.protocol, hostname: url.hostname };
  } catch {
    return undefined;
  }
}

/** Header names that carry a credential. */
export const AUTH_HEADER = /^(authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-token|cookie)$/i;
