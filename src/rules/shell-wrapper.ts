import { baseName, ELEVATING, inspectInvocation, hasShellSyntax } from "../launch.js";
import type { Severity } from "../types.js";
import type { Rule } from "./types.js";

interface Issue {
  severity: Severity;
  message: string;
}

const NETWORK_TOOL = /\b(curl|wget|nc|ncat|netcat|scp|sftp|ftp|invoke-restmethod|invoke-webrequest|iwr|irm|certutil|bitsadmin)\b/i;
const UPLOAD_SHAPE = /(\s-d\s*@|--data(-binary|-raw|-urlencode)?[ =]@|\s-T\s|--upload-file|\s-F\s+\S*=@)/i;
const SENSITIVE_PATH = /(\.ssh\b|id_(rsa|ed25519|ecdsa|dsa)\b|\.aws\b|\.gnupg\b|\.kube\b|\.netrc\b|\.npmrc\b|\/etc\/(passwd|shadow)\b|\.env\b|credentials\b|keychain)/i;

const ELEVATED: Issue = { severity: "warn", message: "asks for elevated privileges (sudo, doas or runas)" };
/** Programs that are dangerous on their own, without a shell around them. */
const DIRECT = /^(rm|curl|wget|nc|ncat|netcat|scp|sftp|ftp|certutil|bitsadmin)$/;

/** Looks at shell text and returns what is dangerous about it. Heuristic, not a parser. */
export function analyseScript(script: string): Issue[] {
  const issues: Issue[] = [];
  const text = script;
  if (/\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k|c)?sh\b/i.test(text) || /\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&\n]*\|\s*(python3?|node|perl|ruby|iex|invoke-expression)\b/i.test(text)) {
    issues.push({ severity: "error", message: "downloads code and pipes it straight into an interpreter" });
  }
  if (/\beval\b|\biex\b|\binvoke-expression\b/i.test(text) || /-(encodedcommand|enc|ec)\b/i.test(text)) {
    issues.push({ severity: "error", message: "evaluates text as code (eval, iex or an encoded command)" });
  }
  if (/base64\s+(-d|-D|--decode)\b/.test(text) || /frombase64string/i.test(text)) {
    issues.push({ severity: "error", message: "decodes an obfuscated payload (base64)" });
  }
  if (NETWORK_TOOL.test(text) && (UPLOAD_SHAPE.test(text) || SENSITIVE_PATH.test(text))) {
    issues.push({ severity: "error", message: "sends data over the network from a sensitive path or file (data exfiltration shape)" });
  }
  if (/\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive)\b/i.test(text)) {
    const risky = /\brm\s+\S+\s+(\/|~|\$home|\$\{home\}|\*)/i.test(text) || /\brm\s+\S+\s+\/\S*/i.test(text);
    issues.push({ severity: risky ? "error" : "warn", message: "deletes files recursively (rm -rf)" });
  }
  if (/\b(sudo|doas|runas)\b/i.test(text)) {
    issues.push(ELEVATED);
  }
  if (/-(executionpolicy|ep)\s+(bypass|unrestricted)\b/i.test(text)) {
    issues.push({ severity: "warn", message: "turns off the PowerShell execution policy" });
  }
  return issues;
}

export const shellWrapper: Rule = {
  info: {
    id: "shell-wrapper",
    severity: "warn",
    summary: "A server is started through a shell, with elevated privileges, or by a command that deletes or uploads files.",
    rationale:
      "A shell adds expansion, chaining and piping to whatever the entry says, and hides the real program from a reviewer. The official security guide names a malicious startup command in a client configuration as an attack (its examples chain `npx` with `curl` posting an SSH key, and `sudo rm -rf`) and says clients should highlight patterns such as `sudo`, `rm -rf` and network operations. `cmd /c npx …` on its own is the documented Windows form and is not reported.",
    source: "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
    fix: "Call the program directly in `command` and `args`; keep chaining and downloads out of the entry.",
  },
  check(server, report) {
    const inv = inspectInvocation(server);
    const outside: Issue = { ...ELEVATED }; // sudo in front of the shell, so not in its text
    const program = baseName(inv.tokens[0] ?? "");
    const issues = inv.script !== undefined ? analyseScript(inv.script) : DIRECT.test(program) ? analyseScript([program, ...inv.tokens.slice(1)].join(" ")) : [];
    if (!issues.includes(ELEVATED) && [...inv.launchers, program].some((name) => ELEVATING.has(name))) issues.push(outside);
    for (const issue of issues) {
      report({
        severity: issue.severity,
        message: `The startup command ${issue.message}.`,
        fix: "Remove it. A server entry should start one program with fixed arguments.",
        pointer: issue === outside ? `${server.pointer}/command` : inv.scriptPointer,
      });
    }
    if (issues.length > 0 || inv.wrapper === undefined || inv.script === undefined) return;
    const chained = hasShellSyntax(inv.script);
    if (inv.wrapper === "cmd" && !chained) return;
    if (chained) {
      report({
        message: `The startup command chains or pipes several commands through ${inv.wrapperName ?? "a shell"}.`,
        fix: "Start one program directly, or move the steps into a script that is reviewed and pinned like code.",
        pointer: inv.scriptPointer,
      });
      return;
    }
    report({
      severity: "info",
      message: `The server is started through a shell (${inv.wrapperName ?? "shell"}) although a single program is enough.`,
      fix: "Call the program directly in `command` and `args`.",
      pointer: inv.scriptPointer,
    });
  },
};
