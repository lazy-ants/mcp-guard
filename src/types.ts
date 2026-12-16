export type Severity = "error" | "warn" | "info";

export const SEVERITY_RANK: Record<Severity, number> = { info: 0, warn: 1, error: 2 };

export function isSeverity(value: unknown): value is Severity {
  return value === "error" || value === "warn" || value === "info";
}

export function atLeast(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

/** One problem found in one place. Every string field is safe to print. */
export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  /** A concrete change that removes the problem. */
  fix: string;
  /** The file the finding belongs to, as given to the tool. */
  file: string;
  /** The server name for configs, the tool name for tool lists. */
  target: string;
  /** RFC 6901 JSON pointer to the offending value inside the file. */
  pointer: string;
  /** Extra readable detail, for example a diff. */
  detail?: string;
}

/** Documentation for one rule; shown by `rules`, `explain` and in SARIF output. */
export interface RuleInfo {
  id: string;
  severity: Severity;
  summary: string;
  rationale: string;
  /** The official page the claim rests on, or "heuristic" when there is none. */
  source: string;
  fix: string;
}
