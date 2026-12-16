import type { ServerEntry } from "../configs.js";
import type { RuleInfo, Severity } from "../types.js";

export interface Report {
  /** Defaults to the rule's severity. */
  severity?: Severity;
  message: string;
  /** Defaults to the rule's generic fix. */
  fix?: string;
  /** Defaults to the server entry. */
  pointer?: string;
  /** Secret values behind this finding, used only to scrub output. */
  secrets?: string[];
}

export type Reporter = (report: Report) => void;

export interface Rule {
  info: RuleInfo;
  check(server: ServerEntry, report: Reporter): void;
}

/** A rule that needs to see every server of the scan at once. */
export interface CrossRule {
  info: RuleInfo;
  checkAll(servers: ServerEntry[], report: (server: ServerEntry, report: Report) => void): void;
}
