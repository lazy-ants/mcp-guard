import { LINT_RULES } from "./lint.js";
import { VERIFY_RULES } from "./lock.js";
import { allRuleInfos } from "./rules/index.js";
import type { RuleInfo } from "./types.js";

export type RuleGroup = "scan" | "verify" | "lint-tools";

/** Every rule of every command, with the command it belongs to. */
export function catalog(): Array<RuleInfo & { group: RuleGroup }> {
  return [
    ...allRuleInfos().map((r) => ({ ...r, group: "scan" as const })),
    ...VERIFY_RULES.map((r) => ({ ...r, group: "verify" as const })),
    ...LINT_RULES.map((r) => ({ ...r, group: "lint-tools" as const })),
  ];
}

export function catalogIds(): string[] {
  return catalog().map((r) => r.id);
}
