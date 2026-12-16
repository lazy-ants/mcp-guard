import { STRUCTURAL_RULES } from "../configs.js";
import type { RuleInfo } from "../types.js";
import type { CrossRule, Rule } from "./types.js";
import { inlineSecret } from "./inline-secret.js";
import { insecureTransport } from "./insecure-transport.js";
import { missingAuth } from "./missing-auth.js";
import { shellWrapper } from "./shell-wrapper.js";
import { unpinnedPackage } from "./unpinned-package.js";

export const RULES: Rule[] = [unpinnedPackage, shellWrapper, inlineSecret, insecureTransport, missingAuth];
export const CROSS_RULES: CrossRule[] = [];

export function allRuleInfos(): RuleInfo[] {
  return [...RULES.map((r) => r.info), ...CROSS_RULES.map((r) => r.info), ...STRUCTURAL_RULES];
}
