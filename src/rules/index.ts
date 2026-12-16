import { STRUCTURAL_RULES } from "../configs.js";
import type { RuleInfo } from "../types.js";
import type { CrossRule, Rule } from "./types.js";
import { duplicateServerNames } from "./duplicate-server-names.js";
import { broadFilesystemAccess } from "./broad-filesystem-access.js";
import { inlineSecret } from "./inline-secret.js";
import { insecureTransport } from "./insecure-transport.js";
import { missingAuth } from "./missing-auth.js";
import { privilegedContainer } from "./privileged-container.js";
import { sensitiveEnvPassthrough } from "./sensitive-env-passthrough.js";
import { shellWrapper } from "./shell-wrapper.js";
import { typosquatName } from "./typosquat-name.js";
import { unpinnedPackage } from "./unpinned-package.js";

export const RULES: Rule[] = [unpinnedPackage, shellWrapper, inlineSecret, insecureTransport, missingAuth, broadFilesystemAccess, privilegedContainer, sensitiveEnvPassthrough, typosquatName];
export const CROSS_RULES: CrossRule[] = [duplicateServerNames];

export function allRuleInfos(): RuleInfo[] {
  return [...RULES.map((r) => r.info), ...CROSS_RULES.map((r) => r.info), ...STRUCTURAL_RULES];
}

/** Every rule id a config file may refer to. */
export function knownRuleIds(): string[] {
  return allRuleInfos().map((r) => r.id);
}
