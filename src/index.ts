export { scan, applyGuardConfig } from "./scan.js";
export type { ScanOptions, ScanResult } from "./scan.js";
export { lintTools } from "./lint.js";
export { buildLock, parseLock, serializeLock, verifyTools } from "./lock.js";
export { readToolList } from "./tools.js";
export { parseGuardConfig, EMPTY_CONFIG } from "./guard-config.js";
export { catalog } from "./catalog.js";
export type { Finding, RuleInfo, Severity } from "./types.js";
export { VERSION } from "./version.js";
