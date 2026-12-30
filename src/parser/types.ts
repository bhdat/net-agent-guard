/**
 * Core type definitions for net-agent-guard (M1).
 * Aligned strictly with docs/002, docs/003, and docs/004.
 */

export type Vendor =
  | 'cisco-ios'
  | 'cisco-ios-xr'
  | 'cisco-nxos'
  | 'juniper-junos'
  | 'huawei-vrp'
  | 'generic';

export type VendorInput = Vendor | 'auto';
export type InputMode = 'raw-cli' | 'markdown' | 'auto';
export type ResolvedInputMode = 'raw-cli' | 'markdown';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM';
export type RuleDomain = 'BGP' | 'L2' | 'SEC' | 'OPS';
export type RiskTier = 'read' | 'propose' | 'mutate' | 'blocked';
export type Decision = 'ALLOW' | 'WARN' | 'REQUIRE_APPROVAL' | 'BLOCK_SAFETY_FAIL';

export type NegationPrefix = 'no' | 'undo' | 'delete' | 'deactivate';

export interface ExtractedLine {
  lineNumber: number; // 1-based line number in original input
  raw: string;
}

export interface ExtractedBlock {
  language: string; // '' for untagged fenced block, 'raw-cli' for raw input
  startLine: number; // 1-based line number in original input
  endLine: number; // 1-based line number in original input
  lines: ExtractedLine[];
}

export interface ParsedLine {
  lineNumber: number; // 1-based line number in original input
  raw: string;
  trimmed: string;
  indent: number;
  isNegated: boolean;
  negationPrefix?: NegationPrefix;
  isComment: boolean;
  stanzaPath: string[];
}

export interface StanzaBlock {
  header: string;
  path: string[];
  startLine: number;
  endLine: number;
  lines: ParsedLine[];
  children: StanzaBlock[];
}

export interface ClassMapEntry {
  name: string;
  matchAcls: string[];
  lines: ParsedLine[];
}

export interface PolicyMapClassEntry {
  name: string;
  hasDropAction: boolean;
  isPureDropClassifier: boolean;
  lines: ParsedLine[];
}

export interface PolicyMapEntry {
  name: string;
  classes: PolicyMapClassEntry[];
  lines: ParsedLine[];
}

export interface RouteMapEntry {
  name: string;
  action: 'permit' | 'deny';
  sequence?: number;
  matchedPrefixLists: string[];
  matchedAcls: string[];
  lines: ParsedLine[];
}

export interface ConfigContext {
  accessLists: Map<string, ParsedLine[]>;
  prefixLists: Map<string, ParsedLine[]>;
  classMaps: Map<string, ClassMapEntry>;
  policyMaps: Map<string, PolicyMapEntry>;
  routeMaps: Map<string, RouteMapEntry[]>;
  /** Lowercase ACL names referenced by class-maps attached to pure drop actions in policy-maps. */
  dropClassifierAcls: Set<string>;
}

export interface ParsedConfig {
  vendor: Vendor;
  inputMode: ResolvedInputMode;
  rawContent: string;
  blocks: ExtractedBlock[];
  lines: ParsedLine[];
  stanzas: StanzaBlock[];
  context: ConfigContext;
}

export interface Violation {
  ruleId: string;
  domain: RuleDomain;
  severity: Severity;
  title: string;
  line: number; // 1-based line number in original input
  snippet: string;
  stanza?: string;
  reason: string;
  remediation: string;
}

export interface RuleContext {
  config: ParsedConfig;
  vendor: Vendor;
  strict: boolean;
}

export interface RuleDefinition {
  id: string;
  domain: RuleDomain;
  severity: Severity;
  title: string;
  description: string;
  vendors: Vendor[];
  remediation?: string;
  check: (context: RuleContext) => Violation[];
}

export interface PolicyRuleOverride {
  enabled?: boolean;
  severity?: Severity;
}

export interface PolicyConfig {
  version: 1;
  defaults: {
    vendor: VendorInput;
    strict: boolean;
  };
  rules: Record<string, PolicyRuleOverride>;
}

export interface LoadedPolicy {
  config: PolicyConfig;
  policyFingerprint: string;
  sourcePath?: string;
}

export interface EvaluationInput {
  content: string;
  vendor?: VendorInput;
  inputMode?: InputMode;
  strict?: boolean;
}

export interface EvaluationResult {
  decision: Decision;
  riskTier: RiskTier;
  vendor: Vendor;
  safetyFailCount: number;
  violations: Violation[];
  summary: string;
  auditHash: string;
  elapsedMs: number;
}

export interface DiffAuditResult extends EvaluationResult {
  addedLines: number;
  removedLines: number;
  preExistingViolationCount: number;
}

export interface AuditRecord {
  schemaVersion: '1.0';
  timestamp: string;
  toolVersion: string;
  auditHash: string;
  vendor: Vendor;
  inputMode: InputMode;
  decision: Decision;
  riskTier: RiskTier;
  safetyFailCount: number;
  violationRuleIds: string[];
  elapsedMs: number;
}

export interface CommandRiskClassification {
  command: string;
  vendor: Vendor;
  riskTier: RiskTier;
  requiresApproval: boolean;
  reason: string;
  matchedRuleIds: string[];
}
