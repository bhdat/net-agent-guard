import { performance } from 'node:perf_hooks';
import { parseConfig } from '../parser/stanza.js';
import type {
  CommandRiskClassification,
  Decision,
  EvaluationInput,
  EvaluationResult,
  LoadedPolicy,
  ParsedConfig,
  RiskTier,
  RuleDefinition,
  Severity,
  Vendor,
  VendorInput,
  Violation,
} from '../parser/types.js';
import { computeAuditHash } from './audit.js';

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
};

const READ_ONLY_COMMAND_RE = /^(?:show|display|ping|traceroute)(?:\s|$)/i;

const MUTATING_COMMAND_RE =
  /^(?:commit|configure\s+terminal|conf\s+t|reload|write\b|erase\b|clear\b|delete\b|deactivate\b|shutdown\b|system-view\b|request\b|copy\b|no\s+|undo\s+)/i;

export function isReadOnlyCommandLine(trimmed: string): boolean {
  return READ_ONLY_COMMAND_RE.test(trimmed);
}

export function isReadOnlyConfig(config: ParsedConfig): boolean {
  const activeLines = config.lines.filter((l) => !l.isComment && l.trimmed !== '');
  if (activeLines.length === 0) return false;
  return activeLines.every((l) => isReadOnlyCommandLine(l.trimmed));
}

export function resolveGate(
  violations: Violation[],
  isReadOnly: boolean,
  strict: boolean,
): { riskTier: RiskTier; decision: Decision; safetyFailCount: number } {
  let safetyFailCount = 0;
  let highCount = 0;
  let mediumCount = 0;

  for (const v of violations) {
    if (v.severity === 'CRITICAL') safetyFailCount += 1;
    else if (v.severity === 'HIGH') highCount += 1;
    else if (v.severity === 'MEDIUM') mediumCount += 1;
  }

  if (safetyFailCount > 0) {
    return { riskTier: 'blocked', decision: 'BLOCK_SAFETY_FAIL', safetyFailCount };
  }
  if (highCount > 0) {
    return { riskTier: 'mutate', decision: 'REQUIRE_APPROVAL', safetyFailCount };
  }
  if (mediumCount > 0 && strict) {
    return { riskTier: 'mutate', decision: 'REQUIRE_APPROVAL', safetyFailCount };
  }
  if (mediumCount > 0) {
    return { riskTier: 'propose', decision: 'WARN', safetyFailCount };
  }
  if (isReadOnly) {
    return { riskTier: 'read', decision: 'ALLOW', safetyFailCount };
  }
  return { riskTier: 'propose', decision: 'ALLOW', safetyFailCount };
}

export function buildSummary(
  decision: Decision,
  riskTier: RiskTier,
  vendor: Vendor,
  violations: Violation[],
  safetyFailCount: number,
): string {
  if (violations.length === 0) {
    return riskTier === 'read'
      ? `ALLOW (read): ${vendor} read-only command(s) passed with 0 violations.`
      : `ALLOW (propose): ${vendor} configuration passed with 0 violations.`;
  }

  const highCount = violations.filter((v) => v.severity === 'HIGH').length;
  const mediumCount = violations.filter((v) => v.severity === 'MEDIUM').length;
  return `${decision} (${riskTier}): ${vendor} check found ${violations.length} violation(s) [CRITICAL=${safetyFailCount}, HIGH=${highCount}, MEDIUM=${mediumCount}].`;
}

/**
 * Evaluate raw CLI or Markdown config against a list of rules and an optional policy.
 * Strictly follows the decision matrix in docs/004-implementation-contract.md §3.1.
 */
export function evaluateConfig(
  input: EvaluationInput,
  rules: readonly RuleDefinition[],
  policy?: LoadedPolicy,
): EvaluationResult {
  const startMs = performance.now();

  const requestedVendor: VendorInput =
    input.vendor ?? policy?.config.defaults.vendor ?? 'auto';
  const requestedInputMode = input.inputMode ?? 'auto';
  const strict = input.strict ?? policy?.config.defaults.strict ?? false;
  const policyFingerprint = policy?.policyFingerprint ?? 'default';

  const parsed = parseConfig(input.content, {
    vendor: requestedVendor,
    inputMode: requestedInputMode,
  });

  const auditHash = computeAuditHash({
    content: input.content,
    vendor: parsed.vendor,
    inputMode: parsed.inputMode,
    strict,
    policyFingerprint,
  });

  const violations: Violation[] = [];

  for (const rule of rules) {
    const override = policy?.config.rules[rule.id];
    if (override?.enabled === false) continue;

    if (rule.vendors.length > 0 && !rule.vendors.includes(parsed.vendor)) {
      continue;
    }

    const found = rule.check({
      config: parsed,
      vendor: parsed.vendor,
      strict,
    });

    for (const v of found) {
      violations.push(
        override?.severity
          ? {
              ...v,
              severity: override.severity,
            }
          : v,
      );
    }
  }

  violations.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const readOnly = isReadOnlyConfig(parsed);
  const { riskTier, decision, safetyFailCount } = resolveGate(
    violations,
    readOnly,
    strict,
  );
  const summary = buildSummary(
    decision,
    riskTier,
    parsed.vendor,
    violations,
    safetyFailCount,
  );
  const elapsedMs = Math.max(0, Number((performance.now() - startMs).toFixed(3)));

  return {
    decision,
    riskTier,
    vendor: parsed.vendor,
    safetyFailCount,
    violations,
    summary,
    auditHash,
    elapsedMs,
  };
}

/**
 * Classify a single CLI command or snippet into read / propose / mutate / blocked.
 */
export function classifyCommandRisk(
  command: string,
  vendor: VendorInput = 'auto',
  rules: readonly RuleDefinition[] = [],
  policy?: LoadedPolicy,
): CommandRiskClassification {
  const result = evaluateConfig(
    {
      content: command,
      vendor,
      inputMode: 'raw-cli',
      strict: policy?.config.defaults.strict ?? false,
    },
    rules,
    policy,
  );

  const matchedRuleIds = Array.from(new Set(result.violations.map((v) => v.ruleId)));

  if (result.riskTier === 'blocked') {
    return {
      command,
      vendor: result.vendor,
      riskTier: 'blocked',
      requiresApproval: true,
      reason: `Blocked due to CRITICAL safety violation(s): ${matchedRuleIds.join(', ')}.`,
      matchedRuleIds,
    };
  }

  if (result.riskTier === 'mutate') {
    return {
      command,
      vendor: result.vendor,
      riskTier: 'mutate',
      requiresApproval: true,
      reason: `Requires human approval due to policy violation(s): ${matchedRuleIds.join(', ')}.`,
      matchedRuleIds,
    };
  }

  const trimmed = command.trim();
  if (isReadOnlyCommandLine(trimmed) && result.riskTier === 'read') {
    return {
      command,
      vendor: result.vendor,
      riskTier: 'read',
      requiresApproval: false,
      reason: 'Read-only diagnostic command with no state mutation.',
      matchedRuleIds,
    };
  }

  if (MUTATING_COMMAND_RE.test(trimmed)) {
    return {
      command,
      vendor: result.vendor,
      riskTier: 'mutate',
      requiresApproval: true,
      reason: 'State-changing operational command requires human approval.',
      matchedRuleIds,
    };
  }

  return {
    command,
    vendor: result.vendor,
    riskTier: 'propose',
    requiresApproval: false,
    reason:
      matchedRuleIds.length > 0
        ? `Proposed configuration passed gate with warning(s): ${matchedRuleIds.join(', ')}.`
        : 'Declarative configuration proposal passed all active checks.',
    matchedRuleIds,
  };
}
