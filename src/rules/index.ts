import { evaluateConfig } from '../engine/evaluator.js';
import type {
  EvaluationInput,
  EvaluationResult,
  LoadedPolicy,
  RuleDefinition,
  RuleDomain,
  Severity,
} from '../parser/types.js';
import { BGP_RULES } from './bgp.js';
import { L2_RULES } from './l2.js';
import { OPS_RULES } from './ops.js';
import { SECURITY_RULES } from './security.js';

/**
 * Complete registry of 20 built-in deterministic safety rules for net-agent-guard v0.1.0.
 * Order: BGP (5), L2 (4), SEC (6), OPS (5).
 */
export const BUILTIN_RULES: readonly RuleDefinition[] = [
  ...BGP_RULES,
  ...L2_RULES,
  ...SECURITY_RULES,
  ...OPS_RULES,
];

export const BUILTIN_RULE_IDS: readonly string[] = BUILTIN_RULES.map((r) => r.id);

export const RULE_MAP: ReadonlyMap<string, RuleDefinition> = new Map(
  BUILTIN_RULES.map((r) => [r.id, r]),
);

export function getRuleById(id: string): RuleDefinition | undefined {
  return RULE_MAP.get(id.toUpperCase());
}

export interface ListRulesFilter {
  domain?: RuleDomain | Lowercase<RuleDomain>;
  severity?: Severity;
}

export function listRules(filter: ListRulesFilter = {}): RuleDefinition[] {
  const domainUpper = filter.domain?.toUpperCase() as RuleDomain | undefined;
  return BUILTIN_RULES.filter((rule) => {
    if (domainUpper && rule.domain !== domainUpper) return false;
    if (filter.severity && rule.severity !== filter.severity) return false;
    return true;
  });
}

export function evaluateWithBuiltinRules(
  input: EvaluationInput,
  policy?: LoadedPolicy,
): EvaluationResult {
  return evaluateConfig(input, BUILTIN_RULES, policy);
}

export { BGP_RULES, L2_RULES, SECURITY_RULES, OPS_RULES };
