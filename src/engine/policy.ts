import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { LoadedPolicy, PolicyConfig } from '../parser/types.js';
import { canonicalStringify } from './audit.js';

const vendorSchema = z.enum([
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
]);

const vendorInputSchema = z.union([vendorSchema, z.literal('auto')]);
const severitySchema = z.enum(['CRITICAL', 'HIGH', 'MEDIUM']);

const ruleOverrideSchema = z
  .object({
    enabled: z.boolean().optional(),
    severity: severitySchema.optional(),
  })
  .strict();

export const policyConfigSchema = z
  .object({
    version: z.literal(1),
    defaults: z
      .object({
        vendor: vendorInputSchema.default('auto'),
        strict: z.boolean().default(false),
      })
      .strict()
      .default({ vendor: 'auto', strict: false }),
    rules: z.record(z.string(), ruleOverrideSchema).default({}),
  })
  .strict();

export class PolicyValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyValidationError';
  }
}

export function createDefaultPolicy(): LoadedPolicy {
  return {
    config: {
      version: 1,
      defaults: {
        vendor: 'auto',
        strict: false,
      },
      rules: {},
    },
    policyFingerprint: 'default',
  };
}

export function computePolicyFingerprint(config: PolicyConfig): string {
  const payload = canonicalStringify(config);
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Validate a parsed policy object against docs/004-implementation-contract.md §4.
 * When `validRuleIds` is provided, every key in `rules` must exist in that registry.
 */
export function parsePolicyObject(
  raw: unknown,
  validRuleIds?: Iterable<string>,
  sourcePath?: string,
): LoadedPolicy {
  const parsed = policyConfigSchema.safeParse(raw);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PolicyValidationError(`Invalid policy configuration: ${details}`);
  }

  const config: PolicyConfig = parsed.data;

  if (validRuleIds !== undefined) {
    const allowed = new Set(validRuleIds);
    const unknownIds = Object.keys(config.rules).filter((id) => !allowed.has(id));
    if (unknownIds.length > 0) {
      throw new PolicyValidationError(
        `Unknown ruleId(s) in policy configuration: ${unknownIds.sort().join(', ')}`,
      );
    }
  }

  return {
    config,
    policyFingerprint: computePolicyFingerprint(config),
    sourcePath,
  };
}

/**
 * Parse and validate YAML content for `net-agent-guard.yaml`.
 */
export function loadPolicyFromYaml(
  yamlContent: string,
  validRuleIds?: Iterable<string>,
  sourcePath?: string,
): LoadedPolicy {
  let raw: unknown;
  try {
    raw = parseYaml(yamlContent);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new PolicyValidationError(`Failed to parse policy YAML: ${message}`);
  }
  return parsePolicyObject(raw, validRuleIds, sourcePath);
}

/**
 * Load and validate a `net-agent-guard.yaml` file from disk.
 */
export function loadPolicyFromFile(
  filePath: string,
  validRuleIds?: Iterable<string>,
): LoadedPolicy {
  const content = readFileSync(filePath, 'utf8');
  return loadPolicyFromYaml(content, validRuleIds, filePath);
}
