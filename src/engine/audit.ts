import { createHash } from 'node:crypto';
import type { AuditRecord, EvaluationResult, InputMode, Vendor } from '../parser/types.js';

export interface AuditHashInput {
  content: string;
  vendor: Vendor;
  inputMode: InputMode;
  strict: boolean;
  policyFingerprint: string;
}

/**
 * Deterministically serialize any JSON-compatible value with recursively sorted keys.
 */
export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries: string[] = [];
  for (const key of keys) {
    if (obj[key] === undefined) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalStringify(obj[key])}`);
  }
  return `{${entries.join(',')}}`;
}

/**
 * Compute deterministic SHA-256 hex digest (64 chars) over canonicalized JSON.
 * Never includes timestamp or elapsedMs per docs/004-implementation-contract.md §3.3.
 */
export function computeAuditHash(input: AuditHashInput): string {
  const payload = canonicalStringify({
    content: input.content,
    inputMode: input.inputMode,
    policyFingerprint: input.policyFingerprint,
    strict: input.strict,
    vendor: input.vendor,
  });
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

export interface CreateAuditRecordInput {
  result: EvaluationResult;
  inputMode: InputMode;
  toolVersion: string;
  timestamp?: string;
}

/**
 * Create a structured AuditRecord matching docs/004-implementation-contract.md §3.3.
 */
export function createAuditRecord(input: CreateAuditRecordInput): AuditRecord {
  return {
    schemaVersion: '1.0',
    timestamp: input.timestamp ?? new Date().toISOString(),
    toolVersion: input.toolVersion,
    auditHash: input.result.auditHash,
    vendor: input.result.vendor,
    inputMode: input.inputMode,
    decision: input.result.decision,
    riskTier: input.result.riskTier,
    safetyFailCount: input.result.safetyFailCount,
    violationRuleIds: input.result.violations.map((v) => v.ruleId),
    elapsedMs: input.result.elapsedMs,
  };
}
