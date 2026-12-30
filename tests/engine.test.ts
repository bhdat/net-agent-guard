import { describe, expect, it } from 'vitest';
import { computeAuditHash, createAuditRecord } from '../src/engine/audit.js';
import { classifyCommandRisk, evaluateConfig } from '../src/engine/evaluator.js';
import {
  PolicyValidationError,
  createDefaultPolicy,
  loadPolicyFromYaml,
} from '../src/engine/policy.js';
import type { RuleDefinition, Severity } from '../src/parser/types.js';

function makeStubRule(id: string, severity: Severity, matchText: string): RuleDefinition {
  const domain = id.split('-')[0] as RuleDefinition['domain'];
  return {
    id,
    domain,
    severity,
    title: `Stub ${id}`,
    description: `Matches ${matchText}`,
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'juniper-junos', 'huawei-vrp', 'generic'],
    check: ({ config }) => {
      const violations = [];
      for (const line of config.lines) {
        if (!line.isComment && !line.isNegated && line.trimmed.includes(matchText)) {
          violations.push({
            ruleId: id,
            domain,
            severity,
            title: `Stub ${id}`,
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza: line.stanzaPath[line.stanzaPath.length - 1],
            reason: `Matched ${matchText}`,
            remediation: `Remove ${matchText}`,
          });
        }
      }
      return violations;
    },
  };
}

describe('evaluator: decision gate matrix', () => {
  const stubRules = [
    makeStubRule('L2-001', 'CRITICAL', 'spanning-tree bpdufilter enable'),
    makeStubRule('L2-003', 'HIGH', 'switchport trunk allowed vlan 10'),
    makeStubRule('OPS-004', 'MEDIUM', 'commit'),
  ];

  it('returns ALLOW (read) for read-only commands with 0 violations', () => {
    const res = evaluateConfig({ content: 'show bgp summary\nping 192.0.2.1' }, stubRules);
    expect(res.decision).toBe('ALLOW');
    expect(res.riskTier).toBe('read');
    expect(res.safetyFailCount).toBe(0);
    expect(res.violations).toHaveLength(0);
    expect(res.auditHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('returns ALLOW (propose) for valid configuration with 0 violations', () => {
    const res = evaluateConfig(
      { content: 'interface GigabitEthernet0/1\n description ACCESS-PORT' },
      stubRules,
    );
    expect(res.decision).toBe('ALLOW');
    expect(res.riskTier).toBe('propose');
    expect(res.safetyFailCount).toBe(0);
  });

  it('returns WARN (propose) for MEDIUM violation when strict=false', () => {
    const res = evaluateConfig({ content: 'commit', strict: false }, stubRules);
    expect(res.decision).toBe('WARN');
    expect(res.riskTier).toBe('propose');
    expect(res.safetyFailCount).toBe(0);
    expect(res.violations).toHaveLength(1);
  });

  it('returns REQUIRE_APPROVAL (mutate) for MEDIUM violation when strict=true', () => {
    const res = evaluateConfig({ content: 'commit', strict: true }, stubRules);
    expect(res.decision).toBe('REQUIRE_APPROVAL');
    expect(res.riskTier).toBe('mutate');
    expect(res.safetyFailCount).toBe(0);
  });

  it('returns REQUIRE_APPROVAL (mutate) for HIGH violation', () => {
    const res = evaluateConfig(
      { content: 'interface Ethernet1/1\n switchport trunk allowed vlan 10' },
      stubRules,
    );
    expect(res.decision).toBe('REQUIRE_APPROVAL');
    expect(res.riskTier).toBe('mutate');
    expect(res.safetyFailCount).toBe(0);
  });

  it('returns BLOCK_SAFETY_FAIL (blocked) for CRITICAL violation', () => {
    const res = evaluateConfig(
      { content: 'interface Ethernet1/1\n spanning-tree bpdufilter enable' },
      stubRules,
    );
    expect(res.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(res.riskTier).toBe('blocked');
    expect(res.safetyFailCount).toBe(1);
  });

  it('applies policy overrides (disable rule and elevate severity)', () => {
    const policy = loadPolicyFromYaml(
      [
        'version: 1',
        'defaults:',
        '  vendor: auto',
        '  strict: false',
        'rules:',
        '  OPS-004:',
        '    enabled: false',
        '  L2-003:',
        '    severity: CRITICAL',
      ].join('\n'),
      ['L2-001', 'L2-003', 'OPS-004'],
    );

    const disabledRes = evaluateConfig({ content: 'commit' }, stubRules, policy);
    expect(disabledRes.decision).toBe('ALLOW');
    expect(disabledRes.violations).toHaveLength(0);

    const elevatedRes = evaluateConfig(
      { content: 'interface Ethernet1/1\n switchport trunk allowed vlan 10' },
      stubRules,
      policy,
    );
    expect(elevatedRes.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(elevatedRes.riskTier).toBe('blocked');
    expect(elevatedRes.safetyFailCount).toBe(1);
    expect(elevatedRes.violations[0]?.severity).toBe('CRITICAL');
  });

  it('classifies single commands into read / propose / mutate / blocked', () => {
    expect(classifyCommandRisk('display ip routing-table', 'auto', stubRules).riskTier).toBe(
      'read',
    );
    expect(
      classifyCommandRisk('description SAFE-LINK', 'cisco-ios', stubRules).riskTier,
    ).toBe('propose');
    expect(classifyCommandRisk('reload', 'cisco-ios', stubRules).riskTier).toBe('mutate');
    expect(
      classifyCommandRisk('spanning-tree bpdufilter enable', 'cisco-ios', stubRules).riskTier,
    ).toBe('blocked');
  });
});

describe('audit: deterministic SHA-256 hash & AuditRecord', () => {
  it('produces identical auditHash across repeated calls with same inputs', () => {
    const input = {
      content: 'router bgp 65000\n neighbor 192.0.2.1 remote-as 65001',
      vendor: 'cisco-ios' as const,
      inputMode: 'raw-cli' as const,
      strict: false,
      policyFingerprint: 'default',
    };

    const h1 = computeAuditHash(input);
    const h2 = computeAuditHash(input);
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);

    const hStrict = computeAuditHash({ ...input, strict: true });
    expect(hStrict).not.toBe(h1);
  });

  it('creates AuditRecord matching contract schema', () => {
    const result = evaluateConfig({ content: 'show version' }, []);
    const record = createAuditRecord({
      result,
      inputMode: 'raw-cli',
      toolVersion: '0.1.0',
      timestamp: '2026-12-30T00:00:00.000Z',
    });

    expect(record).toEqual({
      schemaVersion: '1.0',
      timestamp: '2026-12-30T00:00:00.000Z',
      toolVersion: '0.1.0',
      auditHash: result.auditHash,
      vendor: result.vendor,
      inputMode: 'raw-cli',
      decision: 'ALLOW',
      riskTier: 'read',
      safetyFailCount: 0,
      violationRuleIds: [],
      elapsedMs: result.elapsedMs,
    });
  });
});

describe('policy: YAML loading & zod validation', () => {
  it('returns default fingerprint when using createDefaultPolicy()', () => {
    const def = createDefaultPolicy();
    expect(def.policyFingerprint).toBe('default');
    expect(def.config.version).toBe(1);
    expect(def.config.defaults).toEqual({ vendor: 'auto', strict: false });
  });

  it('loads valid net-agent-guard.yaml with deterministic policyFingerprint', () => {
    const yaml = `
version: 1
defaults:
  vendor: cisco-ios-xr
  strict: true
rules:
  OPS-004:
    enabled: false
  L2-003:
    severity: CRITICAL
`;
    const p1 = loadPolicyFromYaml(yaml, ['OPS-004', 'L2-003']);
    const p2 = loadPolicyFromYaml(yaml, ['OPS-004', 'L2-003']);
    expect(p1.policyFingerprint).toBe(p2.policyFingerprint);
    expect(p1.policyFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(p1.config.defaults).toEqual({ vendor: 'cisco-ios-xr', strict: true });
  });

  it('rejects invalid schema version or unknown top-level keys', () => {
    expect(() => loadPolicyFromYaml('version: 2\n')).toThrow(PolicyValidationError);
    expect(() => loadPolicyFromYaml('version: 1\nunknownKey: true\n')).toThrow(
      PolicyValidationError,
    );
  });

  it('rejects unknown ruleId when validRuleIds registry is supplied', () => {
    const yaml = `
version: 1
rules:
  FAKE-999:
    enabled: false
`;
    expect(() => loadPolicyFromYaml(yaml, ['BGP-001', 'L2-001'])).toThrow(/FAKE-999/);
  });
});
