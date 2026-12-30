import { describe, expect, it } from 'vitest';
import { auditDiffWithBuiltinRules } from '../src/engine/diff.js';
import { loadPolicyFromYaml } from '../src/engine/policy.js';
import { BUILTIN_RULE_IDS } from '../src/rules/index.js';

describe('engine/diff: auditDiffWithBuiltinRules', () => {
  it('excludes pre-existing violations and reports only newly introduced ones', () => {
    const before = [
      'snmp-server community public RO',
      'interface Ethernet1/1',
      ' switchport mode access',
    ].join('\n');

    const after = [
      'snmp-server community public RO',
      'interface Ethernet1/1',
      ' switchport mode access',
      ' spanning-tree bpdufilter enable',
    ].join('\n');

    const res = auditDiffWithBuiltinRules({ before, after, vendor: 'cisco-nxos' });
    expect(res.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(res.riskTier).toBe('blocked');
    expect(res.safetyFailCount).toBe(1);
    expect(res.preExistingViolationCount).toBe(1);
    expect(res.addedLines).toBe(1);
    expect(res.removedLines).toBe(0);
    expect(res.violations.map((v) => v.ruleId)).toEqual(['L2-001']);
    expect(res.auditHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('produces deterministic auditHash across identical diff inputs', () => {
    const input = {
      before: 'ip route 0.0.0.0 0.0.0.0 192.0.2.1',
      after: 'ip route 0.0.0.0 0.0.0.0 192.0.2.254',
      vendor: 'cisco-ios' as const,
    };
    const r1 = auditDiffWithBuiltinRules(input);
    const r2 = auditDiffWithBuiltinRules(input);
    expect(r1.auditHash).toBe(r2.auditHash);
    expect(r1.decision).toBe('ALLOW');
    expect(r1.safetyFailCount).toBe(0);
  });

  it('flags removed default route without replacement as OPS-001 CRITICAL', () => {
    const before = [
      'hostname R1',
      'ip route 0.0.0.0 0.0.0.0 192.0.2.1',
    ].join('\n');
    const after = 'hostname R1\n';

    const res = auditDiffWithBuiltinRules({ before, after, vendor: 'cisco-ios' });
    expect(res.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(res.safetyFailCount).toBe(1);
    expect(res.violations.map((v) => v.ruleId)).toContain('OPS-001');
  });

  it('flags removed eBGP route-map (BGP-003) and maximum-prefix (BGP-004)', () => {
    const before = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-IN in',
      ' neighbor 192.0.2.1 route-map RM-OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 5000 80',
    ].join('\n');
    const after = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
    ].join('\n');

    const res = auditDiffWithBuiltinRules({ before, after, vendor: 'cisco-ios' });
    expect(res.decision).toBe('BLOCK_SAFETY_FAIL');
    const ids = res.violations.map((v) => v.ruleId);
    expect(ids).toContain('BGP-003');
    expect(ids).toContain('BGP-004');
  });

  it('flags removed VTY access-class while remote login stays open as SEC-005 HIGH', () => {
    const before = [
      'line vty 0 4',
      ' transport input ssh',
      ' access-class OOB-MGMT in',
    ].join('\n');
    const after = [
      'line vty 0 4',
      ' transport input ssh',
    ].join('\n');

    const res = auditDiffWithBuiltinRules({ before, after, vendor: 'cisco-ios' });
    expect(res.decision).toBe('REQUIRE_APPROVAL');
    expect(res.riskTier).toBe('mutate');
    expect(res.violations.map((v) => v.ruleId)).toContain('SEC-005');
  });

  it('flags trunk allowed VLAN shrinkage as L2-003 HIGH', () => {
    const before = [
      'interface Ethernet1/1',
      ' switchport trunk allowed vlan 10,20,30',
    ].join('\n');
    const after = [
      'interface Ethernet1/1',
      ' switchport trunk allowed vlan 40',
    ].join('\n');

    const res = auditDiffWithBuiltinRules({ before, after, vendor: 'cisco-nxos' });
    expect(res.decision).toBe('REQUIRE_APPROVAL');
    expect(res.violations.map((v) => v.ruleId)).toContain('L2-003');
  });

  it('flags safe-modifier VLAN removal (remove 20) as L2-003 shrinkage in diff', () => {
    const before = [
      'interface Ethernet1/1',
      ' switchport trunk allowed vlan 10,20,30',
    ].join('\n');
    const after = [
      'interface Ethernet1/1',
      ' switchport trunk allowed vlan 10,20,30',
      ' switchport trunk allowed vlan remove 20',
    ].join('\n');

    const res = auditDiffWithBuiltinRules({ before, after, vendor: 'cisco-nxos' });
    expect(res.violations.map((v) => v.ruleId)).toContain('L2-003');
    expect(res.violations[0]?.reason).toContain('20');
  });

  it('respects policy overrides for diff checks', () => {
    const policy = loadPolicyFromYaml(
      [
        'version: 1',
        'rules:',
        '  OPS-001:',
        '    enabled: false',
      ].join('\n'),
      BUILTIN_RULE_IDS,
    );
    const res = auditDiffWithBuiltinRules(
      {
        before: 'ip route 0.0.0.0 0.0.0.0 192.0.2.1',
        after: 'hostname R1',
        vendor: 'cisco-ios',
      },
      policy,
    );
    expect(res.decision).toBe('ALLOW');
    expect(res.violations).toHaveLength(0);
  });
});
