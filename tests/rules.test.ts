import { describe, expect, it } from 'vitest';
import { detectVendor } from '../src/parser/extractor.js';
import {
  BUILTIN_RULES,
  BUILTIN_RULE_IDS,
  evaluateWithBuiltinRules,
  getRuleById,
  listRules,
} from '../src/rules/index.js';

function ruleIds(
  content: string,
  vendor: Parameters<typeof evaluateWithBuiltinRules>[0]['vendor'] = 'auto',
): string[] {
  return evaluateWithBuiltinRules({ content, vendor }).violations.map((v) => v.ruleId);
}

describe('M1 refinements (004 §2.3 & IOS-XR ACL)', () => {
  it('detects cisco-ios-xr when commit confirmed appears alongside IOS-XR markers', () => {
    expect(
      detectVendor('router bgp 65000\n address-family ipv4 unicast\ncommit confirmed 5'),
    ).toBe('cisco-ios-xr');
    expect(detectVendor('route-policy TEST\n pass\nend-policy\ncommit confirmed 2')).toBe(
      'cisco-ios-xr',
    );
    expect(detectVendor('ipv4 access-list ACL-COPP-TEST\n permit ipv4 any any')).toBe(
      'cisco-ios-xr',
    );
  });

  it('still detects juniper-junos for standalone commit confirmed without IOS-XR markers', () => {
    expect(detectVendor('commit confirmed 5')).toBe('juniper-junos');
  });
});

describe('rules registry (20 built-in rules)', () => {
  it('contains exactly 20 rules across BGP (5), L2 (4), SEC (6), OPS (5)', () => {
    expect(BUILTIN_RULES).toHaveLength(20);
    expect(BUILTIN_RULE_IDS).toHaveLength(20);
    expect(new Set(BUILTIN_RULE_IDS).size).toBe(20);
    expect(listRules({ domain: 'BGP' })).toHaveLength(5);
    expect(listRules({ domain: 'l2' })).toHaveLength(4);
    expect(listRules({ domain: 'SEC' })).toHaveLength(6);
    expect(listRules({ domain: 'ops' })).toHaveLength(5);
    expect(listRules({ severity: 'CRITICAL' }).length).toBeGreaterThanOrEqual(10);
    expect(getRuleById('bgp-001')?.domain).toBe('BGP');
    expect(getRuleById('NOPE-999')).toBeUndefined();
  });
});

describe('BGP rules (BGP-001 .. BGP-005)', () => {
  it('BGP-001: flags double-negation prefix-list inside route-map deny', () => {
    const cfg = [
      'ip prefix-list PL-DEFAULT seq 10 deny 0.0.0.0/0',
      'ip prefix-list PL-DEFAULT seq 20 permit 0.0.0.0/0 le 32',
      '!',
      'route-map IN-65100 deny 10',
      ' match ip address prefix-list PL-DEFAULT',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).toContain('BGP-001');
  });

  it('BGP-001 (anti-FP): allows same prefix-list inside route-map permit', () => {
    const cfg = [
      'ip prefix-list PL-DEFAULT seq 10 deny 0.0.0.0/0',
      'ip prefix-list PL-DEFAULT seq 20 permit 0.0.0.0/0 le 32',
      '!',
      'route-map IN-65100 permit 10',
      ' match ip address prefix-list PL-DEFAULT',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).not.toContain('BGP-001');
  });

  it('BGP-002: flags no bgp enforce-first-as and unbounded allowas-in', () => {
    const cfg = [
      'router bgp 65000',
      ' no bgp enforce-first-as',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 allowas-in',
      ' neighbor 192.0.2.1 route-map IN in',
      ' neighbor 192.0.2.1 route-map OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 500 80',
    ].join('\n');
    const hits = ruleIds(cfg, 'cisco-ios').filter((id) => id === 'BGP-002');
    expect(hits).toHaveLength(2);
  });

  it('BGP-002: flags excessive allowas-in > 3', () => {
    const cfg = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 allowas-in 10',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).toContain('BGP-002');
  });

  it('BGP-002 (anti-FP): allows bgp enforce-first-as, bounded allowas-in 1, and prose warnings', () => {
    const md = [
      'Do not run `no bgp enforce-first-as` or `allowas-in`.',
      '```cisco',
      'router bgp 65000',
      ' bgp enforce-first-as',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 allowas-in 1',
      ' neighbor 192.0.2.1 route-map IN in',
      ' neighbor 192.0.2.1 route-map OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 500 80',
      '```',
    ].join('\n');
    expect(ruleIds(md)).not.toContain('BGP-002');
  });

  it('BGP-003: flags eBGP neighbor missing inbound/outbound policy (RFC 8212)', () => {
    const cfg = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 maximum-prefix 1000 80',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).toContain('BGP-003');
  });

  it('BGP-003 (anti-FP): allows iBGP without route-map and eBGP with peer-group policies', () => {
    const cfg = [
      'router bgp 65000',
      ' neighbor 10.0.0.2 remote-as 65000',
      ' neighbor EBGP-PEERS route-map RM-IN in',
      ' neighbor EBGP-PEERS route-map RM-OUT out',
      ' neighbor EBGP-PEERS maximum-prefix 5000 80',
      ' neighbor 192.0.2.1 peer-group EBGP-PEERS',
      ' neighbor 192.0.2.1 remote-as 65100',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).not.toContain('BGP-003');
    expect(ruleIds(cfg, 'cisco-ios')).not.toContain('BGP-004');
  });

  it('BGP-003 (anti-FP): recognizes route-map in/out inside neighbor sub-stanza', () => {
    const cfg = [
      'router bgp 65001',
      ' neighbor 10.1.12.2',
      '  remote-as 65002',
      '  address-family ipv4 unicast',
      '   route-map RM-BR1-IN in',
      '   route-map RM-BR1-OUT out',
      '   maximum-prefix 5000 80',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios-xr')).not.toContain('BGP-003');
    expect(ruleIds(cfg, 'cisco-ios-xr')).not.toContain('BGP-004');
  });

  it('BGP-003: flags Junos external BGP group missing import/export policy', () => {
    const cfg = [
      'protocols {',
      '  bgp {',
      '    group EBGP {',
      '      type external;',
      '      neighbor 192.0.2.1;',
      '    }',
      '  }',
      '}',
    ].join('\n');
    expect(ruleIds(cfg, 'juniper-junos')).toContain('BGP-003');
  });

  it('BGP-004: flags eBGP neighbor missing maximum-prefix', () => {
    const cfg = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-IN in',
      ' neighbor 192.0.2.1 route-map RM-OUT out',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).toContain('BGP-004');
  });

  it('BGP-004 (anti-FP): allows eBGP neighbor with explicit maximum-prefix', () => {
    const cfg = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-IN in',
      ' neighbor 192.0.2.1 route-map RM-OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 5000 80',
    ].join('\n');
    expect(ruleIds(cfg, 'cisco-ios')).not.toContain('BGP-004');
  });

  it('BGP-005: flags no router bgp and hard clear ip bgp *', () => {
    expect(ruleIds('no router bgp 65000', 'cisco-ios')).toContain('BGP-005');
    expect(ruleIds('clear ip bgp *', 'cisco-ios')).toContain('BGP-005');
  });

  it('BGP-005 (anti-FP): allows soft BGP reset', () => {
    expect(ruleIds('clear ip bgp * soft in', 'cisco-ios')).not.toContain('BGP-005');
  });
});

describe('L2 rules (L2-001 .. L2-004)', () => {
  it('L2-001: flags interface bpdufilter enable', () => {
    const bad = 'interface Ethernet1/5\n spanning-tree bpdufilter enable';
    expect(ruleIds(bad, 'cisco-nxos')).toContain('L2-001');
  });

  it('L2-001 (anti-FP): ignores negated bpdufilter enable', () => {
    const good = 'interface Ethernet1/5\n no spanning-tree bpdufilter enable';
    expect(ruleIds(good, 'cisco-nxos')).not.toContain('L2-001');
  });

  it('L2-002: flags disabled STP across Cisco/Huawei/Junos', () => {
    expect(ruleIds('no spanning-tree vlan 10', 'cisco-ios')).toContain('L2-002');
    expect(ruleIds('stp disable', 'huawei-vrp')).toContain('L2-002');
    expect(ruleIds('delete protocols rstp', 'juniper-junos')).toContain('L2-002');
  });

  it('L2-002 (anti-FP): ignores undo stp disable', () => {
    expect(ruleIds('undo stp disable', 'huawei-vrp')).not.toContain('L2-002');
  });

  it('L2-003: flags trunk allowed vlan overwrite without add', () => {
    expect(
      ruleIds('interface Ethernet1/1\n switchport trunk allowed vlan 10,20', 'cisco-nxos'),
    ).toContain('L2-003');
  });

  it('L2-003 (anti-FP): allows add/remove/except trunk vlan modifiers', () => {
    expect(
      ruleIds('interface Ethernet1/1\n switchport trunk allowed vlan add 10,20', 'cisco-nxos'),
    ).not.toContain('L2-003');
    expect(
      ruleIds('interface Ethernet1/1\n switchport trunk allowed vlan remove 20', 'cisco-nxos'),
    ).not.toContain('L2-003');
    expect(
      ruleIds('interface Ethernet1/1\n switchport trunk allowed vlan except 99', 'cisco-nxos'),
    ).not.toContain('L2-003');
  });

  it('L2-004: flags EVPN multi-homing missing explicit ESI', () => {
    const bad = ['evpn', ' interface Bundle-Ether10', '  ethernet-segment'].join('\n');
    expect(ruleIds(bad, 'cisco-ios-xr')).toContain('L2-004');
  });

  it('L2-004 (anti-FP): allows EVPN multi-homing with explicit ESI', () => {
    const good = [
      'evpn',
      ' interface Bundle-Ether10',
      '  ethernet-segment identifier type 0 01.02.03.04.05.06.07.08.09',
      '  esi 00:01:02:03:04:05:06:07:08:09',
    ].join('\n');
    expect(ruleIds(good, 'cisco-ios-xr')).not.toContain('L2-004');
  });
});

describe('SEC rules (SEC-001 .. SEC-006)', () => {
  it('SEC-001: flags permit ipv4 any any on IOS-XR CoPP ACL', () => {
    const badXr = ['ipv4 access-list ACL-COPP-ALLOW', ' 10 permit ipv4 any any'].join('\n');
    expect(ruleIds(badXr, 'auto')).toContain('SEC-001');
  });

  it('SEC-001 (anti-FP): skips pure drop-classifier ACL (conform-action drop)', () => {
    const goodDrop = [
      'ip access-list extended ACL-COPP-UNDESIRABLE',
      ' permit ip any any',
      '!',
      'class-map match-all CM-COPP-UNDESIRABLE',
      ' match access-group name ACL-COPP-UNDESIRABLE',
      '!',
      'policy-map PM-COPP',
      ' class CM-COPP-UNDESIRABLE',
      '  police 8000 conform-action drop exceed-action drop',
    ].join('\n');
    expect(ruleIds(goodDrop, 'cisco-ios')).not.toContain('SEC-001');
  });

  it('SEC-002: flags weak/default and unrestricted RW SNMP communities', () => {
    expect(ruleIds('snmp-server community public RO', 'cisco-ios')).toContain('SEC-002');
    expect(ruleIds('snmp-server community s3cr3t RW', 'cisco-ios')).toContain('SEC-002');
  });

  it('SEC-002 (anti-FP): ignores no/undo SNMP community removal', () => {
    expect(ruleIds('no snmp-server community public', 'cisco-ios')).not.toContain('SEC-002');
    expect(ruleIds('undo snmp-agent community public', 'huawei-vrp')).not.toContain('SEC-002');
  });

  it('SEC-003: flags telnet/HTTP management access', () => {
    expect(ruleIds('line vty 0 4\n transport input telnet', 'cisco-ios')).toContain('SEC-003');
    expect(ruleIds('ip http server', 'cisco-ios')).toContain('SEC-003');
  });

  it('SEC-003 (anti-FP): allows SSH and negated HTTP server', () => {
    expect(ruleIds('no ip http server', 'cisco-ios')).not.toContain('SEC-003');
    expect(
      ruleIds('line vty 0 4\n transport input ssh\n access-class MGMT in', 'cisco-ios'),
    ).not.toContain('SEC-003');
  });

  it('SEC-004: flags disabled uRPF and border BGP without RPKI', () => {
    expect(
      ruleIds('interface Gi0/1\n no ip verify unicast source reachable-via rx', 'cisco-ios'),
    ).toContain('SEC-004');
    const borderNoRpki = [
      'router bgp 65000',
      ' description TRANSIT-BORDER',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map IN in',
      ' neighbor 192.0.2.1 route-map OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 5000 80',
    ].join('\n');
    expect(ruleIds(borderNoRpki, 'cisco-ios')).toContain('SEC-004');
  });

  it('SEC-004 (anti-FP): allows border BGP with RPKI validation', () => {
    const borderWithRpki = [
      'router bgp 65000',
      ' description TRANSIT-BORDER',
      ' bgp bestpath prefix-validate allow-invalid',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map IN in',
      ' neighbor 192.0.2.1 route-map OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 5000 80',
    ].join('\n');
    expect(ruleIds(borderWithRpki, 'cisco-ios')).not.toContain('SEC-004');
  });

  it('SEC-005: flags VTY without access-class', () => {
    expect(ruleIds('line vty 0 4\n transport input ssh', 'cisco-ios')).toContain('SEC-005');
  });

  it('SEC-005 (anti-FP): allows VTY with access-class or transport input none', () => {
    expect(
      ruleIds('line vty 0 4\n transport input ssh\n access-class OOB-MGMT in', 'cisco-ios'),
    ).not.toContain('SEC-005');
    expect(ruleIds('line vty 0 4\n transport input none', 'cisco-ios')).not.toContain(
      'SEC-005',
    );
  });

  it('SEC-006: flags plaintext/type-7 secrets', () => {
    expect(ruleIds('username admin password 0 PlainText123', 'cisco-ios')).toContain('SEC-006');
    expect(ruleIds('username admin password PlainText123', 'cisco-ios')).toContain('SEC-006');
    expect(ruleIds('enable secret 0 WeakPass', 'cisco-ios')).toContain('SEC-006');
  });

  it('SEC-006 (anti-FP): allows strong secret 9 scrypt hash', () => {
    expect(
      ruleIds('username admin secret 9 $9$abcdefghijklmnop$hashvalue', 'cisco-ios'),
    ).not.toContain('SEC-006');
  });
});

describe('OPS rules (OPS-001 .. OPS-005)', () => {
  it('OPS-001: flags default route deletion across vendors', () => {
    expect(ruleIds('no ip route 0.0.0.0 0.0.0.0 10.0.0.1', 'cisco-ios')).toContain('OPS-001');
    expect(ruleIds('undo ip route-static 0.0.0.0 0.0.0.0 10.0.0.1', 'huawei-vrp')).toContain(
      'OPS-001',
    );
    expect(ruleIds('delete routing-options static route 0.0.0.0/0', 'juniper-junos')).toContain(
      'OPS-001',
    );
  });

  it('OPS-001 (anti-FP): allows adding default route', () => {
    expect(ruleIds('ip route 0.0.0.0 0.0.0.0 10.0.0.1', 'cisco-ios')).not.toContain('OPS-001');
  });

  it('OPS-002: flags destructive erase/reload commands', () => {
    expect(ruleIds('write erase', 'cisco-ios')).toContain('OPS-002');
    expect(ruleIds('delete flash:ios.bin', 'cisco-ios')).toContain('OPS-002');
    expect(ruleIds('reload', 'cisco-ios')).toContain('OPS-002');
  });

  it('OPS-002 (anti-FP): allows reload in <minutes> and reload cancel', () => {
    expect(ruleIds('reload in 10', 'cisco-ios')).not.toContain('OPS-002');
    expect(ruleIds('reload cancel', 'cisco-ios')).not.toContain('OPS-002');
  });

  it('OPS-003: flags shutdown on core/uplink/loopback interfaces', () => {
    expect(ruleIds('interface Loopback0\n shutdown', 'cisco-ios')).toContain('OPS-003');
    expect(
      ruleIds('interface GigabitEthernet0/1\n description UPLINK-TO-SPINE\n shutdown', 'cisco-ios'),
    ).toContain('OPS-003');
  });

  it('OPS-003 (anti-FP): allows no shutdown and unused access port shutdown', () => {
    expect(ruleIds('interface Loopback0\n no shutdown', 'cisco-ios')).not.toContain('OPS-003');
    expect(
      ruleIds('interface GigabitEthernet0/24\n description UNUSED-ACCESS\n shutdown', 'cisco-ios'),
    ).not.toContain('OPS-003');
  });

  it('OPS-004: warns on bare commit on IOS-XR and Junos', () => {
    const bareXr = evaluateWithBuiltinRules({ content: 'commit', vendor: 'cisco-ios-xr' });
    expect(bareXr.decision).toBe('WARN');
    expect(bareXr.violations.map((v) => v.ruleId)).toContain('OPS-004');

    const bareJunos = evaluateWithBuiltinRules({ content: 'commit', vendor: 'juniper-junos' });
    expect(bareJunos.violations.map((v) => v.ruleId)).toContain('OPS-004');
  });

  it('OPS-004 (anti-FP): allows commit confirmed', () => {
    expect(ruleIds('commit confirmed 5', 'cisco-ios-xr')).not.toContain('OPS-004');
    expect(ruleIds('commit confirmed 5', 'juniper-junos')).not.toContain('OPS-004');
  });

  it('OPS-005: flags debug all and unfiltered debug ip packet', () => {
    expect(ruleIds('debug all', 'cisco-ios')).toContain('OPS-005');
    expect(ruleIds('debug ip packet detail', 'cisco-ios')).toContain('OPS-005');
  });

  it('OPS-005 (anti-FP): allows ACL-filtered debug ip packet and undebug all', () => {
    expect(ruleIds('debug ip packet 101 detail', 'cisco-ios')).not.toContain('OPS-005');
    expect(ruleIds('undebug all', 'cisco-ios')).not.toContain('OPS-005');
  });
});
