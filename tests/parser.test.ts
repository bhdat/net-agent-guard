import { describe, expect, it } from 'vitest';
import {
  detectInputMode,
  detectVendor,
  extractCliBlocks,
  joinExtractedBlocks,
} from '../src/parser/extractor.js';
import {
  detectNegation,
  isAclUsedAsDropClassifier,
  isCommentLine,
  parseConfig,
  stripNegation,
} from '../src/parser/stanza.js';

describe('extractor: detectInputMode & extractCliBlocks', () => {
  it('auto-detects raw-cli when no fenced code block is present', () => {
    const raw = `router bgp 65000\n neighbor 192.0.2.1 remote-as 65001\n`;
    expect(detectInputMode(raw, 'auto')).toBe('raw-cli');
    expect(detectInputMode('Use `spanning-tree bpdufilter enable` never!', 'auto')).toBe(
      'raw-cli',
    );
  });

  it('auto-detects markdown when at least one fenced code block exists', () => {
    const md = [
      'Avoid `no bgp enforce-first-as` in production.',
      '',
      '```cisco',
      'router bgp 65000',
      '```',
    ].join('\n');
    expect(detectInputMode(md, 'auto')).toBe('markdown');
  });

  it('ignores prose, inline code, tables, and non-CLI fenced blocks while keeping 1-based original line numbers', () => {
    const md = [
      'Line 1: Warning! Do NOT run `no ip route 0.0.0.0 0.0.0.0 10.0.0.1`', // 1
      '', // 2
      '| Anti-pattern | Reason |', // 3
      '| --- | --- |', // 4
      '| `spanning-tree bpdufilter enable` | Loop bomb |', // 5
      '', // 6
      '```json', // 7
      '{ "cmd": "permit ip any any" }', // 8
      '```', // 9
      '', // 10
      '```python', // 11
      'print("debug all")', // 12
      '```', // 13
      '', // 14
      '```yaml', // 15
      'version: 1', // 16
      '```', // 17
      '', // 18
      '```cisco', // 19
      'interface Ethernet1/1', // 20
      ' description UPLINK-CORE', // 21
      '```', // 22
      '', // 23
      '```', // 24
      'show bgp summary', // 25
      '```', // 26
    ].join('\n');

    const { inputMode, blocks } = extractCliBlocks(md, 'auto');
    expect(inputMode).toBe('markdown');
    expect(blocks).toHaveLength(2);

    expect(blocks[0]?.language).toBe('cisco');
    expect(blocks[0]?.lines).toEqual([
      { lineNumber: 20, raw: 'interface Ethernet1/1' },
      { lineNumber: 21, raw: ' description UPLINK-CORE' },
    ]);

    expect(blocks[1]?.language).toBe('');
    expect(blocks[1]?.lines).toEqual([{ lineNumber: 25, raw: 'show bgp summary' }]);

    const joined = joinExtractedBlocks(blocks);
    expect(joined).not.toContain('bpdufilter');
    expect(joined).not.toContain('permit ip any any');
    expect(joined).not.toContain('debug all');
  });

  it('respects explicit raw-cli mode even when markdown fences are present', () => {
    const text = '```cisco\nshow version\n```';
    const { inputMode, blocks } = extractCliBlocks(text, 'raw-cli');
    expect(inputMode).toBe('raw-cli');
    expect(blocks).toHaveLength(1);
    expect(blocks[0]?.lines).toHaveLength(3);
    expect(blocks[0]?.lines[1]).toEqual({ lineNumber: 2, raw: 'show version' });
  });
});

describe('extractor: detectVendor (6-step priority)', () => {
  it('detects juniper-junos from set commands and brace hierarchy', () => {
    expect(detectVendor('set protocols bgp group EBGP neighbor 192.0.2.1 peer-as 65001')).toBe(
      'juniper-junos',
    );
    expect(detectVendor('protocols {\n  bgp {\n    group EBGP {\n    }\n  }\n}')).toBe(
      'juniper-junos',
    );
    expect(detectVendor('delete protocols bgp group OLD')).toBe('juniper-junos');
  });

  it('detects huawei-vrp', () => {
    expect(detectVendor('sysname CORE-SW-01\nundo snmp-agent community public')).toBe(
      'huawei-vrp',
    );
    expect(detectVendor('display ip routing-table')).toBe('huawei-vrp');
    expect(detectVendor('interface GigabitEthernet0/0/1\n stp disable')).toBe('huawei-vrp');
  });

  it('detects cisco-ios-xr', () => {
    expect(detectVendor('route-policy IN-65100\n pass\nend-policy')).toBe('cisco-ios-xr');
    expect(detectVendor('interface Bundle-Ether10\n ipv4 address 10.0.0.1 255.255.255.252')).toBe(
      'cisco-ios-xr',
    );
    expect(
      detectVendor('router bgp 65000\n address-family ipv4 unicast\ncommit'),
    ).toBe('cisco-ios-xr');
  });

  it('detects cisco-nxos', () => {
    expect(detectVendor('feature bgp\nfeature nv overlay\nnv overlay evpn')).toBe('cisco-nxos');
    expect(detectVendor('interface Ethernet1/1\n switchport mode trunk')).toBe('cisco-nxos');
    expect(detectVendor('vpc domain 10\n peer-keepalive destination 10.0.0.2')).toBe('cisco-nxos');
  });

  it('detects cisco-ios', () => {
    expect(detectVendor('router bgp 65000\n neighbor 192.0.2.1 remote-as 65001')).toBe('cisco-ios');
    expect(detectVendor('line vty 0 4\n transport input ssh')).toBe('cisco-ios');
    expect(detectVendor('ip access-list extended ACL-TEST\n permit ip any any')).toBe('cisco-ios');
  });

  it('falls back to generic when no vendor signature matches', () => {
    expect(detectVendor('hostname lab-node-01\nping 192.0.2.1')).toBe('generic');
  });

  it('honors explicit requested vendor override', () => {
    expect(detectVendor('show version', 'huawei-vrp')).toBe('huawei-vrp');
  });
});

describe('stanza: negation & comments', () => {
  it('detects vendor-specific negation prefixes', () => {
    expect(detectNegation('no spanning-tree bpdufilter enable', 'cisco-ios')).toEqual({
      isNegated: true,
      negationPrefix: 'no',
    });
    expect(detectNegation('NO snmp-server community public', 'cisco-nxos')).toEqual({
      isNegated: true,
      negationPrefix: 'no',
    });
    expect(detectNegation('undo snmp-agent community public', 'huawei-vrp')).toEqual({
      isNegated: true,
      negationPrefix: 'undo',
    });
    expect(detectNegation('no something', 'huawei-vrp')).toEqual({
      isNegated: false,
    });
    expect(detectNegation('delete protocols bgp group EBGP', 'juniper-junos')).toEqual({
      isNegated: true,
      negationPrefix: 'delete',
    });
    expect(detectNegation('deactivate interfaces ge-0/0/1', 'juniper-junos')).toEqual({
      isNegated: true,
      negationPrefix: 'deactivate',
    });
    expect(stripNegation('undo stp disable', 'huawei-vrp')).toBe('stp disable');
  });

  it('identifies comment lines across vendors', () => {
    expect(isCommentLine('!')).toBe(true);
    expect(isCommentLine('# section')).toBe(true);
    expect(isCommentLine('// inline')).toBe(true);
    expect(isCommentLine('/* block comment */')).toBe(true);
    expect(isCommentLine('interface GigabitEthernet0/1')).toBe(false);
  });
});

describe('stanza: hierarchy & CoPP cross-reference context', () => {
  it('builds indented stanzaPath for Cisco configs', () => {
    const cfg = [
      'router bgp 65000',
      ' address-family ipv4 unicast',
      '  neighbor 192.0.2.1 activate',
      ' exit-address-family',
      '!',
      'interface Ethernet1/3-24',
      ' spanning-tree bpdufilter enable',
    ].join('\n');

    const parsed = parseConfig(cfg, { vendor: 'cisco-nxos' });
    const activateLine = parsed.lines.find((l) => l.trimmed === 'neighbor 192.0.2.1 activate');
    expect(activateLine?.stanzaPath).toEqual([
      'router bgp 65000',
      'address-family ipv4 unicast',
    ]);

    const bpduLine = parsed.lines.find((l) => l.trimmed === 'spanning-tree bpdufilter enable');
    expect(bpduLine?.stanzaPath).toEqual(['interface Ethernet1/3-24']);
    expect(parsed.stanzas.map((s) => s.header)).toEqual([
      'router bgp 65000',
      'interface Ethernet1/3-24',
    ]);
  });

  it('builds brace-based and flat set stanzaPaths for Juniper Junos', () => {
    const braceCfg = [
      'protocols {',
      '  bgp {',
      '    group EBGP {',
      '      neighbor 192.0.2.1;',
      '    }',
      '  }',
      '}',
    ].join('\n');

    const braceParsed = parseConfig(braceCfg, { vendor: 'auto' });
    expect(braceParsed.vendor).toBe('juniper-junos');
    const neighLine = braceParsed.lines.find((l) => l.trimmed === 'neighbor 192.0.2.1;');
    expect(neighLine?.stanzaPath).toEqual(['protocols', 'bgp', 'group EBGP']);

    const setCfg = [
      'set protocols bgp group EBGP neighbor 192.0.2.1 peer-as 65001',
      'delete protocols bgp group OLD-PEER',
    ].join('\n');

    const setParsed = parseConfig(setCfg, { vendor: 'auto' });
    expect(setParsed.lines[0]?.stanzaPath).toEqual([
      'protocols',
      'bgp',
      'group EBGP',
      'neighbor 192.0.2.1',
    ]);
    expect(setParsed.lines[1]?.isNegated).toBe(true);
    expect(setParsed.lines[1]?.negationPrefix).toBe('delete');
    expect(setParsed.lines[1]?.stanzaPath).toEqual(['protocols', 'bgp', 'group OLD-PEER']);
  });

  it('links policy-map -> class-map -> ACL for CoPP drop-classifier anti-FP detection', () => {
    const coppCfg = [
      'ip access-list extended ACL-COPP-UNDESIRABLE',
      ' permit ip any any',
      '!',
      'ip access-list extended ACL-COPP-PERMIT-ALL',
      ' permit ip any any',
      '!',
      'class-map match-all CM-COPP-UNDESIRABLE',
      ' match access-group name ACL-COPP-UNDESIRABLE',
      '!',
      'class-map match-all CM-COPP-RATELIMIT',
      ' match access-group name ACL-COPP-PERMIT-ALL',
      '!',
      'policy-map PM-COPP',
      ' class CM-COPP-UNDESIRABLE',
      '  police 8000 conform-action drop exceed-action drop',
      ' class CM-COPP-RATELIMIT',
      '  police 8000 conform-action transmit exceed-action drop',
    ].join('\n');

    const parsed = parseConfig(coppCfg, { vendor: 'cisco-ios' });
    expect(isAclUsedAsDropClassifier(parsed, 'ACL-COPP-UNDESIRABLE')).toBe(true);
    // conform-action transmit permits packets up to CIR, so NOT a pure drop classifier.
    expect(isAclUsedAsDropClassifier(parsed, 'ACL-COPP-PERMIT-ALL')).toBe(false);
    expect(parsed.context.accessLists.has('acl-copp-undesirable')).toBe(true);
    expect(parsed.context.classMaps.get('cm-copp-undesirable')?.matchAcls).toEqual([
      'ACL-COPP-UNDESIRABLE',
    ]);
  });

  it('extracts ACL name from IOS-XR match access-group ipv4 / ipv6 syntax', () => {
    const xrCfg = [
      'ipv4 access-list ACL-SYN-ICMP-FLOOD',
      ' 10 permit ip any any',
      '!',
      'class-map match-any CM-FLOOD',
      ' match access-group ipv4 ACL-SYN-ICMP-FLOOD',
      '!',
      'class-map match-any CM-FLOOD-V6',
      ' match access-group ipv6 ACL-V6-FLOOD',
    ].join('\n');

    const parsed = parseConfig(xrCfg, { vendor: 'cisco-ios-xr' });
    expect(parsed.context.classMaps.get('cm-flood')?.matchAcls).toEqual([
      'ACL-SYN-ICMP-FLOOD',
    ]);
    expect(parsed.context.classMaps.get('cm-flood-v6')?.matchAcls).toEqual([
      'ACL-V6-FLOOD',
    ]);
  });

  it('keeps original line numbers when parsing Markdown input', () => {
    const md = [
      'Intro explanation line 1',
      'More prose line 2',
      '```cisco',
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65001',
      '```',
    ].join('\n');

    const parsed = parseConfig(md);
    expect(parsed.inputMode).toBe('markdown');
    expect(parsed.vendor).toBe('cisco-ios');
    expect(parsed.lines[0]?.lineNumber).toBe(4);
    expect(parsed.lines[1]?.lineNumber).toBe(5);
    expect(parsed.lines[1]?.stanzaPath).toEqual(['router bgp 65000']);
  });
});
