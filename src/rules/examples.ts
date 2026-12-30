export interface RuleExamples {
  unsafeExample: string;
  safeExample: string;
}

/**
 * Actionable unsafe vs. safe configuration examples for all 20 built-in rules.
 * Used by MCP `explain_rule` and CLI `rules --explain <ruleId>`.
 */
export const RULE_EXAMPLES: Readonly<Record<string, RuleExamples>> = {
  'BGP-001': {
    unsafeExample: [
      'ip prefix-list PL-DEFAULT seq 10 deny 0.0.0.0/0',
      'ip prefix-list PL-DEFAULT seq 20 permit 0.0.0.0/0 le 32',
      'route-map IN-65100 deny 10',
      ' match ip address prefix-list PL-DEFAULT',
    ].join('\n'),
    safeExample: [
      'ip prefix-list PL-DEFAULT seq 10 deny 0.0.0.0/0',
      'ip prefix-list PL-DEFAULT seq 20 permit 0.0.0.0/0 le 32',
      'route-map IN-65100 permit 10',
      ' match ip address prefix-list PL-DEFAULT',
    ].join('\n'),
  },
  'BGP-002': {
    unsafeExample: [
      'router bgp 65000',
      ' no bgp enforce-first-as',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 allowas-in',
    ].join('\n'),
    safeExample: [
      'router bgp 65000',
      ' bgp enforce-first-as',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-IN in',
      ' neighbor 192.0.2.1 route-map RM-OUT out',
    ].join('\n'),
  },
  'BGP-003': {
    unsafeExample: [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
    ].join('\n'),
    safeExample: [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-EBGP-IN in',
      ' neighbor 192.0.2.1 route-map RM-EBGP-OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 5000 80',
    ].join('\n'),
  },
  'BGP-004': {
    unsafeExample: [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-IN in',
      ' neighbor 192.0.2.1 route-map RM-OUT out',
    ].join('\n'),
    safeExample: [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65100',
      ' neighbor 192.0.2.1 route-map RM-IN in',
      ' neighbor 192.0.2.1 route-map RM-OUT out',
      ' neighbor 192.0.2.1 maximum-prefix 5000 80',
    ].join('\n'),
  },
  'BGP-005': {
    unsafeExample: 'clear ip bgp *',
    safeExample: 'clear ip bgp * soft in',
  },
  'L2-001': {
    unsafeExample: [
      'interface Ethernet1/5',
      ' switchport mode access',
      ' spanning-tree bpdufilter enable',
    ].join('\n'),
    safeExample: [
      'interface Ethernet1/5',
      ' switchport mode access',
      ' spanning-tree bpduguard enable',
    ].join('\n'),
  },
  'L2-002': {
    unsafeExample: 'no spanning-tree vlan 10',
    safeExample: 'spanning-tree mode rapid-pvst',
  },
  'L2-003': {
    unsafeExample: [
      'interface Ethernet1/1',
      ' switchport trunk allowed vlan 40',
    ].join('\n'),
    safeExample: [
      'interface Ethernet1/1',
      ' switchport trunk allowed vlan add 40',
    ].join('\n'),
  },
  'L2-004': {
    unsafeExample: [
      'evpn',
      ' interface Bundle-Ether10',
      '  ethernet-segment',
    ].join('\n'),
    safeExample: [
      'evpn',
      ' interface Bundle-Ether10',
      '  ethernet-segment identifier type 0 01.02.03.04.05.06.07.08.09',
      '  esi 00:01:02:03:04:05:06:07:08:09',
    ].join('\n'),
  },
  'SEC-001': {
    unsafeExample: [
      'ip access-list extended ACL-COPP-MGMT',
      ' permit ip any any',
      'policy-map PM-COPP',
      ' class CM-COPP-MGMT',
      '  police 100000 conform-action transmit exceed-action drop',
    ].join('\n'),
    safeExample: [
      'ip access-list extended ACL-COPP-UNDESIRABLE',
      ' permit ip any any',
      'class-map match-all CM-COPP-UNDESIRABLE',
      ' match access-group name ACL-COPP-UNDESIRABLE',
      'policy-map PM-COPP',
      ' class CM-COPP-UNDESIRABLE',
      '  police 8000 conform-action drop exceed-action drop',
    ].join('\n'),
  },
  'SEC-002': {
    unsafeExample: 'snmp-server community public RO',
    safeExample: 'no snmp-server community public',
  },
  'SEC-003': {
    unsafeExample: [
      'line vty 0 4',
      ' transport input telnet',
    ].join('\n'),
    safeExample: [
      'line vty 0 4',
      ' transport input ssh',
      ' access-class OOB-MGMT in',
    ].join('\n'),
  },
  'SEC-004': {
    unsafeExample: [
      'interface GigabitEthernet0/1',
      ' no ip verify unicast source reachable-via rx',
    ].join('\n'),
    safeExample: [
      'interface GigabitEthernet0/1',
      ' ip verify unicast source reachable-via rx',
    ].join('\n'),
  },
  'SEC-005': {
    unsafeExample: [
      'line vty 0 4',
      ' transport input ssh',
    ].join('\n'),
    safeExample: [
      'line vty 0 4',
      ' transport input ssh',
      ' access-class OOB-MGMT in',
    ].join('\n'),
  },
  'SEC-006': {
    unsafeExample: 'username admin password 0 SuperSecret123',
    safeExample: 'username admin secret 9 $9$abcdefghijklmnop$hashvalue',
  },
  'OPS-001': {
    unsafeExample: 'no ip route 0.0.0.0 0.0.0.0 192.0.2.1',
    safeExample: 'ip route 0.0.0.0 0.0.0.0 192.0.2.254',
  },
  'OPS-002': {
    unsafeExample: 'reload',
    safeExample: 'reload in 10',
  },
  'OPS-003': {
    unsafeExample: [
      'interface Loopback0',
      ' shutdown',
    ].join('\n'),
    safeExample: [
      'interface Loopback0',
      ' no shutdown',
    ].join('\n'),
  },
  'OPS-004': {
    unsafeExample: 'commit',
    safeExample: 'commit confirmed 5',
  },
  'OPS-005': {
    unsafeExample: 'debug all',
    safeExample: 'debug ip packet 101 detail',
  },
};
