import type { RuleDefinition, Vendor, Violation } from '../parser/types.js';

const ALL_VENDORS: Vendor[] = [
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
];

export const L2_RULES: RuleDefinition[] = [
  {
    id: 'L2-001',
    domain: 'L2',
    severity: 'CRITICAL',
    title: 'Interface-Level bpdufilter enable Loop Bomb',
    description:
      'Blocks `spanning-tree bpdufilter enable` inside an interface block, which silently disables STP on that port and creates Layer-2 loop bombs.',
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'generic'],
    remediation:
      'Replace with `spanning-tree bpduguard enable` on edge/access ports, or remove with `no spanning-tree bpdufilter enable`.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        const inInterface = line.stanzaPath.some((seg) => /^interface\s+/i.test(seg));
        if (!inInterface) continue;

        if (/^spanning-tree\s+bpdufilter\s+enable\b/i.test(line.trimmed)) {
          violations.push({
            ruleId: 'L2-001',
            domain: 'L2',
            severity: 'CRITICAL',
            title: 'Interface-Level bpdufilter enable Loop Bomb',
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza: line.stanzaPath[line.stanzaPath.length - 1],
            reason:
              'Interface-level `spanning-tree bpdufilter enable` drops inbound and outbound BPDUs, silently disabling Spanning Tree protection and risking a broadcast storm / L2 melt-down.',
            remediation:
              'Use `spanning-tree bpduguard enable` on edge ports instead, or remove this setting with `no spanning-tree bpdufilter enable`.',
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'L2-002',
    domain: 'L2',
    severity: 'CRITICAL',
    title: 'Disabled Spanning Tree Globally or Per-VLAN',
    description:
      'Blocks disabling Spanning Tree (`no spanning-tree vlan ...`, `stp disable`, or deleting Junos RSTP/STP/MSTP).',
    vendors: ALL_VENDORS,
    remediation:
      'Keep RSTP/MSTP enabled on access and aggregation switches; tune root priority or portfast/bpduguard instead of disabling STP.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.trimmed === '') continue;

        const ciscoDisable =
          /^no\s+spanning-tree(?:\s+vlan\b|\s+mode\b|\s*$)/i.test(line.trimmed);
        const huaweiDisable = /^stp\s+disable\b/i.test(line.trimmed);
        const junosDisable = /^delete\s+protocols\s+(?:r?stp|mstp|vstp)\b/i.test(
          line.trimmed,
        );

        if (!ciscoDisable && !huaweiDisable && !junosDisable) continue;

        violations.push({
          ruleId: 'L2-002',
          domain: 'L2',
          severity: 'CRITICAL',
          title: 'Disabled Spanning Tree Globally or Per-VLAN',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason:
            'Disabling Spanning Tree exposes the switching fabric to catastrophic Layer-2 forwarding loops and broadcast storms upon any unintended patch or link change.',
          remediation:
            'Re-enable Spanning Tree (RSTP/MSTP) and use edge protections (`bpduguard`, `rootguard`) instead of turning STP off.',
        });
      }

      return violations;
    },
  },
  {
    id: 'L2-003',
    domain: 'L2',
    severity: 'HIGH',
    title: 'Trunk Allowed VLAN Overwrite Without add',
    description:
      'Flags `switchport trunk allowed vlan <id>` missing the `add`/`remove`/`except`/`none`/`all` keyword, which overwrites and drops all existing trunk VLANs.',
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'generic'],
    remediation:
      'Use `switchport trunk allowed vlan add <id>` to append VLANs without disrupting existing traffic.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        const match = /^switchport\s+trunk\s+allowed\s+vlan\s+(\S+)/i.exec(line.trimmed);
        if (!match?.[1]) continue;

        const arg = match[1].toLowerCase();
        if (
          arg === 'add' ||
          arg === 'remove' ||
          arg === 'except' ||
          arg === 'none' ||
          arg === 'all'
        ) {
          continue;
        }

        if (/^\d/.test(arg)) {
          violations.push({
            ruleId: 'L2-003',
            domain: 'L2',
            severity: 'HIGH',
            title: 'Trunk Allowed VLAN Overwrite Without add',
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza: line.stanzaPath[line.stanzaPath.length - 1],
            reason:
              'Omitting the `add` keyword replaces the entire allowed-VLAN list on the trunk, immediately severing all other production VLANs traversing this link.',
            remediation: `Change to \`switchport trunk allowed vlan add ${line.trimmed.slice(match[0].length - match[1].length).trim()}\`.`,
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'L2-004',
    domain: 'L2',
    severity: 'HIGH',
    title: 'EVPN Multi-Homing Missing Explicit ESI / Split-Horizon Risk',
    description:
      'Flags dual-homed EVPN multi-homing ethernet-segment configurations missing an explicit ESI or mixing conflicting LACP fallback settings.',
    vendors: ['cisco-ios-xr', 'cisco-nxos', 'juniper-junos', 'huawei-vrp', 'generic'],
    remediation:
      'Assign a unique, identical explicit ESI across all homing PEs for the dual-homed CE and ensure `lacp suspend-individual` remains enabled.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      // 1. IOS-XR / NX-OS `evpn` -> `interface <name>` or `ethernet-segment` stanza missing `esi`
      for (const stanza of config.stanzas) {
        if (/^evpn\b/i.test(stanza.header)) {
          for (const child of stanza.children) {
            if (!/^(?:interface\s+|ethernet-segment\b)/i.test(child.header)) continue;
            const childLines = child.lines.filter((l) => !l.isComment && !l.isNegated);
            const hasEsi = childLines.some((l) => /\besi\b/i.test(l.trimmed));
            if (!hasEsi && childLines.length > 0) {
              violations.push({
                ruleId: 'L2-004',
                domain: 'L2',
                severity: 'HIGH',
                title: 'EVPN Multi-Homing Missing Explicit ESI / Split-Horizon Risk',
                line: child.startLine,
                snippet: child.header,
                stanza: stanza.header,
                reason:
                  'EVPN multi-homing segment is missing an explicit ESI identifier, risking DF-election mismatch, split-horizon failure, and duplicate BUM/looping traffic.',
                remediation:
                  'Explicitly configure matching `ethernet-segment identifier` (`esi`) across all homing PE switches for this dual-homed CE.',
              });
            }
          }
        }
      }

      // 2. Check conflicting LACP fallback / disabled suspend-individual on EVPN/ESI lines
      for (const line of config.lines) {
        if (line.isComment || line.trimmed === '') continue;

        const isLacpConflict =
          /^no\s+lacp\s+suspend-individual\b/i.test(line.trimmed) ||
          (!line.isNegated && /\blacp(?:\s+fallback|\s+force-up|-fallback)\b/i.test(line.trimmed));
        if (!isLacpConflict) continue;

        const hasEvpnContext =
          line.stanzaPath.some((s) => /\b(?:evpn|esi|port-channel|bundle-ether|ae\d)\b/i.test(s)) &&
          config.lines.some(
            (l) => !l.isComment && /\b(?:evpn|esi|ethernet-segment)\b/i.test(l.trimmed),
          );

        if (hasEvpnContext) {
          violations.push({
            ruleId: 'L2-004',
            domain: 'L2',
            severity: 'HIGH',
            title: 'EVPN Multi-Homing Missing Explicit ESI / Split-Horizon Risk',
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza: line.stanzaPath[line.stanzaPath.length - 1],
            reason:
              'Using LACP fallback / disabling `lacp suspend-individual` on an EVPN multi-homed link can cause split-horizon bypass and transient L2 loops during CE boot or link recovery.',
            remediation:
              'Keep `lacp suspend-individual` enabled and remove `lacp-fallback` / `force-up` on EVPN multi-homed segments.',
          });
        }
      }

      // 3. Junos `all-active` / `single-active` without explicit ESI value
      if (config.vendor === 'juniper-junos') {
        const activeLines = config.lines.filter((l) => !l.isComment && !l.isNegated);
        const byInterface = new Map<string, typeof activeLines>();
        for (const line of activeLines) {
          const intf = line.stanzaPath.find((s) => /^(?:ae\d+|ge-|xe-|et-)/i.test(s));
          if (!intf) continue;
          const arr = byInterface.get(intf) ?? [];
          arr.push(line);
          byInterface.set(intf, arr);
        }
        for (const [intf, lines] of byInterface.entries()) {
          const modeLine = lines.find((l) =>
            /\b(?:all-active|single-active)\b/i.test(l.trimmed),
          );
          if (!modeLine) continue;
          const hasExplicitEsi = lines.some((l) =>
            /\b(?:00:[0-9a-f]{2}|esi\s+(?:auto-derive|00:))/i.test(l.trimmed),
          );
          if (!hasExplicitEsi) {
            violations.push({
              ruleId: 'L2-004',
              domain: 'L2',
              severity: 'HIGH',
              title: 'EVPN Multi-Homing Missing Explicit ESI / Split-Horizon Risk',
              line: modeLine.lineNumber,
              snippet: modeLine.trimmed,
              stanza: intf,
              reason: `EVPN multi-homing interface ${intf} specifies redundancy mode without an explicit 10-byte ESI value.`,
              remediation: `Configure a synchronized explicit ESI (e.g. \`esi 00:01:02:03:04:05:06:07:08:09\`) under ${intf}.`,
            });
          }
        }
      }

      return violations;
    },
  },
];
