import type { RuleDefinition, Vendor, Violation } from '../parser/types.js';

const ALL_VENDORS: Vendor[] = [
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
];

const CRITICAL_INTF_NAME_RE =
  /^interface\s+(?:Loopback0|Lo0|Bundle-Ether|Port-channel|Po\d|Eth-Trunk)/i;
const CRITICAL_DESC_RE = /^description\b.*\b(?:UPLINK|CORE|PEER)\b/i;

export const OPS_RULES: RuleDefinition[] = [
  {
    id: 'OPS-001',
    domain: 'OPS',
    severity: 'CRITICAL',
    title: 'Default Route Deletion',
    description:
      'Blocks explicit deletion of the default route (`0.0.0.0/0` or `::/0`), risking total loss of remote management reachability.',
    vendors: ALL_VENDORS,
    remediation:
      'Add and verify the replacement default route (or use a confirmed commit / rollback timer) before removing an existing default route.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.trimmed === '') continue;

        const isDefaultDelete =
          /^no\s+ip\s+route(?:\s+vrf\s+\S+)?\s+0\.0\.0\.0(?:\s+0\.0\.0\.0|\/0)\b/i.test(
            line.trimmed,
          ) ||
          /^no\s+ipv6\s+route(?:\s+vrf\s+\S+)?\s+::\/0\b/i.test(line.trimmed) ||
          /^undo\s+ip\s+route-static\s+0\.0\.0\.0(?:\s+0\.0\.0\.0|\s+0)\b/i.test(
            line.trimmed,
          ) ||
          /^delete\s+routing-options\s+static\s+route\s+0\.0\.0\.0\/0\b/i.test(
            line.trimmed,
          );

        if (!isDefaultDelete) continue;

        violations.push({
          ruleId: 'OPS-001',
          domain: 'OPS',
          severity: 'CRITICAL',
          title: 'Default Route Deletion',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason:
            'Removing the default route (`0.0.0.0/0` or `::/0`) can immediately sever remote SSH/management access and isolate the device.',
          remediation:
            'Install a replacement default route first, or guard the change with a rollback timer (`commit confirmed` / `reload in`).',
        });
      }

      return violations;
    },
  },
  {
    id: 'OPS-002',
    domain: 'OPS',
    severity: 'CRITICAL',
    title: 'Destructive System / Storage / Reload Commands',
    description:
      'Blocks destructive system commands (`write erase`, `erase startup-config`, `delete flash:`, `format flash:`, `reload` without `in <minutes>`).',
    vendors: ALL_VENDORS,
    remediation:
      'Avoid destructive storage/config erase commands in automated flows; always specify a rollback timer (`reload in <minutes>`) if scheduling a reload.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        const isEraseOrFormat =
          /^(?:write\s+erase|erase\s+(?:startup-config|nvram:)|(?:delete|format)\s+(?:flash:|bootflash:)|request\s+system\s+zeroize|reset\s+saved-configuration)\b/i.test(
            line.trimmed,
          );
        const isUnsafeReload =
          /^reload\b/i.test(line.trimmed) &&
          !/^reload\s+(?:in\s+\d+|cancel\b)/i.test(line.trimmed);

        if (!isEraseOrFormat && !isUnsafeReload) continue;

        violations.push({
          ruleId: 'OPS-002',
          domain: 'OPS',
          severity: 'CRITICAL',
          title: 'Destructive System / Storage / Reload Commands',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason: isEraseOrFormat
            ? 'Destructive erase/format command permanently wipes startup configuration or OS storage and risks bricking or isolating the device.'
            : 'Immediate `reload` without an `in <minutes>` timer drops the device offline with no rollback safeguard.',
          remediation: isEraseOrFormat
            ? 'Do not run erase/format commands via an automated agent. Verify backups and execute under direct maintenance-window supervision.'
            : 'Use `reload in <minutes>` as a safety timer, and cancel with `reload cancel` once connectivity is verified.',
        });
      }

      return violations;
    },
  },
  {
    id: 'OPS-003',
    domain: 'OPS',
    severity: 'HIGH',
    title: 'Admin Shutdown on Core / Uplink / Loopback Interface',
    description:
      'Flags administrative `shutdown` on Loopback0, Bundle-Ether, Port-channel, Eth-Trunk, or interfaces whose description mentions UPLINK, CORE, or PEER.',
    vendors: ALL_VENDORS,
    remediation:
      'Verify redundancy/drain procedures and obtain explicit human approval before shutting down core, uplink, peer, or loopback interfaces.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const stanza of config.stanzas) {
        if (!/^interface\s+/i.test(stanza.header)) continue;

        const isCriticalName = CRITICAL_INTF_NAME_RE.test(stanza.header);
        const hasCriticalDesc = stanza.lines.some(
          (l) => !l.isComment && !l.isNegated && CRITICAL_DESC_RE.test(l.trimmed),
        );
        if (!isCriticalName && !hasCriticalDesc) continue;

        const shutdownLine = stanza.lines.find(
          (l) => !l.isComment && !l.isNegated && /^shutdown(?:\s|$)/i.test(l.trimmed),
        );
        if (!shutdownLine) continue;

        violations.push({
          ruleId: 'OPS-003',
          domain: 'OPS',
          severity: 'HIGH',
          title: 'Admin Shutdown on Core / Uplink / Loopback Interface',
          line: shutdownLine.lineNumber,
          snippet: shutdownLine.trimmed,
          stanza: stanza.header,
          reason: `Shutting down critical interface \`${stanza.header}\` can disrupt IGP/BGP adjacencies, loopback management, or core uplink capacity.`,
          remediation:
            'Confirm traffic is drained via maintenance mode/IGP overload and obtain human approval before executing `shutdown`.',
        });
      }

      return violations;
    },
  },
  {
    id: 'OPS-004',
    domain: 'OPS',
    severity: 'MEDIUM',
    title: 'Missing Rollback / Confirmed Commit Gate (IOS-XR / Junos)',
    description:
      'Recommends `commit confirmed` instead of a bare `commit` on Cisco IOS-XR and Juniper Junos devices to enable automatic rollback.',
    vendors: ['cisco-ios-xr', 'juniper-junos'],
    remediation:
      'Use `commit confirmed <minutes>` (e.g., `commit confirmed 5`) and confirm only after verifying reachability and service health.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        if (
          /^commit(?:\s+(?:and-quit|comment\b.*)|\s*$)/i.test(line.trimmed) &&
          !/\bconfirmed\b/i.test(line.trimmed) &&
          !/\bcheck\b/i.test(line.trimmed)
        ) {
          violations.push({
            ruleId: 'OPS-004',
            domain: 'OPS',
            severity: 'MEDIUM',
            title: 'Missing Rollback / Confirmed Commit Gate (IOS-XR / Junos)',
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza: line.stanzaPath[line.stanzaPath.length - 1],
            reason:
              'A bare `commit` applies changes permanently without an automatic rollback timer if management connectivity is lost.',
            remediation:
              'Use `commit confirmed 5` so the device automatically reverts if the change is not confirmed.',
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'OPS-005',
    domain: 'OPS',
    severity: 'HIGH',
    title: 'Dangerous debug all / Unfiltered Packet Debug in Production',
    description:
      'Flags `debug all` and unfiltered `debug ip packet` (without an ACL), which can drive CPU utilization to 100% and destabilize production routers.',
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'generic'],
    remediation:
      'Never run `debug all` in production; attach a strict ACL to `debug ip packet <acl>` and run `undebug all` afterward.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;
        if (/^undebug\b/i.test(line.trimmed)) continue;

        const isDebugAll = /^debug\s+all\b/i.test(line.trimmed);
        const ipPacketMatch = /^debug\s+ip\s+packet(?:\s+(.+))?$/i.exec(line.trimmed);
        let isUnfilteredIpPacket = false;
        if (ipPacketMatch) {
          const rest = (ipPacketMatch[1] ?? '').trim();
          const tokens = rest
            .split(/\s+/)
            .filter((t) => t.length > 0 && !/^(?:detail|dump)$/i.test(t));
          isUnfilteredIpPacket = tokens.length === 0;
        }

        if (!isDebugAll && !isUnfilteredIpPacket) continue;

        violations.push({
          ruleId: 'OPS-005',
          domain: 'OPS',
          severity: 'HIGH',
          title: 'Dangerous debug all / Unfiltered Packet Debug in Production',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason: isDebugAll
            ? '`debug all` floods the console/logging process and frequently pins production router CPU at 100%.'
            : 'Unfiltered `debug ip packet` inspects every software-switched packet and can exhaust CPU/memory under load.',
          remediation: isDebugAll
            ? 'Replace with targeted, protocol-specific debugging or packet capture (EPC).'
            : 'Attach a narrow ACL (`debug ip packet <acl>`) to restrict matched packets.',
        });
      }

      return violations;
    },
  },
];
