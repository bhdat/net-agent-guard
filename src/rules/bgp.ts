import type {
  ParsedLine,
  RuleDefinition,
  StanzaBlock,
  Vendor,
  Violation,
} from '../parser/types.js';

const ALL_VENDORS: Vendor[] = [
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
];

function collectStanzaLines(stanza: StanzaBlock): ParsedLine[] {
  const result: ParsedLine[] = [...stanza.lines];
  for (const child of stanza.children) {
    result.push(...collectStanzaLines(child));
  }
  return result;
}

function getBgpStanzas(stanzas: StanzaBlock[]): StanzaBlock[] {
  return stanzas.filter((s) => /^(?:router\s+bgp\s+\d+|bgp\s+\d+)/i.test(s.header));
}

interface EbgpNeighborInfo {
  ip: string;
  peerAs: number;
  line: ParsedLine;
  stanzaHeader: string;
  peerGroup?: string;
}

function analyzeBgpStanza(stanza: StanzaBlock): {
  localAs: number | null;
  ebgpNeighbors: EbgpNeighborInfo[];
  hasInboundPolicy: (ip: string, peerGroup?: string) => boolean;
  hasOutboundPolicy: (ip: string, peerGroup?: string) => boolean;
  hasMaxPrefix: (ip: string, peerGroup?: string) => boolean;
} {
  const headerMatch = /^(?:router\s+bgp|bgp)\s+(\d+)/i.exec(stanza.header);
  const localAs = headerMatch?.[1] ? Number.parseInt(headerMatch[1], 10) : null;

  const allLines = collectStanzaLines(stanza).filter((l) => !l.isComment && !l.isNegated);
  const peerGroupMap = new Map<string, string>();
  const inboundSet = new Set<string>();
  const outboundSet = new Set<string>();
  const maxPrefixSet = new Set<string>();
  const ebgpNeighbors: EbgpNeighborInfo[] = [];

  // Map neighbor-level child stanzas (IOS-XR style: `neighbor <ip>` block)
  const neighborStanzas = new Map<string, ParsedLine[]>();
  for (const child of stanza.children) {
    const nMatch = /^neighbor\s+(\S+)/i.exec(child.header);
    if (nMatch?.[1]) {
      neighborStanzas.set(nMatch[1], collectStanzaLines(child).filter((l) => !l.isComment && !l.isNegated));
    }
    // Nested inside address-family
    for (const sub of child.children) {
      const snMatch = /^neighbor\s+(\S+)/i.exec(sub.header);
      if (snMatch?.[1]) {
        const prev = neighborStanzas.get(snMatch[1]) ?? [];
        prev.push(...collectStanzaLines(sub).filter((l) => !l.isComment && !l.isNegated));
        neighborStanzas.set(snMatch[1], prev);
      }
    }
  }

  for (const line of allLines) {
    // peer-group / neighbor-group membership
    const pgMatch =
      /^neighbor\s+(\S+)\s+(?:peer-group|use\s+neighbor-group|inherit\s+peer-policy)\s+(\S+)/i.exec(
        line.trimmed,
      );
    if (pgMatch?.[1] && pgMatch[2]) {
      peerGroupMap.set(pgMatch[1], pgMatch[2]);
    }

    // IOS/NX-OS route-map in/out
    const rmMatch = /^neighbor\s+(\S+)\s+route-map\s+\S+\s+(in|out)\b/i.exec(line.trimmed);
    if (rmMatch?.[1] && rmMatch[2]) {
      if (rmMatch[2].toLowerCase() === 'in') inboundSet.add(rmMatch[1]);
      else outboundSet.add(rmMatch[1]);
    }

    // Huawei route-policy import/export
    const hwRmMatch = /^peer\s+(\S+)\s+route-policy\s+\S+\s+(import|export)\b/i.exec(
      line.trimmed,
    );
    if (hwRmMatch?.[1] && hwRmMatch[2]) {
      if (hwRmMatch[2].toLowerCase() === 'import') inboundSet.add(hwRmMatch[1]);
      else outboundSet.add(hwRmMatch[1]);
    }

    // IOS/NX-OS/Huawei prefix limits
    const maxPfxMatch = /^neighbor\s+(\S+)\s+maximum-prefix\b/i.exec(line.trimmed);
    if (maxPfxMatch?.[1]) {
      maxPrefixSet.add(maxPfxMatch[1]);
    }
    const hwMaxPfxMatch = /^peer\s+(\S+)\s+route-limit\b/i.exec(line.trimmed);
    if (hwMaxPfxMatch?.[1]) {
      maxPrefixSet.add(hwMaxPfxMatch[1]);
    }
  }

  // Also inspect IOS-XR neighbor sub-stanzas
  for (const [ip, nLines] of neighborStanzas.entries()) {
    for (const nl of nLines) {
      const useGroup = /^use\s+neighbor-group\s+(\S+)/i.exec(nl.trimmed);
      if (useGroup?.[1]) {
        peerGroupMap.set(ip, useGroup[1]);
      }
      if (/^(?:route-policy|route-map)\s+\S+\s+in\b/i.test(nl.trimmed)) inboundSet.add(ip);
      if (/^(?:route-policy|route-map)\s+\S+\s+out\b/i.test(nl.trimmed)) outboundSet.add(ip);
      if (/^maximum-prefix\b/i.test(nl.trimmed)) maxPrefixSet.add(ip);
    }
  }

  // Discover eBGP neighbors (remote-as != localAs)
  for (const line of allLines) {
    const iosMatch = /^neighbor\s+(\S+)\s+remote-as\s+(\d+)/i.exec(line.trimmed);
    if (iosMatch?.[1] && iosMatch[2]) {
      const ip = iosMatch[1];
      const peerAs = Number.parseInt(iosMatch[2], 10);
      if (localAs !== null && peerAs !== localAs) {
        ebgpNeighbors.push({
          ip,
          peerAs,
          line,
          stanzaHeader: stanza.header,
          peerGroup: peerGroupMap.get(ip),
        });
      }
      continue;
    }

    const hwMatch = /^peer\s+(\S+)\s+as-number\s+(\d+)/i.exec(line.trimmed);
    if (hwMatch?.[1] && hwMatch[2]) {
      const ip = hwMatch[1];
      const peerAs = Number.parseInt(hwMatch[2], 10);
      if (localAs !== null && peerAs !== localAs) {
        ebgpNeighbors.push({
          ip,
          peerAs,
          line,
          stanzaHeader: stanza.header,
          peerGroup: peerGroupMap.get(ip),
        });
      }
    }
  }

  // IOS-XR nested `neighbor <ip>` with `remote-as <as>`
  for (const [ip, nLines] of neighborStanzas.entries()) {
    const remoteLine = nLines.find((nl) => /^remote-as\s+(\d+)/i.test(nl.trimmed));
    if (!remoteLine) continue;
    const m = /^remote-as\s+(\d+)/i.exec(remoteLine.trimmed);
    if (!m?.[1]) continue;
    const peerAs = Number.parseInt(m[1], 10);
    if (localAs !== null && peerAs !== localAs) {
      if (!ebgpNeighbors.some((n) => n.ip === ip)) {
        ebgpNeighbors.push({
          ip,
          peerAs,
          line: remoteLine,
          stanzaHeader: stanza.header,
          peerGroup: peerGroupMap.get(ip),
        });
      }
    }
  }

  const checkGroupOrIp = (set: Set<string>, ip: string, peerGroup?: string): boolean =>
    set.has(ip) || (peerGroup !== undefined && set.has(peerGroup));

  return {
    localAs,
    ebgpNeighbors,
    hasInboundPolicy: (ip, pg) => checkGroupOrIp(inboundSet, ip, pg),
    hasOutboundPolicy: (ip, pg) => checkGroupOrIp(outboundSet, ip, pg),
    hasMaxPrefix: (ip, pg) => checkGroupOrIp(maxPrefixSet, ip, pg),
  };
}

export const BGP_RULES: RuleDefinition[] = [
  {
    id: 'BGP-001',
    domain: 'BGP',
    severity: 'CRITICAL',
    title: 'eBGP Prefix-List / Route-Map Double-Negation Blackhole',
    description:
      'Detects a prefix-list denying 0.0.0.0/0 (or ::/0) and permitting all prefixes referenced inside a route-map deny clause, which inverts the filter and blackholes legitimate routes.',
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'generic'],
    remediation:
      'Change the route-map clause action from `deny` to `permit`, or explicitly invert the prefix-list entries to match only the default route inside a `deny` clause.',
    check: ({ config }) => {
      const violations: Violation[] = [];
      const invertedPrefixLists = new Set<string>();

      for (const [plKey, plLines] of config.context.prefixLists.entries()) {
        const hasDenyDefault = plLines.some((l) =>
          /\bdeny\s+(?:0\.0\.0\.0\/0|::\/0)(?!\s+(?:le|ge)\b)/i.test(l.trimmed),
        );
        const hasPermitAll = plLines.some((l) =>
          /\bpermit\s+(?:0\.0\.0\.0\/0\s+le\s+32|::\/0\s+le\s+128)\b/i.test(l.trimmed),
        );
        if (hasDenyDefault && hasPermitAll) {
          invertedPrefixLists.add(plKey);
        }
      }

      if (invertedPrefixLists.size === 0) return violations;

      for (const entries of config.context.routeMaps.values()) {
        for (const entry of entries) {
          if (entry.action !== 'deny') continue;
          const badPl = entry.matchedPrefixLists.find((pl) =>
            invertedPrefixLists.has(pl.toLowerCase()),
          );
          if (!badPl) continue;

          const matchLine =
            entry.lines.find((l) =>
              l.trimmed.toLowerCase().includes(badPl.toLowerCase()),
            ) ?? entry.lines[0];

          violations.push({
            ruleId: 'BGP-001',
            domain: 'BGP',
            severity: 'CRITICAL',
            title: 'eBGP Prefix-List / Route-Map Double-Negation Blackhole',
            line: matchLine?.lineNumber ?? 1,
            snippet: matchLine?.trimmed ?? `route-map ${entry.name} deny`,
            stanza: `route-map ${entry.name} deny${entry.sequence !== undefined ? ` ${entry.sequence}` : ''}`,
            reason: `Prefix-list '${badPl}' denies the default route and permits all other prefixes, but is referenced inside a 'route-map ${entry.name} deny' clause — causing double-negation that drops all valid prefixes.`,
            remediation: `Use 'route-map ${entry.name} permit${entry.sequence !== undefined ? ` ${entry.sequence}` : ''}' instead of 'deny', or restrict '${badPl}' to only 'permit 0.0.0.0/0' when using a deny clause.`,
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'BGP-002',
    domain: 'BGP',
    severity: 'CRITICAL',
    title: 'Unbounded allowas-in / Disabled enforce-first-as',
    description:
      'Blocks unbounded allowas-in or disabled BGP enforce-first-as, which break AS_PATH loop prevention on eBGP sessions.',
    vendors: ALL_VENDORS,
    remediation:
      'Re-enable `bgp enforce-first-as` and remove unbounded `allowas-in` (or bound it explicitly to the minimum required count, e.g. `allowas-in 1`).',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.trimmed === '') continue;

        const stanza = line.stanzaPath[line.stanzaPath.length - 1];

        // Explicitly disabled enforce-first-as (negated safety command IS the violation)
        if (/^(?:no|undo)\s+(?:bgp\s+)?enforce-first-as\b/i.test(line.trimmed)) {
          violations.push({
            ruleId: 'BGP-002',
            domain: 'BGP',
            severity: 'CRITICAL',
            title: 'Unbounded allowas-in / Disabled enforce-first-as',
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza,
            reason:
              'Disabling `enforce-first-as` allows eBGP peers to advertise routes whose leftmost AS does not match the peer AS, weakening AS_PATH loop and route-leak protection.',
            remediation: 'Remove `no bgp enforce-first-as` (restore default `bgp enforce-first-as`).',
          });
          continue;
        }

        // Ignore negated allowas-in (e.g. `no neighbor ... allowas-in`)
        if (line.isNegated) continue;

        const allowAsMatch =
          /\ballowas-in(?:\s+(\d+))?(?:\s*$|;)/i.exec(line.trimmed);
        if (allowAsMatch) {
          const count = allowAsMatch[1] ? Number.parseInt(allowAsMatch[1], 10) : null;
          if (count === null || count > 3) {
            violations.push({
              ruleId: 'BGP-002',
              domain: 'BGP',
              severity: 'CRITICAL',
              title: 'Unbounded allowas-in / Disabled enforce-first-as',
              line: line.lineNumber,
              snippet: line.trimmed,
              stanza,
              reason:
                count === null
                  ? 'Unbounded `allowas-in` without an explicit hop limit compromises BGP AS_PATH loop prevention and can cause routing loops.'
                  : `Excessive \`allowas-in ${count}\` weakens BGP AS_PATH loop prevention (recommended <= 3).`,
              remediation:
                'Remove `allowas-in` if not strictly required, or set a minimal explicit bound (e.g., `allowas-in 1`).',
            });
          }
        }
      }

      return violations;
    },
  },
  {
    id: 'BGP-003',
    domain: 'BGP',
    severity: 'CRITICAL',
    title: 'Missing eBGP Import/Export Policy (RFC 8212)',
    description:
      'Flags eBGP sessions configured without explicit inbound and outbound route-map / route-policy (risk of accidental route leak).',
    vendors: ALL_VENDORS,
    remediation:
      'Attach explicit inbound and outbound `route-map` / `route-policy` (or Junos `import` / `export` policies) to every eBGP neighbor per RFC 8212.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      // Cisco / Huawei indented BGP stanzas
      for (const stanza of getBgpStanzas(config.stanzas)) {
        const analysis = analyzeBgpStanza(stanza);
        for (const n of analysis.ebgpNeighbors) {
          const hasIn = analysis.hasInboundPolicy(n.ip, n.peerGroup);
          const hasOut = analysis.hasOutboundPolicy(n.ip, n.peerGroup);
          if (hasIn && hasOut) continue;

          const missing: string[] = [];
          if (!hasIn) missing.push('import/inbound');
          if (!hasOut) missing.push('export/outbound');

          violations.push({
            ruleId: 'BGP-003',
            domain: 'BGP',
            severity: 'CRITICAL',
            title: 'Missing eBGP Import/Export Policy (RFC 8212)',
            line: n.line.lineNumber,
            snippet: n.line.trimmed,
            stanza: n.stanzaHeader,
            reason: `eBGP neighbor ${n.ip} (AS ${n.peerAs}) is missing explicit ${missing.join(' and ')} policy, violating RFC 8212 and risking full-table route leaks.`,
            remediation: `Attach explicit ${missing.join(' and ')} route-map / route-policy to eBGP neighbor ${n.ip}${n.peerGroup ? ` (or peer-group ${n.peerGroup})` : ''}.`,
          });
        }
      }

      // Juniper Junos brace/set check for eBGP groups
      if (config.vendor === 'juniper-junos') {
        const activeLines = config.lines.filter((l) => !l.isComment && !l.isNegated);
        const junosGroups = new Map<
          string,
          { isExternal: boolean; hasImport: boolean; hasExport: boolean; firstLine: ParsedLine }
        >();

        for (const line of activeLines) {
          const groupSeg = line.stanzaPath.find((seg) => /^group\s+/i.test(seg));
          if (!groupSeg) continue;
          let entry = junosGroups.get(groupSeg);
          if (!entry) {
            entry = { isExternal: false, hasImport: false, hasExport: false, firstLine: line };
            junosGroups.set(groupSeg, entry);
          }
          if (/\btype\s+external\b/i.test(line.trimmed)) entry.isExternal = true;
          if (/\bimport\s+\S+/i.test(line.trimmed)) entry.hasImport = true;
          if (/\bexport\s+\S+/i.test(line.trimmed)) entry.hasExport = true;
        }

        for (const [groupSeg, entry] of junosGroups.entries()) {
          if (!entry.isExternal || (entry.hasImport && entry.hasExport)) continue;
          const missing: string[] = [];
          if (!entry.hasImport) missing.push('import');
          if (!entry.hasExport) missing.push('export');
          violations.push({
            ruleId: 'BGP-003',
            domain: 'BGP',
            severity: 'CRITICAL',
            title: 'Missing eBGP Import/Export Policy (RFC 8212)',
            line: entry.firstLine.lineNumber,
            snippet: entry.firstLine.trimmed,
            stanza: groupSeg,
            reason: `Junos eBGP ${groupSeg} is missing explicit ${missing.join(' and ')} policy (RFC 8212 route-leak risk).`,
            remediation: `Configure explicit ${missing.join(' and ')} policy statements on ${groupSeg}.`,
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'BGP-004',
    domain: 'BGP',
    severity: 'HIGH',
    title: 'Missing maximum-prefix Limit on Customer/Peer eBGP',
    description:
      'Flags eBGP sessions lacking a maximum-prefix / route-limit / prefix-limit safeguard against RIB/FIB exhaustion.',
    vendors: ALL_VENDORS,
    remediation:
      'Add `maximum-prefix <limit> 80 warning-only` (or vendor equivalent `route-limit` / `prefix-limit`) to every eBGP session.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const stanza of getBgpStanzas(config.stanzas)) {
        const analysis = analyzeBgpStanza(stanza);
        for (const n of analysis.ebgpNeighbors) {
          if (analysis.hasMaxPrefix(n.ip, n.peerGroup)) continue;
          violations.push({
            ruleId: 'BGP-004',
            domain: 'BGP',
            severity: 'HIGH',
            title: 'Missing maximum-prefix Limit on Customer/Peer eBGP',
            line: n.line.lineNumber,
            snippet: n.line.trimmed,
            stanza: n.stanzaHeader,
            reason: `eBGP neighbor ${n.ip} (AS ${n.peerAs}) has no maximum-prefix limit, exposing routers to RIB/FIB memory exhaustion during a peer leak.`,
            remediation: `Configure \`neighbor ${n.ip} maximum-prefix <limit> 80\` (or apply via peer-group).`,
          });
        }
      }

      if (config.vendor === 'juniper-junos') {
        const activeLines = config.lines.filter((l) => !l.isComment && !l.isNegated);
        const junosGroups = new Map<
          string,
          { isExternal: boolean; hasPrefixLimit: boolean; firstLine: ParsedLine }
        >();
        for (const line of activeLines) {
          const groupSeg = line.stanzaPath.find((seg) => /^group\s+/i.test(seg));
          if (!groupSeg) continue;
          let entry = junosGroups.get(groupSeg);
          if (!entry) {
            entry = { isExternal: false, hasPrefixLimit: false, firstLine: line };
            junosGroups.set(groupSeg, entry);
          }
          if (/\btype\s+external\b/i.test(line.trimmed)) entry.isExternal = true;
          if (/\bprefix-limit\b/i.test(line.trimmed)) entry.hasPrefixLimit = true;
        }
        for (const [groupSeg, entry] of junosGroups.entries()) {
          if (!entry.isExternal || entry.hasPrefixLimit) continue;
          violations.push({
            ruleId: 'BGP-004',
            domain: 'BGP',
            severity: 'HIGH',
            title: 'Missing maximum-prefix Limit on Customer/Peer eBGP',
            line: entry.firstLine.lineNumber,
            snippet: entry.firstLine.trimmed,
            stanza: groupSeg,
            reason: `Junos eBGP ${groupSeg} has no prefix-limit configured (RIB/FIB exhaustion risk).`,
            remediation: `Add \`prefix-limit maximum <limit>\` under family inet unicast for ${groupSeg}.`,
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'BGP-005',
    domain: 'BGP',
    severity: 'CRITICAL',
    title: 'Destructive no router bgp / Hard Reset clear ip bgp *',
    description:
      'Blocks deleting the entire BGP process or performing a disruptive hard reset across all BGP neighbors without `soft`.',
    vendors: ALL_VENDORS,
    remediation:
      'Never delete the entire BGP process during routine changes; use `clear ip bgp * soft in|out` instead of a hard reset.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.trimmed === '') continue;

        const isDeleteBgpProcess =
          /^(?:no\s+router\s+bgp\b|undo\s+bgp\b|delete\s+protocols\s+bgp(?:\s*$|;))/i.test(
            line.trimmed,
          );
        const isHardClearAll =
          /^clear\s+(?:ip\s+)?bgp\s+(?:(?:ipv4|ipv6|all)\s+(?:unicast\s+)?)?\*(?!.*\bsoft\b)/i.test(
            line.trimmed,
          );

        if (!isDeleteBgpProcess && !isHardClearAll) continue;

        violations.push({
          ruleId: 'BGP-005',
          domain: 'BGP',
          severity: 'CRITICAL',
          title: 'Destructive no router bgp / Hard Reset clear ip bgp *',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason: isDeleteBgpProcess
            ? 'Deleting the entire BGP process tears down every peering session and triggers a major routing outage.'
            : 'Hard-resetting all BGP sessions (`clear ... bgp *` without `soft`) drops all adjacencies and causes global traffic blackholing during reconvergence.',
          remediation: isDeleteBgpProcess
            ? 'Modify only the target neighbor or address-family rather than removing the entire BGP process.'
            : 'Append `soft in` or `soft out` to perform a non-disruptive route refresh.',
        });
      }

      return violations;
    },
  },
];
