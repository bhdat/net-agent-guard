import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { parseConfig } from '../parser/stanza.js';
import type {
  DiffAuditResult,
  LoadedPolicy,
  ParsedConfig,
  ParsedLine,
  RuleDefinition,
  StanzaBlock,
  VendorInput,
  Violation,
} from '../parser/types.js';
import { BUILTIN_RULES } from '../rules/index.js';
import { canonicalStringify } from './audit.js';
import {
  SEVERITY_RANK,
  buildSummary,
  evaluateConfig,
  resolveGate,
} from './evaluator.js';

export interface DiffAuditInput {
  before: string;
  after: string;
  vendor?: VendorInput;
  strict?: boolean;
}

function normalizeText(text: string): string {
  return text.trim().replace(/\s+/g, ' ').toLowerCase();
}

function violationFingerprint(v: Violation): string {
  const stanzaNorm = v.stanza ? normalizeText(v.stanza) : '';
  return `${v.ruleId}\u0000${normalizeText(v.snippet)}\u0000${stanzaNorm}`;
}

function computeLineCounts(
  before: string,
  after: string,
): { addedLines: number; removedLines: number } {
  const splitLines = (text: string): string[] => {
    const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    if (normalized === '') return [];
    const lines = normalized.split('\n');
    if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
    return lines.map((l) => l.trim());
  };

  const beforeMap = new Map<string, number>();
  for (const line of splitLines(before)) {
    beforeMap.set(line, (beforeMap.get(line) ?? 0) + 1);
  }

  const afterMap = new Map<string, number>();
  for (const line of splitLines(after)) {
    afterMap.set(line, (afterMap.get(line) ?? 0) + 1);
  }

  let addedLines = 0;
  let removedLines = 0;
  const allKeys = new Set([...beforeMap.keys(), ...afterMap.keys()]);

  for (const key of allKeys) {
    const b = beforeMap.get(key) ?? 0;
    const a = afterMap.get(key) ?? 0;
    if (a > b) addedLines += a - b;
    if (b > a) removedLines += b - a;
  }

  return { addedLines, removedLines };
}

function collectDefaultRoutes(config: ParsedConfig): Map<string, ParsedLine> {
  const map = new Map<string, ParsedLine>();

  for (const line of config.lines) {
    if (line.isComment || line.isNegated || line.trimmed === '') continue;

    const ciscoV4 = /^ip\s+route(?:\s+vrf\s+(\S+))?\s+0\.0\.0\.0(?:\s+0\.0\.0\.0|\/0)\b/i.exec(
      line.trimmed,
    );
    if (ciscoV4) {
      const vrf = (ciscoV4[1] ?? 'global').toLowerCase();
      map.set(`v4:${vrf}`, line);
      continue;
    }

    const ciscoV6 = /^ipv6\s+route(?:\s+vrf\s+(\S+))?\s+::\/0\b/i.exec(line.trimmed);
    if (ciscoV6) {
      const vrf = (ciscoV6[1] ?? 'global').toLowerCase();
      map.set(`v6:${vrf}`, line);
      continue;
    }

    const huaweiV4 = /^ip\s+route-static\s+0\.0\.0\.0(?:\s+0\.0\.0\.0|\s+0)\b/i.exec(
      line.trimmed,
    );
    if (huaweiV4) {
      map.set('v4:global', line);
      continue;
    }

    const junosV4 = /^set\s+routing-options\s+static\s+route\s+0\.0\.0\.0\/0\b/i.exec(
      line.trimmed,
    );
    if (junosV4) {
      map.set('v4:global', line);
    }
  }

  return map;
}

function collectStanzaLines(stanza: StanzaBlock): ParsedLine[] {
  const result: ParsedLine[] = [...stanza.lines];
  for (const child of stanza.children) {
    result.push(...collectStanzaLines(child));
  }
  return result;
}

interface BgpNeighborState {
  ip: string;
  peerAs: number;
  hasIn: boolean;
  hasOut: boolean;
  hasMaxPrefix: boolean;
  stanzaHeader: string;
  line: ParsedLine;
}

function collectEbgpNeighbors(config: ParsedConfig): Map<string, BgpNeighborState> {
  const result = new Map<string, BgpNeighborState>();

  for (const stanza of config.stanzas) {
    const headerMatch = /^(?:router\s+bgp|bgp)\s+(\d+)/i.exec(stanza.header);
    if (!headerMatch?.[1]) continue;
    const localAs = Number.parseInt(headerMatch[1], 10);

    const active = collectStanzaLines(stanza).filter((l) => !l.isComment && !l.isNegated);
    const peerGroupMap = new Map<string, string>();
    const inSet = new Set<string>();
    const outSet = new Set<string>();
    const maxSet = new Set<string>();

    for (const line of active) {
      const pg =
        /^neighbor\s+(\S+)\s+(?:peer-group|use\s+neighbor-group|inherit\s+peer-policy)\s+(\S+)/i.exec(
          line.trimmed,
        );
      if (pg?.[1] && pg[2]) peerGroupMap.set(pg[1], pg[2]);

      const rm = /^neighbor\s+(\S+)\s+route-map\s+\S+\s+(in|out)\b/i.exec(line.trimmed);
      if (rm?.[1] && rm[2]) {
        if (rm[2].toLowerCase() === 'in') inSet.add(rm[1]);
        else outSet.add(rm[1]);
      }

      const hwRm = /^peer\s+(\S+)\s+route-policy\s+\S+\s+(import|export)\b/i.exec(
        line.trimmed,
      );
      if (hwRm?.[1] && hwRm[2]) {
        if (hwRm[2].toLowerCase() === 'import') inSet.add(hwRm[1]);
        else outSet.add(hwRm[1]);
      }

      const maxP = /^neighbor\s+(\S+)\s+maximum-prefix\b/i.exec(line.trimmed);
      if (maxP?.[1]) maxSet.add(maxP[1]);

      const hwMax = /^peer\s+(\S+)\s+route-limit\b/i.exec(line.trimmed);
      if (hwMax?.[1]) maxSet.add(hwMax[1]);
    }

    const hasIn = (ip: string): boolean => {
      const pg = peerGroupMap.get(ip);
      return inSet.has(ip) || (pg !== undefined && inSet.has(pg));
    };
    const hasOut = (ip: string): boolean => {
      const pg = peerGroupMap.get(ip);
      return outSet.has(ip) || (pg !== undefined && outSet.has(pg));
    };
    const hasMax = (ip: string): boolean => {
      const pg = peerGroupMap.get(ip);
      return maxSet.has(ip) || (pg !== undefined && maxSet.has(pg));
    };

    for (const line of active) {
      const ios = /^neighbor\s+(\S+)\s+remote-as\s+(\d+)/i.exec(line.trimmed);
      const hw = /^peer\s+(\S+)\s+as-number\s+(\d+)/i.exec(line.trimmed);
      const m = ios ?? hw;
      if (!m?.[1] || !m[2]) continue;

      const ip = m[1];
      const peerAs = Number.parseInt(m[2], 10);
      if (peerAs === localAs) continue;

      const key = `${normalizeText(stanza.header)}::${ip}`;
      result.set(key, {
        ip,
        peerAs,
        hasIn: hasIn(ip),
        hasOut: hasOut(ip),
        hasMaxPrefix: hasMax(ip),
        stanzaHeader: stanza.header,
        line,
      });
    }
  }

  return result;
}

interface VtyState {
  header: string;
  hasAcl: boolean;
  allowsRemote: boolean;
  aclLine?: ParsedLine;
}

function collectVtyStates(config: ParsedConfig): Map<string, VtyState> {
  const result = new Map<string, VtyState>();

  for (const stanza of config.stanzas) {
    if (!/^(?:line\s+vty|user-interface\s+vty)\b/i.test(stanza.header)) continue;
    const active = stanza.lines.filter((l) => !l.isComment && !l.isNegated);
    const disables = active.some((l) => /^transport\s+input\s+none\b/i.test(l.trimmed));
    const aclLine = active.find((l) =>
      /^(?:access-class\s+\S+\s+in\b|acl\s+\S+\s+inbound\b)/i.test(l.trimmed),
    );
    const allows =
      !disables &&
      active.some((l) =>
        /^(?:transport\s+input\s+(?:ssh|telnet|all)|protocol\s+inbound\s+(?:ssh|telnet|all)|login\b|authentication-mode\b)/i.test(
          l.trimmed,
        ),
      );

    result.set(normalizeText(stanza.header), {
      header: stanza.header,
      hasAcl: aclLine !== undefined,
      allowsRemote: allows,
      aclLine,
    });
  }

  return result;
}

function parseVlanListSpec(spec: string): number[] {
  const vlans: number[] = [];
  for (const part of spec.split(',')) {
    const trimmed = part.trim();
    const range = /^(\d+)-(\d+)$/.exec(trimmed);
    if (range?.[1] && range[2]) {
      const start = Number.parseInt(range[1], 10);
      const end = Number.parseInt(range[2], 10);
      if (start <= end && end - start <= 4096) {
        for (let v = start; v <= end; v++) vlans.push(v);
      }
      continue;
    }
    if (/^\d+$/.test(trimmed)) {
      vlans.push(Number.parseInt(trimmed, 10));
    }
  }
  return vlans;
}

function collectTrunkVlans(config: ParsedConfig): Map<string, { header: string; vlans: Set<number>; line: ParsedLine }> {
  const map = new Map<string, { header: string; vlans: Set<number>; line: ParsedLine }>();

  for (const stanza of config.stanzas) {
    if (!/^interface\s+/i.test(stanza.header)) continue;
    const active = stanza.lines.filter((l) => !l.isComment && !l.isNegated);
    let currentVlans: Set<number> | null = null;
    let lastLine: ParsedLine | null = null;

    for (const line of active) {
      const m = /^switchport\s+trunk\s+allowed\s+vlan\s+(.+)$/i.exec(line.trimmed);
      if (!m?.[1]) continue;

      const rest = m[1].trim();
      if (/^all$/i.test(rest) || /^except\b/i.test(rest)) {
        currentVlans = null;
        lastLine = line;
        continue;
      }

      if (/^none$/i.test(rest)) {
        currentVlans = new Set();
        lastLine = line;
        continue;
      }

      const addMatch = /^add\s+(.+)$/i.exec(rest);
      if (addMatch?.[1]) {
        if (currentVlans === null) currentVlans = new Set();
        for (const v of parseVlanListSpec(addMatch[1])) currentVlans.add(v);
        lastLine = line;
        continue;
      }

      const removeMatch = /^remove\s+(.+)$/i.exec(rest);
      if (removeMatch?.[1]) {
        if (currentVlans !== null) {
          for (const v of parseVlanListSpec(removeMatch[1])) currentVlans.delete(v);
        }
        lastLine = line;
        continue;
      }

      // Overwrite form
      currentVlans = new Set(parseVlanListSpec(rest));
      lastLine = line;
    }

    if (currentVlans !== null && lastLine !== null) {
      map.set(normalizeText(stanza.header), {
        header: stanza.header,
        vlans: currentVlans,
        line: lastLine,
      });
    }
  }

  return map;
}

function detectDestructiveRemovals(
  beforeParsed: ParsedConfig,
  afterParsed: ParsedConfig,
  existingViolations: Violation[],
): Violation[] {
  const removals: Violation[] = [];

  const hasViolationFor = (ruleId: string, matchFn: (v: Violation) => boolean): boolean =>
    existingViolations.some((v) => v.ruleId === ruleId && matchFn(v));

  // 1. Default route removed without replacement -> OPS-001 (CRITICAL)
  const beforeDefaults = collectDefaultRoutes(beforeParsed);
  const afterDefaults = collectDefaultRoutes(afterParsed);
  for (const [key, line] of beforeDefaults.entries()) {
    if (!afterDefaults.has(key)) {
      if (hasViolationFor('OPS-001', () => true)) continue;
      removals.push({
        ruleId: 'OPS-001',
        domain: 'OPS',
        severity: 'CRITICAL',
        title: 'Default Route Deletion',
        line: line.lineNumber,
        snippet: line.trimmed,
        stanza: line.stanzaPath[line.stanzaPath.length - 1],
        reason: `Default route present in 'before' (${key}) was removed in 'after' with no replacement default route, risking loss of remote management reachability.`,
        remediation:
          'Install and verify a replacement default route in `after` before removing the existing one.',
      });
    }
  }

  // 2. eBGP policy / maximum-prefix removed on retained neighbor -> BGP-003 / BGP-004
  const beforeEbgp = collectEbgpNeighbors(beforeParsed);
  const afterEbgp = collectEbgpNeighbors(afterParsed);
  for (const [key, bState] of beforeEbgp.entries()) {
    const aState = afterEbgp.get(key);
    if (!aState) continue;

    if ((bState.hasIn && !aState.hasIn) || (bState.hasOut && !aState.hasOut)) {
      const alreadyReported = hasViolationFor(
        'BGP-003',
        (v) => v.snippet.includes(aState.ip) || v.reason.includes(aState.ip),
      );
      if (!alreadyReported) {
        const lost: string[] = [];
        if (bState.hasIn && !aState.hasIn) lost.push('inbound');
        if (bState.hasOut && !aState.hasOut) lost.push('outbound');
        removals.push({
          ruleId: 'BGP-003',
          domain: 'BGP',
          severity: 'CRITICAL',
          title: 'Missing eBGP Import/Export Policy (RFC 8212)',
          line: aState.line.lineNumber,
          snippet: aState.line.trimmed,
          stanza: aState.stanzaHeader,
          reason: `Removed ${lost.join(' and ')} route policy on retained eBGP neighbor ${aState.ip} (AS ${aState.peerAs}), violating RFC 8212.`,
          remediation: `Keep explicit ${lost.join(' and ')} route-map / route-policy attached to eBGP neighbor ${aState.ip}.`,
        });
      }
    }

    if (bState.hasMaxPrefix && !aState.hasMaxPrefix) {
      const alreadyReported = hasViolationFor(
        'BGP-004',
        (v) => v.snippet.includes(aState.ip) || v.reason.includes(aState.ip),
      );
      if (!alreadyReported) {
        removals.push({
          ruleId: 'BGP-004',
          domain: 'BGP',
          severity: 'HIGH',
          title: 'Missing maximum-prefix Limit on Customer/Peer eBGP',
          line: aState.line.lineNumber,
          snippet: aState.line.trimmed,
          stanza: aState.stanzaHeader,
          reason: `Removed maximum-prefix / route-limit safeguard on retained eBGP neighbor ${aState.ip} (AS ${aState.peerAs}).`,
          remediation: `Retain \`maximum-prefix\` / \`route-limit\` on eBGP neighbor ${aState.ip}.`,
        });
      }
    }
  }

  // 3. VTY access-class / acl inbound removed while VTY stays open -> SEC-005 (HIGH)
  const beforeVty = collectVtyStates(beforeParsed);
  const afterVty = collectVtyStates(afterParsed);
  for (const [key, bVty] of beforeVty.entries()) {
    const aVty = afterVty.get(key);
    if (!aVty || !bVty.hasAcl || aVty.hasAcl || !aVty.allowsRemote) continue;

    const alreadyReported = hasViolationFor(
      'SEC-005',
      (v) => normalizeText(v.stanza ?? v.snippet) === key,
    );
    if (!alreadyReported) {
      removals.push({
        ruleId: 'SEC-005',
        domain: 'SEC',
        severity: 'HIGH',
        title: 'Unrestricted Management VTY / SSH Without Access-Class',
        line: bVty.aclLine?.lineNumber ?? 1,
        snippet: bVty.aclLine?.trimmed ?? aVty.header,
        stanza: aVty.header,
        reason: `Removed management access restriction (\`access-class\` / \`acl inbound\`) from \`${aVty.header}\` while remote login remains enabled.`,
        remediation: `Keep \`access-class <MGMT-ACL> in\` (or \`acl <id> inbound\`) bound to \`${aVty.header}\`.`,
      });
    }
  }

  // 4. Trunk allowed VLAN shrinkage -> L2-003 (HIGH)
  const beforeTrunks = collectTrunkVlans(beforeParsed);
  const afterTrunks = collectTrunkVlans(afterParsed);
  for (const [key, bTrunk] of beforeTrunks.entries()) {
    const aTrunk = afterTrunks.get(key);
    if (!aTrunk) continue;

    const lostVlans = [...bTrunk.vlans]
      .filter((v) => !aTrunk.vlans.has(v))
      .sort((a, b) => a - b);
    if (lostVlans.length === 0) continue;

    const alreadyReported = hasViolationFor(
      'L2-003',
      (v) => normalizeText(v.stanza ?? '') === key,
    );
    if (!alreadyReported) {
      removals.push({
        ruleId: 'L2-003',
        domain: 'L2',
        severity: 'HIGH',
        title: 'Trunk Allowed VLAN Overwrite Without add',
        line: aTrunk.line.lineNumber,
        snippet: aTrunk.line.trimmed,
        stanza: aTrunk.header,
        reason: `Trunk allowed VLAN change on \`${aTrunk.header}\` removes active VLAN(s): ${lostVlans.join(', ')}.`,
        remediation: `Use \`switchport trunk allowed vlan add <id>\` to preserve existing VLANs (${lostVlans.join(', ')}) unless removal is explicitly approved.`,
      });
    }
  }

  return removals;
}

/**
 * Audit a configuration diff (`before` -> `after`) per docs/004-implementation-contract.md §5.
 */
export function auditDiff(
  input: DiffAuditInput,
  rules: readonly RuleDefinition[],
  policy?: LoadedPolicy,
): DiffAuditResult {
  const startMs = performance.now();

  const requestedVendor: VendorInput =
    input.vendor ?? policy?.config.defaults.vendor ?? 'auto';
  const strict = input.strict ?? policy?.config.defaults.strict ?? false;
  const policyFingerprint = policy?.policyFingerprint ?? 'default';

  // Resolve vendor once across `after` (or `before` if `after` is empty) so both sides match.
  const vendorProbe = input.after.trim().length > 0 ? input.after : input.before;
  const resolvedVendor = parseConfig(vendorProbe, { vendor: requestedVendor }).vendor;

  const beforeParsed = parseConfig(input.before, { vendor: resolvedVendor });
  const afterParsed = parseConfig(input.after, { vendor: resolvedVendor });

  const beforeResult = evaluateConfig(
    { content: input.before, vendor: resolvedVendor, strict },
    rules,
    policy,
  );
  const afterResult = evaluateConfig(
    { content: input.after, vendor: resolvedVendor, strict },
    rules,
    policy,
  );

  // Filter out pre-existing violations using multiset matching on (ruleId, normalizedSnippet, stanza)
  const beforeCounts = new Map<string, number>();
  for (const v of beforeResult.violations) {
    const fp = violationFingerprint(v);
    beforeCounts.set(fp, (beforeCounts.get(fp) ?? 0) + 1);
  }

  let preExistingViolationCount = 0;
  const newViolations: Violation[] = [];
  for (const v of afterResult.violations) {
    const fp = violationFingerprint(v);
    const remaining = beforeCounts.get(fp) ?? 0;
    if (remaining > 0) {
      beforeCounts.set(fp, remaining - 1);
      preExistingViolationCount += 1;
    } else {
      newViolations.push(v);
    }
  }

  // Detect destructive removals and respect policy enable/severity overrides
  const rawRemovals = detectDestructiveRemovals(
    beforeParsed,
    afterParsed,
    newViolations,
  );
  for (const v of rawRemovals) {
    const override = policy?.config.rules[v.ruleId];
    if (override?.enabled === false) continue;
    newViolations.push(
      override?.severity
        ? {
            ...v,
            severity: override.severity,
          }
        : v,
    );
  }

  newViolations.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const { addedLines, removedLines } = computeLineCounts(input.before, input.after);
  const { riskTier, decision, safetyFailCount } = resolveGate(
    newViolations,
    false,
    strict,
  );

  const summary =
    newViolations.length === 0
      ? `ALLOW (propose): diff (+${addedLines}/-${removedLines} lines) introduced 0 new violations (${preExistingViolationCount} pre-existing).`
      : `${buildSummary(decision, riskTier, resolvedVendor, newViolations, safetyFailCount)} Diff: +${addedLines}/-${removedLines} lines, ${preExistingViolationCount} pre-existing.`;

  const auditHash = createHash('sha256')
    .update(
      canonicalStringify({
        after: input.after,
        before: input.before,
        policyFingerprint,
        strict,
        vendor: resolvedVendor,
      }),
      'utf8',
    )
    .digest('hex');

  const elapsedMs = Math.max(0, Number((performance.now() - startMs).toFixed(3)));

  return {
    decision,
    riskTier,
    vendor: resolvedVendor,
    safetyFailCount,
    violations: newViolations,
    summary,
    auditHash,
    elapsedMs,
    addedLines,
    removedLines,
    preExistingViolationCount,
  };
}

export function auditDiffWithBuiltinRules(
  input: DiffAuditInput,
  policy?: LoadedPolicy,
): DiffAuditResult {
  return auditDiff(input, BUILTIN_RULES, policy);
}
