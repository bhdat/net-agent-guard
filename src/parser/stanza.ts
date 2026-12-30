import { detectVendor, extractCliBlocks, joinExtractedBlocks } from './extractor.js';
import type {
  ClassMapEntry,
  ConfigContext,
  ExtractedBlock,
  InputMode,
  NegationPrefix,
  ParsedConfig,
  ParsedLine,
  PolicyMapClassEntry,
  PolicyMapEntry,
  RouteMapEntry,
  StanzaBlock,
  Vendor,
  VendorInput,
} from './types.js';

const EXIT_ONE_LEVEL_RE = /^(?:exit|exit-address-family|quit)$/i;
const EXIT_ALL_RE = /^(?:end|return|end-policy|end-set|end-group)$/i;

const JUNOS_HIERARCHY_SECTIONS = new Set([
  'protocols',
  'interfaces',
  'security',
  'policy-options',
  'routing-options',
  'firewall',
  'system',
  'snmp',
  'chassis',
  'class-of-service',
  'switch-options',
  'vlans',
  'routing-instances',
]);

const JUNOS_KEYED_PAIRS = new Set([
  'group',
  'neighbor',
  'unit',
  'family',
  'term',
  'policy-statement',
  'prefix-list',
  'filter',
  'security-zone',
  'from-zone',
  'to-zone',
  'policy',
  'instance',
  'interface',
  'interfaces',
  'vlan',
  'community',
  'area',
  'zone',
]);

function measureIndent(raw: string): number {
  let indent = 0;
  for (const ch of raw) {
    if (ch === ' ') {
      indent += 1;
    } else if (ch === '\t') {
      indent += 2;
    } else {
      break;
    }
  }
  return indent;
}

export function isCommentLine(trimmed: string): boolean {
  return (
    trimmed.startsWith('!') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*')
  );
}

/**
 * Detect vendor-specific negation prefix per docs/004-implementation-contract.md §2.4.
 */
export function detectNegation(
  trimmed: string,
  vendor: Vendor,
): { isNegated: boolean; negationPrefix?: NegationPrefix } {
  const lower = trimmed.toLowerCase();

  if (vendor === 'huawei-vrp') {
    if (lower.startsWith('undo ')) {
      return { isNegated: true, negationPrefix: 'undo' };
    }
    return { isNegated: false };
  }

  if (vendor === 'juniper-junos') {
    if (lower.startsWith('delete ')) {
      return { isNegated: true, negationPrefix: 'delete' };
    }
    if (lower.startsWith('deactivate ')) {
      return { isNegated: true, negationPrefix: 'deactivate' };
    }
    return { isNegated: false };
  }

  // Cisco IOS / IOS-XR / NX-OS / generic
  if (lower.startsWith('no ')) {
    return { isNegated: true, negationPrefix: 'no' };
  }
  return { isNegated: false };
}

/**
 * Strip the leading vendor negation keyword when present.
 */
export function stripNegation(trimmed: string, vendor: Vendor): string {
  const { isNegated, negationPrefix } = detectNegation(trimmed, vendor);
  if (!isNegated || !negationPrefix) return trimmed;
  return trimmed.slice(negationPrefix.length).trim();
}

function tokenizePreservingQuotes(input: string): string[] {
  const tokens: string[] = [];
  const re = /"[^"]*"|'[^']*'|\S+/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(input)) !== null) {
    tokens.push(match[0]);
  }
  return tokens;
}

/**
 * Derive a deterministic stanza path from a Junos flat `set`/`delete`/`deactivate` command.
 */
function parseJunosFlatPath(trimmed: string): string[] {
  const tokens = tokenizePreservingQuotes(trimmed);
  const verb = (tokens[0] ?? '').toLowerCase();
  if (verb !== 'set' && verb !== 'delete' && verb !== 'deactivate') {
    return [];
  }

  const args = tokens.slice(1);
  if (args.length === 0) return [];

  const path: string[] = [];
  let i = 0;
  const first = (args[0] ?? '').toLowerCase();

  if (JUNOS_HIERARCHY_SECTIONS.has(first)) {
    path.push(args[0] ?? '');
    i = 1;
  }

  while (i < args.length) {
    const token = args[i] ?? '';
    const lower = token.toLowerCase();
    const next = args[i + 1];

    if (lower === 'interfaces' && path.length === 0 && next) {
      path.push(token, next);
      i += 2;
      continue;
    }

    // For top-level `interfaces ge-0/0/1 ...`, capture interface name as its own segment.
    if (path.length === 1 && (path[0] ?? '').toLowerCase() === 'interfaces') {
      path.push(token);
      i += 1;
      continue;
    }

    // For `security zones`, keep section keyword.
    if (
      path.length === 1 &&
      (path[0] ?? '').toLowerCase() === 'security' &&
      lower === 'zones'
    ) {
      path.push(token);
      i += 1;
      continue;
    }

    // For `protocols bgp`, `protocols ospf`, etc.
    if (
      path.length === 1 &&
      (path[0] ?? '').toLowerCase() === 'protocols' &&
      !JUNOS_KEYED_PAIRS.has(lower)
    ) {
      path.push(token);
      i += 1;
      continue;
    }

    if (JUNOS_KEYED_PAIRS.has(lower) && next !== undefined) {
      path.push(`${token} ${next}`);
      i += 2;
      continue;
    }

    // Stop before leaf attribute / value tokens.
    break;
  }

  return path;
}

function stripInlineComment(trimmed: string): string {
  // Strip trailing ` /* ... */` or ` // ...` or ` # ...` when preceded by whitespace.
  let out = trimmed.replace(/\s+\/\*.*?\*\/\s*$/, '');
  out = out.replace(/\s+(?:\/\/|#).*$/, '');
  return out.trim();
}

function parseJunosBraceBlock(block: ExtractedBlock, vendor: Vendor): ParsedLine[] {
  const parsedLines: ParsedLine[] = [];
  const stack: string[] = [];

  for (const item of block.lines) {
    const trimmed = item.raw.trim();
    const indent = measureIndent(item.raw);
    const comment = isCommentLine(trimmed);

    if (trimmed === '' || comment) {
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: false,
        isComment: comment,
        stanzaPath: [...stack],
      });
      continue;
    }

    const neg = detectNegation(trimmed, vendor);
    const code = stripInlineComment(trimmed);

    // Flat set / delete / deactivate lines inside or outside braces
    if (/^(?:set|delete|deactivate)\s+/i.test(code) && !code.includes('{')) {
      const flatPath = parseJunosFlatPath(code);
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: neg.isNegated,
        negationPrefix: neg.negationPrefix,
        isComment: false,
        stanzaPath: stack.length > 0 ? [...stack, ...flatPath] : flatPath,
      });
      continue;
    }

    // Closing brace at start of line
    if (/^\}/.test(code)) {
      if (stack.length > 0) stack.pop();
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: neg.isNegated,
        negationPrefix: neg.negationPrefix,
        isComment: false,
        stanzaPath: [...stack],
      });
      continue;
    }

    // Single-line brace block e.g. `neighbor 10.0.0.1 { peer-as 65001; }`
    const openCount = (code.match(/\{/g) ?? []).length;
    const closeCount = (code.match(/\}/g) ?? []).length;

    if (openCount > 0 && closeCount >= openCount) {
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: neg.isNegated,
        negationPrefix: neg.negationPrefix,
        isComment: false,
        stanzaPath: [...stack],
      });
      continue;
    }

    if (openCount > closeCount) {
      const lineStanzaPath = [...stack];
      // Support chained headers on one line like `protocols { bgp {`
      const parts = code.split('{').map((p) => p.trim()).filter(Boolean);
      for (const part of parts) {
        stack.push(part);
      }
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: neg.isNegated,
        negationPrefix: neg.negationPrefix,
        isComment: false,
        stanzaPath: lineStanzaPath,
      });
      continue;
    }

    parsedLines.push({
      lineNumber: item.lineNumber,
      raw: item.raw,
      trimmed,
      indent,
      isNegated: neg.isNegated,
      negationPrefix: neg.negationPrefix,
      isComment: false,
      stanzaPath: [...stack],
    });
  }

  return parsedLines;
}

interface IndentFrame {
  indent: number;
  header: string;
}

function parseIndentBlock(block: ExtractedBlock, vendor: Vendor): ParsedLine[] {
  const parsedLines: ParsedLine[] = [];
  const stack: IndentFrame[] = [];

  // Track the last active non-empty, non-comment line so we can push it onto
  // the stanza stack when the next active line is indented deeper.
  let pendingHeader: { indent: number; trimmed: string } | null = null;

  for (const item of block.lines) {
    const trimmed = item.raw.trim();
    const indent = measureIndent(item.raw);
    const comment = isCommentLine(trimmed);

    if (trimmed === '' || comment) {
      // Bare `!` at indent 0 is commonly a top-level section separator in Cisco IOS.
      const effectivePath =
        comment && trimmed === '!' && indent === 0 ? [] : stack.map((f) => f.header);
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: false,
        isComment: comment,
        stanzaPath: effectivePath,
      });
      if (comment && trimmed === '!' && indent === 0) {
        stack.length = 0;
        pendingHeader = null;
      }
      continue;
    }

    const neg = detectNegation(trimmed, vendor);

    // Explicit stanza terminator commands
    if (EXIT_ALL_RE.test(trimmed)) {
      const currentPath = stack.map((f) => f.header);
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: neg.isNegated,
        negationPrefix: neg.negationPrefix,
        isComment: false,
        stanzaPath: currentPath,
      });
      stack.length = 0;
      pendingHeader = null;
      continue;
    }

    if (EXIT_ONE_LEVEL_RE.test(trimmed)) {
      const currentPath = stack.map((f) => f.header);
      parsedLines.push({
        lineNumber: item.lineNumber,
        raw: item.raw,
        trimmed,
        indent,
        isNegated: neg.isNegated,
        negationPrefix: neg.negationPrefix,
        isComment: false,
        stanzaPath: currentPath,
      });
      if (stack.length > 0) stack.pop();
      pendingHeader = null;
      continue;
    }

    if (pendingHeader !== null) {
      if (indent > pendingHeader.indent) {
        stack.push({ indent: pendingHeader.indent, header: pendingHeader.trimmed });
      } else {
        while (stack.length > 0) {
          const top = stack[stack.length - 1];
          if (top && top.indent >= indent) {
            stack.pop();
          } else {
            break;
          }
        }
      }
    }

    const linePath = stack.map((f) => f.header);
    parsedLines.push({
      lineNumber: item.lineNumber,
      raw: item.raw,
      trimmed,
      indent,
      isNegated: neg.isNegated,
      negationPrefix: neg.negationPrefix,
      isComment: false,
      stanzaPath: linePath,
    });

    pendingHeader = { indent, trimmed };
  }

  return parsedLines;
}

/**
 * Reconstruct a tree of StanzaBlock entries from parsed lines using stanzaPath.
 */
function buildStanzaTree(lines: ParsedLine[]): StanzaBlock[] {
  const roots: StanzaBlock[] = [];
  const blockMap = new Map<string, StanzaBlock>();

  const ensureStanza = (path: string[], lineNumber: number): StanzaBlock => {
    const key = path.join('\u0000');
    const existing = blockMap.get(key);
    if (existing) {
      if (lineNumber > existing.endLine) existing.endLine = lineNumber;
      return existing;
    }

    const header = path[path.length - 1] ?? '';
    const block: StanzaBlock = {
      header,
      path: [...path],
      startLine: lineNumber,
      endLine: lineNumber,
      lines: [],
      children: [],
    };
    blockMap.set(key, block);

    if (path.length === 1) {
      roots.push(block);
    } else {
      const parent = ensureStanza(path.slice(0, -1), lineNumber);
      parent.children.push(block);
    }

    return block;
  };

  for (const line of lines) {
    if (line.stanzaPath.length === 0) continue;
    // Update ancestor line ranges and attach line to its immediate enclosing stanza.
    const stanza = ensureStanza(line.stanzaPath, line.lineNumber);
    stanza.lines.push(line);

    for (let depth = 1; depth < line.stanzaPath.length; depth++) {
      const ancestor = blockMap.get(line.stanzaPath.slice(0, depth).join('\u0000'));
      if (ancestor && line.lineNumber > ancestor.endLine) {
        ancestor.endLine = line.lineNumber;
      }
    }
  }

  return roots;
}

function isPureDropActionLine(trimmed: string): boolean {
  const lower = trimmed.toLowerCase();
  if (/^drop\b/.test(lower)) return true;
  if (/^police\b/.test(lower)) {
    // `conform-action transmit` permits traffic up to the rate limit, so it is NOT a pure drop classifier.
    if (/\bconform-action\s+transmit\b/.test(lower)) return false;
    if (/\bconform-action\s+drop\b/.test(lower)) return true;
    // Simplified forms such as `police 8000 ... drop` or `police rate ... drop`
    if (/\bdrop\b/.test(lower) && !/\btransmit\b/.test(lower)) return true;
  }
  return false;
}

function hasAnyDropActionLine(trimmed: string): boolean {
  const lower = trimmed.toLowerCase();
  return /^drop\b/.test(lower) || (/\bpolice\b/.test(lower) && /\bdrop\b/.test(lower));
}

/**
 * Build cross-reference indices for CoPP (policy-map -> class-map -> ACL),
 * prefix-lists, and route-maps so rules can make context-aware decisions.
 */
function buildConfigContext(lines: ParsedLine[]): ConfigContext {
  const accessLists = new Map<string, ParsedLine[]>();
  const prefixLists = new Map<string, ParsedLine[]>();
  const classMaps = new Map<string, ClassMapEntry>();
  const policyMaps = new Map<string, PolicyMapEntry>();
  const routeMaps = new Map<string, RouteMapEntry[]>();
  const dropClassifierAcls = new Set<string>();

  const ensureList = (map: Map<string, ParsedLine[]>, key: string): ParsedLine[] => {
    let arr = map.get(key);
    if (!arr) {
      arr = [];
      map.set(key, arr);
    }
    return arr;
  };

  for (const line of lines) {
    if (line.isComment || line.trimmed === '') continue;

    // 1. Named IP/IPv4/IPv6 Access-Lists (stanza header + child lines)
    const aclHeaderMatch =
      /^(?:ip|ipv4|ipv6)\s+access-list\s+(?:(?:extended|standard)\s+)?(\S+)/i.exec(
        line.stanzaPath[0] ?? line.trimmed,
      );
    if (aclHeaderMatch && aclHeaderMatch[1]) {
      const aclKey = aclHeaderMatch[1].toLowerCase();
      // Record child ACE lines (skip the header line itself unless single-line)
      if (line.stanzaPath.length > 0) {
        ensureList(accessLists, aclKey).push(line);
      } else if (!accessLists.has(aclKey)) {
        accessLists.set(aclKey, []);
      }
    }

    // Also handle numbered/classic inline `access-list <name|num> ...`
    const classicAclMatch = /^access-list\s+(\S+)\s+(?:permit|deny)\b/i.exec(line.trimmed);
    if (classicAclMatch && classicAclMatch[1]) {
      ensureList(accessLists, classicAclMatch[1].toLowerCase()).push(line);
    }

    // 2. Prefix-lists
    const prefixListMatch = /^(?:ip|ipv6)\s+prefix-list\s+(\S+)\s+/i.exec(line.trimmed);
    if (prefixListMatch && prefixListMatch[1] && !line.isNegated) {
      ensureList(prefixLists, prefixListMatch[1].toLowerCase()).push(line);
    }

    // 3. Class-maps
    const topStanza = line.stanzaPath[0] ?? '';
    const cmMatch =
      /^class-map\s+(?:type\s+\S+\s+)?(?:(?:match-all|match-any)\s+)?(\S+)/i.exec(
        topStanza || line.trimmed,
      );
    const cmName = cmMatch?.[1];
    if (cmName) {
      const cmKey = cmName.toLowerCase();
      let entry = classMaps.get(cmKey);
      if (!entry) {
        entry = { name: cmName, matchAcls: [], lines: [] };
        classMaps.set(cmKey, entry);
      }
      if (line.stanzaPath.length > 0 && !line.isNegated) {
        entry.lines.push(line);
        const matchAcl =
          /^match\s+(?:access-group(?:\s+(?:name|ipv4|ipv6))?|ip\s+address|access-list)\s+(\S+)/i.exec(
            line.trimmed,
          );
        if (matchAcl?.[1]) {
          entry.matchAcls.push(matchAcl[1]);
        }
      }
    }

    // 4. Policy-maps and nested classes
    const pmMatch = /^policy-map\s+(?:type\s+\S+\s+)?(\S+)/i.exec(topStanza || line.trimmed);
    if (pmMatch?.[1]) {
      const pmName = pmMatch[1];
      const pmKey = pmName.toLowerCase();
      let pmEntry = policyMaps.get(pmKey);
      if (!pmEntry) {
        pmEntry = { name: pmName, classes: [], lines: [] };
        policyMaps.set(pmKey, pmEntry);
      }

      if (line.stanzaPath.length > 0) {
        pmEntry.lines.push(line);
        const classStanza = line.stanzaPath[1] ?? '';
        const classMatch = /^class\s+(\S+)/i.exec(classStanza);
        if (classMatch?.[1]) {
          const className = classMatch[1];
          let clsEntry = pmEntry.classes.find(
            (c) => c.name.toLowerCase() === className.toLowerCase(),
          );
          if (!clsEntry) {
            clsEntry = {
              name: className,
              hasDropAction: false,
              isPureDropClassifier: false,
              lines: [],
            };
            pmEntry.classes.push(clsEntry);
          }
          clsEntry.lines.push(line);
          if (!line.isNegated) {
            if (hasAnyDropActionLine(line.trimmed)) {
              clsEntry.hasDropAction = true;
            }
            if (isPureDropActionLine(line.trimmed)) {
              clsEntry.isPureDropClassifier = true;
            }
          }
        }
      }
    }

    // 5. Route-maps
    const rmMatch = /^route-map\s+(\S+)\s+(permit|deny)(?:\s+(\d+))?/i.exec(
      topStanza || line.trimmed,
    );
    if (rmMatch?.[1] && rmMatch[2]) {
      const rmName = rmMatch[1];
      const rmAction = rmMatch[2].toLowerCase() as 'permit' | 'deny';
      const rmSeq = rmMatch[3] ? Number.parseInt(rmMatch[3], 10) : undefined;
      const rmKey = rmName.toLowerCase();

      let entries = routeMaps.get(rmKey);
      if (!entries) {
        entries = [];
        routeMaps.set(rmKey, entries);
      }

      let current = entries.find(
        (e) => e.action === rmAction && e.sequence === rmSeq,
      );
      if (!current) {
        current = {
          name: rmName,
          action: rmAction,
          sequence: rmSeq,
          matchedPrefixLists: [],
          matchedAcls: [],
          lines: [],
        };
        entries.push(current);
      }

      if (line.stanzaPath.length > 0 && !line.isNegated) {
        current.lines.push(line);
        const matchPl =
          /^match\s+(?:ip|ipv6)\s+address\s+prefix-list\s+(.+)$/i.exec(line.trimmed);
        if (matchPl?.[1]) {
          for (const pl of matchPl[1].trim().split(/\s+/)) {
            if (pl) current.matchedPrefixLists.push(pl);
          }
        } else {
          const matchAcl = /^match\s+(?:ip|ipv6)\s+address\s+(.+)$/i.exec(line.trimmed);
          if (matchAcl?.[1]) {
            for (const acl of matchAcl[1].trim().split(/\s+/)) {
              if (acl) current.matchedAcls.push(acl);
            }
          }
        }
      }
    }
  }

  // Link policy-map -> class-map -> ACL for pure drop classifiers
  for (const pm of policyMaps.values()) {
    for (const cls of pm.classes) {
      if (!cls.isPureDropClassifier) continue;
      const cm = classMaps.get(cls.name.toLowerCase());
      if (!cm) continue;
      for (const aclName of cm.matchAcls) {
        dropClassifierAcls.add(aclName.toLowerCase());
      }
    }
  }

  return {
    accessLists,
    prefixLists,
    classMaps,
    policyMaps,
    routeMaps,
    dropClassifierAcls,
  };
}

/**
 * Helper to check whether a given ACL is linked to a pure drop-classifier action
 * via policy-map -> class-map -> access-list (CoPP anti-FP support).
 */
export function isAclUsedAsDropClassifier(config: ParsedConfig, aclName: string): boolean {
  return config.context.dropClassifierAcls.has(aclName.toLowerCase());
}

/**
 * Parse raw CLI or Markdown input into a structured ParsedConfig.
 */
export function parseConfig(
  content: string,
  options: { vendor?: VendorInput; inputMode?: InputMode } = {},
): ParsedConfig {
  const { inputMode, blocks } = extractCliBlocks(content, options.inputMode ?? 'auto');
  const extractedText = joinExtractedBlocks(blocks);
  const vendor = detectVendor(extractedText, options.vendor ?? 'auto');

  const lines: ParsedLine[] = [];
  for (const block of blocks) {
    const blockLines =
      vendor === 'juniper-junos'
        ? parseJunosBraceBlock(block, vendor)
        : parseIndentBlock(block, vendor);
    lines.push(...blockLines);
  }

  const stanzas = buildStanzaTree(lines);
  const context = buildConfigContext(lines);

  return {
    vendor,
    inputMode,
    rawContent: content,
    blocks,
    lines,
    stanzas,
    context,
  };
}
