import type {
  ExtractedBlock,
  ExtractedLine,
  InputMode,
  ResolvedInputMode,
  Vendor,
  VendorInput,
} from './types.js';

/**
 * Allowed fenced code block language tags considered CLI configuration
 * per docs/004-implementation-contract.md §2.2.
 * Empty string ('') is also allowed.
 */
export const CLI_LANGUAGE_TAGS: ReadonlySet<string> = new Set([
  'cli',
  'cfg',
  'conf',
  'config',
  'cisco',
  'ios',
  'iosxr',
  'ios-xr',
  'nxos',
  'junos',
  'juniper',
  'vrp',
  'huawei',
  'text',
  'txt',
  'plaintext',
  'routeros',
  'network',
]);

const FENCE_OPEN_RE = /^ {0,3}(`{3,}|~{3,})(.*)$/;

function normalizeLineEndings(content: string): string {
  return content.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function isClosingFence(line: string, fenceChar: string, fenceLength: number): boolean {
  const escapedChar = fenceChar === '`' ? '`' : '~';
  const closeRe = new RegExp(`^ {0,3}${escapedChar}{${fenceLength},}[ \\t]*$`);
  return closeRe.test(line);
}

/**
 * Detect whether input should be parsed as 'markdown' or 'raw-cli'.
 * Auto-detection checks for at least one fenced code block line (``` or ~~~).
 */
export function detectInputMode(
  content: string,
  inputMode: InputMode = 'auto',
): ResolvedInputMode {
  if (inputMode === 'raw-cli' || inputMode === 'markdown') {
    return inputMode;
  }

  const lines = normalizeLineEndings(content).split('\n');
  for (const line of lines) {
    const match = FENCE_OPEN_RE.exec(line);
    if (!match) continue;
    const fence = match[1];
    const info = match[2] ?? '';
    // Backtick info strings cannot contain backticks (CommonMark §4.5), which also
    // prevents matching inline triple-backtick spans inside prose lines.
    if (fence && fence[0] === '`' && info.includes('`')) {
      continue;
    }
    return 'markdown';
  }

  return 'raw-cli';
}

/**
 * Extract CLI code blocks from raw CLI text or Markdown LLM responses.
 * Preserves 1-based original line numbers for every extracted line.
 * In markdown mode, prose, inline code, tables, and non-CLI language blocks are ignored.
 */
export function extractCliBlocks(
  content: string,
  inputMode: InputMode = 'auto',
): { inputMode: ResolvedInputMode; blocks: ExtractedBlock[] } {
  const resolvedMode = detectInputMode(content, inputMode);
  const rawLines = normalizeLineEndings(content).split('\n');

  if (resolvedMode === 'raw-cli') {
    const lines: ExtractedLine[] = rawLines.map((raw, idx) => ({
      lineNumber: idx + 1,
      raw,
    }));
    const block: ExtractedBlock = {
      language: 'raw-cli',
      startLine: 1,
      endLine: rawLines.length,
      lines,
    };
    return { inputMode: resolvedMode, blocks: [block] };
  }

  const blocks: ExtractedBlock[] = [];
  let inFence = false;
  let fenceChar = '';
  let fenceLength = 0;
  let language = '';
  let startLine = 0;
  let collected: ExtractedLine[] = [];

  const flushIfCli = (endLine: number): void => {
    if (language === '' || CLI_LANGUAGE_TAGS.has(language)) {
      blocks.push({
        language,
        startLine,
        endLine,
        lines: collected,
      });
    }
    inFence = false;
    fenceChar = '';
    fenceLength = 0;
    language = '';
    startLine = 0;
    collected = [];
  };

  for (let idx = 0; idx < rawLines.length; idx++) {
    const line = rawLines[idx] ?? '';
    const lineNumber = idx + 1;

    if (!inFence) {
      const openMatch = FENCE_OPEN_RE.exec(line);
      if (openMatch) {
        const fence = openMatch[1];
        const info = (openMatch[2] ?? '').trim();
        if (fence && !(fence[0] === '`' && info.includes('`'))) {
          inFence = true;
          fenceChar = fence[0] ?? '`';
          fenceLength = fence.length;
          const firstToken = info.split(/\s+/)[0] ?? '';
          language = firstToken.toLowerCase();
          startLine = lineNumber + 1;
          collected = [];
        }
      }
      continue;
    }

    if (isClosingFence(line, fenceChar, fenceLength)) {
      flushIfCli(Math.max(startLine, lineNumber - 1));
      continue;
    }

    collected.push({ lineNumber, raw: line });
  }

  // Handle unclosed fence at EOF per CommonMark.
  if (inFence) {
    flushIfCli(rawLines.length);
  }

  return { inputMode: resolvedMode, blocks };
}

/**
 * Extract plain CLI text from extracted blocks (used for vendor detection).
 */
export function joinExtractedBlocks(blocks: ExtractedBlock[]): string {
  return blocks
    .map((block) => block.lines.map((l) => l.raw).join('\n'))
    .join('\n');
}

/**
 * Deterministic 6-step vendor detection matching docs/004-implementation-contract.md §2.3:
 * 1. juniper-junos
 * 2. huawei-vrp
 * 3. cisco-ios-xr
 * 4. cisco-nxos
 * 5. cisco-ios
 * 6. generic
 */
export function detectVendor(text: string, requestedVendor: VendorInput = 'auto'): Vendor {
  if (requestedVendor !== 'auto') {
    return requestedVendor;
  }

  // 1. juniper-junos
  const hasIosXrMarker =
    /\b(?:route-policy\b|end-policy\b|prefix-set\b|Bundle-Ether|router\s+bgp\b)/i.test(text);
  if (
    /\b(?:set\s+protocols|set\s+interfaces|set\s+security|delete\s+protocols)\b/i.test(text) ||
    /\bprotocols\s*\{\s*[\s\S]*?\bbgp\s*\{/i.test(text) ||
    (!hasIosXrMarker && /\bcommit\s+confirmed\b/i.test(text))
  ) {
    return 'juniper-junos';
  }

  // 2. huawei-vrp
  if (
    /(?:^|\n)\s*(?:sysname\s+|display\s+|undo\s+)/i.test(text) ||
    /\binterface\s+(?:GigabitEthernet0\/0\/|Eth-Trunk)/i.test(text) ||
    /\b(?:stp\s+disable|snmp-agent)\b/i.test(text)
  ) {
    return 'huawei-vrp';
  }

  // 3. cisco-ios-xr
  if (
    /\b(?:route-policy\s+|end-policy\b|prefix-set\s+|Bundle-Ether|ipv4\s+access-list\s+)/i.test(
      text,
    ) ||
    (/\baddress-family\s+ipv4\s+unicast\b/i.test(text) &&
      /\bcommit(?:\s+confirmed)?\b/i.test(text))
  ) {
    return 'cisco-ios-xr';
  }

  // 4. cisco-nxos
  if (
    /\b(?:feature\s+bgp|feature\s+nv\s+overlay|nv\s+overlay\s+evpn|interface\s+Ethernet1\/|interface\s+nve\b|vpc\s+domain\b)/i.test(
      text,
    )
  ) {
    return 'cisco-nxos';
  }

  // 5. cisco-ios
  if (
    /\b(?:router\s+bgp\s+|ip\s+access-list\s+|ip\s+prefix-list\s+|route-map\s+|switchport\s+|line\s+vty\s+|snmp-server\s+|spanning-tree\s+)/i.test(
      text,
    )
  ) {
    return 'cisco-ios';
  }

  // 6. generic fallback
  return 'generic';
}
