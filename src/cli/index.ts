#!/usr/bin/env node
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAuditRecord } from '../engine/audit.js';
import { auditDiffWithBuiltinRules } from '../engine/diff.js';
import { PolicyValidationError, loadPolicyFromFile } from '../engine/policy.js';
import { TOOL_VERSION, startStdioServer } from '../mcp/server.js';
import { detectInputMode } from '../parser/extractor.js';
import type {
  Decision,
  DiffAuditResult,
  EvaluationResult,
  InputMode,
  LoadedPolicy,
  RuleDomain,
  Severity,
  VendorInput,
} from '../parser/types.js';
import { RULE_EXAMPLES } from '../rules/examples.js';
import {
  BUILTIN_RULE_IDS,
  evaluateWithBuiltinRules,
  getRuleById,
  listRules,
} from '../rules/index.js';

const VALID_VENDORS = new Set<string>([
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
  'auto',
]);
const VALID_INPUT_MODES = new Set<string>(['raw-cli', 'markdown', 'auto']);
const VALID_FORMATS = new Set<string>(['json', 'md', 'text']);
const VALID_DOMAINS = new Set<string>(['BGP', 'L2', 'SEC', 'OPS']);
const VALID_SEVERITIES = new Set<string>(['CRITICAL', 'HIGH', 'MEDIUM']);

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin?: () => string;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  readStdin: () => readFileSync(0, 'utf8'),
};

function decisionExitCode(decision: Decision): number {
  switch (decision) {
    case 'BLOCK_SAFETY_FAIL':
      return 2;
    case 'REQUIRE_APPROVAL':
      return 3;
    case 'WARN':
    case 'ALLOW':
      return 0;
  }
}

function usage(): string {
  return [
    'net-agent-guard v' + TOOL_VERSION,
    '',
    'Usage:',
    '  net-agent-guard check <file|-> [--vendor <v>] [--input-mode <raw-cli|markdown|auto>] [--strict] [--policy <path>] [--format json|md|text] [--audit-log <path>]',
    '  net-agent-guard audit-diff <before-file> <after-file> [--vendor <v>] [--strict] [--policy <path>] [--format json|md|text] [--audit-log <path>]',
    '  net-agent-guard rules [--domain <bgp|l2|sec|ops>] [--severity <CRITICAL|HIGH|MEDIUM>] [--explain <ruleId>] [--format json|md|text]',
    '  net-agent-guard mcp [--policy <path>]',
    '',
    'Exit codes: 0 (ALLOW/WARN), 1 (CLI/policy error), 2 (BLOCK_SAFETY_FAIL), 3 (REQUIRE_APPROVAL)',
    '',
  ].join('\n');
}

function formatEvaluationMarkdown(result: EvaluationResult | DiffAuditResult): string {
  const lines: string[] = [
    `## net-agent-guard verdict: \`${result.decision}\``,
    '',
    `- **Risk Tier**: \`${result.riskTier}\``,
    `- **Vendor**: \`${result.vendor}\``,
    `- **Safety Fails (CRITICAL)**: ${result.safetyFailCount}`,
    `- **Audit Hash**: \`${result.auditHash}\``,
    `- **Elapsed**: ${result.elapsedMs}ms`,
  ];

  if ('addedLines' in result) {
    lines.push(
      `- **Diff Lines**: +${result.addedLines} / -${result.removedLines}`,
      `- **Pre-existing Violations**: ${result.preExistingViolationCount}`,
    );
  }

  lines.push('', `> ${result.summary}`, '');

  if (result.violations.length === 0) {
    lines.push('No safety violations detected.');
    return lines.join('\n') + '\n';
  }

  lines.push(
    '| Severity | Rule | Line | Snippet | Remediation |',
    '| :---: | :---: | :---: | :--- | :--- |',
  );
  for (const v of result.violations) {
    const safeSnippet = v.snippet.replace(/\|/g, '\\|');
    const safeRem = v.remediation.replace(/\|/g, '\\|');
    lines.push(`| ${v.severity} | \`${v.ruleId}\` | ${v.line} | \`${safeSnippet}\` | ${safeRem} |`);
  }

  return lines.join('\n') + '\n';
}

function formatEvaluationText(result: EvaluationResult | DiffAuditResult): string {
  const lines: string[] = [
    `[${result.decision}] tier=${result.riskTier} vendor=${result.vendor} critical=${result.safetyFailCount} hash=${result.auditHash.slice(0, 12)} (${result.elapsedMs}ms)`,
    result.summary,
  ];
  for (const v of result.violations) {
    lines.push(
      `  - ${v.severity} ${v.ruleId} (line ${v.line}): ${v.snippet}`,
      `    fix: ${v.remediation}`,
    );
  }
  return lines.join('\n') + '\n';
}

function formatResult(
  result: EvaluationResult | DiffAuditResult,
  format: string,
): string {
  if (format === 'json') return JSON.stringify(result, null, 2) + '\n';
  if (format === 'md') return formatEvaluationMarkdown(result);
  return formatEvaluationText(result);
}

function writeAuditLogFile(
  filePath: string,
  result: EvaluationResult,
  inputMode: InputMode,
): void {
  const record = createAuditRecord({
    result,
    inputMode,
    toolVersion: TOOL_VERSION,
  });
  mkdirSync(dirname(resolve(filePath)), { recursive: true });
  writeFileSync(filePath, JSON.stringify(record, null, 2) + '\n', 'utf8');
}

interface ParsedArgs {
  positionals: string[];
  flags: Map<string, string | boolean>;
}

function parseFlags(args: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < args.length; i++) {
    const token = args[i] ?? '';
    if (token === '--strict' || token === '--help' || token === '-h' || token === '--version' || token === '-v') {
      flags.set(token.replace(/^-+/, ''), true);
      continue;
    }
    if (token.startsWith('--')) {
      const name = token.slice(2);
      const next = args[i + 1];
      if (next === undefined || next.startsWith('--')) {
        throw new Error(`Missing value for flag --${name}`);
      }
      flags.set(name, next);
      i += 1;
      continue;
    }
    positionals.push(token);
  }

  return { positionals, flags };
}

function readOptionalPolicy(policyPath: string | undefined): LoadedPolicy | undefined {
  if (!policyPath) return undefined;
  return loadPolicyFromFile(policyPath, BUILTIN_RULE_IDS);
}

export async function runCli(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    io.stdout(usage());
    return 0;
  }

  if (argv[0] === '--version' || argv[0] === '-v') {
    io.stdout(`${TOOL_VERSION}\n`);
    return 0;
  }

  const command = argv[0];
  let parsed: ParsedArgs;
  try {
    parsed = parseFlags(argv.slice(1));
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }

  const getString = (key: string): string | undefined => {
    const v = parsed.flags.get(key);
    return typeof v === 'string' ? v : undefined;
  };
  const strict = parsed.flags.get('strict') === true;
  const format = getString('format') ?? 'text';
  if (!VALID_FORMATS.has(format)) {
    io.stderr(`Error: Invalid --format '${format}'. Expected json, md, or text.\n`);
    return 1;
  }

  let policy: LoadedPolicy | undefined;
  try {
    policy = readOptionalPolicy(getString('policy'));
  } catch (err) {
    if (err instanceof PolicyValidationError) {
      io.stderr(`Policy error: ${err.message}\n`);
    } else {
      io.stderr(`Error loading policy: ${err instanceof Error ? err.message : String(err)}\n`);
    }
    return 1;
  }

  if (command === 'check') {
    const target = parsed.positionals[0];
    if (!target) {
      io.stderr('Error: check requires a file path or "-".\n');
      return 1;
    }

    const vendorArg = getString('vendor');
    if (vendorArg && !VALID_VENDORS.has(vendorArg)) {
      io.stderr(`Error: Invalid --vendor '${vendorArg}'.\n`);
      return 1;
    }

    const inputModeArg = getString('input-mode') ?? 'auto';
    if (!VALID_INPUT_MODES.has(inputModeArg)) {
      io.stderr(`Error: Invalid --input-mode '${inputModeArg}'.\n`);
      return 1;
    }

    let content: string;
    try {
      content = target === '-' ? (io.readStdin?.() ?? '') : readFileSync(target, 'utf8');
    } catch (err) {
      io.stderr(`Error reading '${target}': ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    const result = evaluateWithBuiltinRules(
      {
        content,
        vendor: vendorArg as VendorInput | undefined,
        inputMode: inputModeArg as InputMode,
        strict: strict ? true : undefined,
      },
      policy,
    );

    const auditLogPath = getString('audit-log');
    if (auditLogPath) {
      try {
        writeAuditLogFile(auditLogPath, result, detectInputMode(content, inputModeArg as InputMode));
      } catch (err) {
        io.stderr(`Error writing audit log '${auditLogPath}': ${err instanceof Error ? err.message : String(err)}\n`);
        return 1;
      }
    }

    io.stdout(formatResult(result, format));
    return decisionExitCode(result.decision);
  }

  if (command === 'audit-diff') {
    const beforeFile = parsed.positionals[0];
    const afterFile = parsed.positionals[1];
    if (!beforeFile || !afterFile) {
      io.stderr('Error: audit-diff requires <before-file> <after-file>.\n');
      return 1;
    }

    const vendorArg = getString('vendor');
    if (vendorArg && !VALID_VENDORS.has(vendorArg)) {
      io.stderr(`Error: Invalid --vendor '${vendorArg}'.\n`);
      return 1;
    }

    let beforeContent: string;
    let afterContent: string;
    try {
      beforeContent = readFileSync(beforeFile, 'utf8');
      afterContent = readFileSync(afterFile, 'utf8');
    } catch (err) {
      io.stderr(`Error reading diff input: ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    const result = auditDiffWithBuiltinRules(
      {
        before: beforeContent,
        after: afterContent,
        vendor: vendorArg as VendorInput | undefined,
        strict: strict ? true : undefined,
      },
      policy,
    );

    const auditLogPath = getString('audit-log');
    if (auditLogPath) {
      try {
        writeAuditLogFile(auditLogPath, result, 'raw-cli');
      } catch (err) {
        io.stderr(`Error writing audit log '${auditLogPath}': ${err instanceof Error ? err.message : String(err)}\n`);
        return 1;
      }
    }

    io.stdout(formatResult(result, format));
    return decisionExitCode(result.decision);
  }

  if (command === 'rules') {
    const explainId = getString('explain');
    if (explainId) {
      const rule = getRuleById(explainId);
      if (!rule) {
        io.stderr(`Error: Unknown ruleId '${explainId}'.\n`);
        return 1;
      }
      const examples = RULE_EXAMPLES[rule.id] ?? { unsafeExample: '', safeExample: '' };
      const payload = {
        ruleId: rule.id,
        domain: rule.domain,
        severity: rule.severity,
        title: rule.title,
        description: rule.description,
        vendors: rule.vendors,
        remediation: rule.remediation ?? '',
        unsafeExample: examples.unsafeExample,
        safeExample: examples.safeExample,
      };
      if (format === 'json') {
        io.stdout(JSON.stringify(payload, null, 2) + '\n');
      } else {
        io.stdout(
          [
            `## ${rule.id} (${rule.severity}) — ${rule.title}`,
            '',
            rule.description,
            '',
            `**Remediation**: ${rule.remediation ?? ''}`,
            '',
            '**Unsafe example**:',
            '```cli',
            examples.unsafeExample,
            '```',
            '',
            '**Safe example**:',
            '```cli',
            examples.safeExample,
            '```',
            '',
          ].join('\n'),
        );
      }
      return 0;
    }

    const domainArg = getString('domain');
    if (domainArg && !VALID_DOMAINS.has(domainArg.toUpperCase())) {
      io.stderr(`Error: Invalid --domain '${domainArg}'.\n`);
      return 1;
    }

    const severityArg = getString('severity');
    if (severityArg && !VALID_SEVERITIES.has(severityArg.toUpperCase())) {
      io.stderr(`Error: Invalid --severity '${severityArg}'.\n`);
      return 1;
    }

    const rules = listRules({
      domain: domainArg ? (domainArg.toUpperCase() as RuleDomain) : undefined,
      severity: severityArg ? (severityArg.toUpperCase() as Severity) : undefined,
    }).map((r) => ({
      id: r.id,
      domain: r.domain,
      severity: r.severity,
      title: r.title,
      description: r.description,
      vendors: r.vendors,
    }));

    if (format === 'json') {
      io.stdout(JSON.stringify({ count: rules.length, rules }, null, 2) + '\n');
    } else if (format === 'md') {
      const lines = ['| ID | Domain | Severity | Title |', '| :---: | :---: | :---: | :--- |'];
      for (const r of rules) {
        lines.push(`| \`${r.id}\` | ${r.domain} | ${r.severity} | ${r.title} |`);
      }
      io.stdout(lines.join('\n') + '\n');
    } else {
      io.stdout(
        rules.map((r) => `${r.id.padEnd(8)} ${r.severity.padEnd(8)} ${r.domain.padEnd(4)} ${r.title}`).join('\n') +
          '\n',
      );
    }
    return 0;
  }

  if (command === 'mcp') {
    await startStdioServer({ policy });
    return 0;
  }

  io.stderr(`Error: Unknown command '${command}'. Run --help for usage.\n`);
  return 1;
}

function resolveRealPath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
}

const isDirectEntry =
  process.argv[1] !== undefined &&
  resolveRealPath(fileURLToPath(import.meta.url)) === resolveRealPath(process.argv[1]);

if (isDirectEntry) {
  runCli(process.argv.slice(2))
    .then((code) => {
      if (process.argv[2] !== 'mcp' || code !== 0) {
        process.exitCode = code;
      }
    })
    .catch((err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
