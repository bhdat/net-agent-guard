import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { auditDiffWithBuiltinRules } from '../engine/diff.js';
import { classifyCommandRisk } from '../engine/evaluator.js';
import type { LoadedPolicy, RuleDomain } from '../parser/types.js';
import { RULE_EXAMPLES } from '../rules/examples.js';
import {
  BUILTIN_RULES,
  evaluateWithBuiltinRules,
  getRuleById,
  listRules,
} from '../rules/index.js';

export const TOOL_VERSION = '0.1.0';

const vendorInputSchema = z.enum([
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
  'auto',
]);

const inputModeSchema = z.enum(['raw-cli', 'markdown', 'auto']);

export interface NetAgentGuardServerOptions {
  policy?: LoadedPolicy;
  version?: string;
}

function jsonContent(payload: unknown) {
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

/**
 * Create a configured MCP Server exposing the 5 net-agent-guard tools
 * defined in docs/003-architecture-and-mvp-roadmap.md §4.1.
 */
export function createNetAgentGuardServer(
  options: NetAgentGuardServerOptions = {},
): McpServer {
  const server = new McpServer({
    name: 'net-agent-guard',
    version: options.version ?? TOOL_VERSION,
  });

  // 1. validate_config
  server.registerTool(
    'validate_config',
    {
      title: 'Validate Network Configuration',
      description:
        'Deterministically inspect raw CLI or Markdown LLM-generated network config against 20 safety rules and return a Decision Gate verdict with SHA-256 audit hash.',
      inputSchema: {
        content: z.string().describe('Raw CLI configuration or Markdown response text'),
        vendor: vendorInputSchema.optional().describe('Target vendor or auto-detect'),
        inputMode: inputModeSchema.optional().describe('raw-cli, markdown, or auto'),
        strict: z
          .boolean()
          .optional()
          .describe('When true, MEDIUM violations escalate WARN to REQUIRE_APPROVAL'),
      },
    },
    async ({ content, vendor, inputMode, strict }) => {
      const result = evaluateWithBuiltinRules(
        { content, vendor, inputMode, strict },
        options.policy,
      );
      return jsonContent(result);
    },
  );

  // 2. audit_diff
  server.registerTool(
    'audit_diff',
    {
      title: 'Audit Configuration Diff',
      description:
        'Compare before and after network configs to report newly introduced violations and destructive removals (default route loss, eBGP policy removal, VLAN shrinkage, VTY ACL removal).',
      inputSchema: {
        before: z.string().describe('Existing baseline configuration'),
        after: z.string().describe('Proposed target configuration'),
        vendor: vendorInputSchema.optional().describe('Target vendor or auto-detect'),
        strict: z
          .boolean()
          .optional()
          .describe('When true, MEDIUM violations escalate WARN to REQUIRE_APPROVAL'),
      },
    },
    async ({ before, after, vendor, strict }) => {
      const result = auditDiffWithBuiltinRules(
        { before, after, vendor, strict },
        options.policy,
      );
      return jsonContent(result);
    },
  );

  // 3. classify_command_risk
  server.registerTool(
    'classify_command_risk',
    {
      title: 'Classify Command Risk',
      description:
        'Classify a single network CLI command into read, propose, mutate, or blocked risk tier.',
      inputSchema: {
        command: z.string().describe('Single CLI command or short snippet'),
        vendor: vendorInputSchema.optional().describe('Target vendor or auto-detect'),
      },
    },
    async ({ command, vendor }) => {
      const result = classifyCommandRisk(
        command,
        vendor ?? options.policy?.config.defaults.vendor ?? 'auto',
        BUILTIN_RULES,
        options.policy,
      );
      return jsonContent(result);
    },
  );

  // 4. list_rules
  server.registerTool(
    'list_rules',
    {
      title: 'List Safety Rules',
      description: 'List built-in net-agent-guard safety rules with optional domain/severity filters.',
      inputSchema: {
        domain: z
          .enum(['bgp', 'l2', 'sec', 'ops', 'BGP', 'L2', 'SEC', 'OPS'])
          .optional()
          .describe('Filter by rule domain (bgp, l2, sec, ops)'),
        severity: z
          .enum(['CRITICAL', 'HIGH', 'MEDIUM'])
          .optional()
          .describe('Filter by severity'),
      },
    },
    async ({ domain, severity }) => {
      const rules = listRules({
        domain: domain ? (domain.toUpperCase() as RuleDomain) : undefined,
        severity,
      }).map((r) => ({
        id: r.id,
        domain: r.domain,
        severity: r.severity,
        title: r.title,
        description: r.description,
        vendors: r.vendors,
      }));
      return jsonContent({ count: rules.length, rules });
    },
  );

  // 5. explain_rule
  server.registerTool(
    'explain_rule',
    {
      title: 'Explain Safety Rule',
      description:
        'Return detailed production impact, remediation guidance, and unsafe vs. safe examples for a specific rule ID.',
      inputSchema: {
        ruleId: z.string().describe('Rule identifier such as BGP-001 or L2-001'),
      },
    },
    async ({ ruleId }) => {
      const rule = getRuleById(ruleId);
      if (!rule) {
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `Unknown ruleId: '${ruleId}'. Use list_rules to inspect valid IDs.`,
            },
          ],
        };
      }
      const examples = RULE_EXAMPLES[rule.id] ?? {
        unsafeExample: '',
        safeExample: '',
      };
      return jsonContent({
        ruleId: rule.id,
        domain: rule.domain,
        severity: rule.severity,
        title: rule.title,
        description: rule.description,
        vendors: rule.vendors,
        remediation: rule.remediation ?? '',
        unsafeExample: examples.unsafeExample,
        safeExample: examples.safeExample,
      });
    },
  );

  return server;
}

/**
 * Start the net-agent-guard MCP Server over stdio transport.
 * Note: NEVER write diagnostic logs to stdout; stdout is reserved for JSON-RPC.
 */
export async function startStdioServer(
  options: NetAgentGuardServerOptions = {},
): Promise<McpServer> {
  const server = createNetAgentGuardServer(options);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}
