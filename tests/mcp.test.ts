import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createNetAgentGuardServer } from '../src/mcp/server.js';

function parseToolJson(result: Awaited<ReturnType<Client['callTool']>>): Record<string, unknown> {
  const content = result.content as Array<{ type: string; text?: string }>;
  const text = content.find((c) => c.type === 'text')?.text ?? '';
  return JSON.parse(text) as Record<string, unknown>;
}

describe('MCP server (5 tools via InMemoryTransport)', () => {
  let client: Client;
  let cleanup: () => Promise<void>;

  beforeAll(async () => {
    const server = createNetAgentGuardServer();
    client = new Client({ name: 'test-client', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    cleanup = async () => {
      await client.close();
      await server.close();
    };
  });

  afterAll(async () => {
    await cleanup();
  });

  it('exposes exactly 5 tools matching docs/003 §4.1', async () => {
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual([
      'audit_diff',
      'classify_command_risk',
      'explain_rule',
      'list_rules',
      'validate_config',
    ]);
  });

  it('validate_config blocks CRITICAL violations and allows CoPP drop-classifier', async () => {
    const bad = parseToolJson(
      await client.callTool({
        name: 'validate_config',
        arguments: {
          content: 'interface Ethernet1/3\n spanning-tree bpdufilter enable',
          vendor: 'cisco-nxos',
        },
      }),
    );
    expect(bad.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(bad.safetyFailCount).toBe(1);

    const dropClassifier = parseToolJson(
      await client.callTool({
        name: 'validate_config',
        arguments: {
          content: [
            'ip access-list extended ACL-COPP-UNDESIRABLE',
            ' permit ip any any',
            'class-map match-all CM-COPP-UNDESIRABLE',
            ' match access-group name ACL-COPP-UNDESIRABLE',
            'policy-map PM-COPP',
            ' class CM-COPP-UNDESIRABLE',
            '  police 8000 conform-action drop exceed-action drop',
          ].join('\n'),
          vendor: 'cisco-ios',
        },
      }),
    );
    expect(dropClassifier.decision).toBe('ALLOW');
    expect(dropClassifier.safetyFailCount).toBe(0);
  });

  it('audit_diff detects removed default route as BLOCK_SAFETY_FAIL', async () => {
    const res = parseToolJson(
      await client.callTool({
        name: 'audit_diff',
        arguments: {
          before: 'ip route 0.0.0.0 0.0.0.0 192.0.2.1',
          after: 'hostname R1',
          vendor: 'cisco-ios',
        },
      }),
    );
    expect(res.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(res.removedLines).toBe(1);
    expect(res.addedLines).toBe(1);
  });

  it('classify_command_risk distinguishes read / mutate / blocked', async () => {
    const read = parseToolJson(
      await client.callTool({
        name: 'classify_command_risk',
        arguments: { command: 'show bgp summary' },
      }),
    );
    expect(read.riskTier).toBe('read');
    expect(read.requiresApproval).toBe(false);

    const blocked = parseToolJson(
      await client.callTool({
        name: 'classify_command_risk',
        arguments: { command: 'write erase', vendor: 'cisco-ios' },
      }),
    );
    expect(blocked.riskTier).toBe('blocked');
    expect(blocked.requiresApproval).toBe(true);
  });

  it('list_rules returns 20 rules and filters by domain/severity', async () => {
    const all = parseToolJson(
      await client.callTool({ name: 'list_rules', arguments: {} }),
    );
    expect(all.count).toBe(20);

    const bgp = parseToolJson(
      await client.callTool({
        name: 'list_rules',
        arguments: { domain: 'bgp', severity: 'CRITICAL' },
      }),
    );
    expect(bgp.count).toBe(4);
  });

  it('explain_rule returns examples for valid ruleId and isError=true for unknown ruleId', async () => {
    const ok = parseToolJson(
      await client.callTool({
        name: 'explain_rule',
        arguments: { ruleId: 'BGP-001' },
      }),
    );
    expect(ok.ruleId).toBe('BGP-001');
    expect(String(ok.unsafeExample)).toContain('deny 0.0.0.0/0');
    expect(String(ok.safeExample)).toContain('permit 10');

    const bad = await client.callTool({
      name: 'explain_rule',
      arguments: { ruleId: 'DOES-NOT-EXIST' },
    });
    expect(bad.isError).toBe(true);
  });
});
