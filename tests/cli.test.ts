import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';

function makeBufferIo(stdinData = '') {
  let out = '';
  let err = '';
  return {
    io: {
      stdout: (text: string) => {
        out += text;
      },
      stderr: (text: string) => {
        err += text;
      },
      readStdin: () => stdinData,
    },
    get stdout() {
      return out;
    },
    get stderr() {
      return err;
    },
  };
}

describe('CLI (runCli)', () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'net-agent-guard-cli-'));
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('exits 0 for ALLOW and writes schemaVersion 1.0 AuditRecord with --audit-log', async () => {
    const file = join(tmpDir, 'safe.cfg');
    const auditFile = join(tmpDir, 'audit.json');
    writeFileSync(file, 'show bgp summary\n', 'utf8');

    const buf = makeBufferIo();
    const code = await runCli(
      ['check', file, '--format', 'json', '--audit-log', auditFile],
      buf.io,
    );

    expect(code).toBe(0);
    const parsed = JSON.parse(buf.stdout) as { decision: string; riskTier: string };
    expect(parsed.decision).toBe('ALLOW');
    expect(parsed.riskTier).toBe('read');

    const audit = JSON.parse(readFileSync(auditFile, 'utf8')) as {
      schemaVersion: string;
      decision: string;
      auditHash: string;
      toolVersion: string;
    };
    expect(audit.schemaVersion).toBe('1.0');
    expect(audit.decision).toBe('ALLOW');
    expect(audit.auditHash).toMatch(/^[0-9a-f]{64}$/);
    expect(audit.toolVersion).toBe('0.1.0');
  });

  it('exits 2 for BLOCK_SAFETY_FAIL and supports --format md', async () => {
    const file = join(tmpDir, 'bad.cfg');
    writeFileSync(file, 'interface Ethernet1/1\n spanning-tree bpdufilter enable\n', 'utf8');

    const buf = makeBufferIo();
    const code = await runCli(
      ['check', file, '--vendor', 'cisco-nxos', '--format', 'md'],
      buf.io,
    );
    expect(code).toBe(2);
    expect(buf.stdout).toContain('BLOCK_SAFETY_FAIL');
    expect(buf.stdout).toContain('L2-001');
  });

  it('exits 0 for MEDIUM warning without --strict and 3 with --strict', async () => {
    const file = join(tmpDir, 'warn.cfg');
    writeFileSync(file, 'commit\n', 'utf8');

    const bufWarn = makeBufferIo();
    const warnCode = await runCli(
      ['check', file, '--vendor', 'cisco-ios-xr', '--format', 'json'],
      bufWarn.io,
    );
    expect(warnCode).toBe(0);
    expect((JSON.parse(bufWarn.stdout) as { decision: string }).decision).toBe('WARN');

    const bufStrict = makeBufferIo();
    const strictCode = await runCli(
      ['check', file, '--vendor', 'cisco-ios-xr', '--strict', '--format', 'json'],
      bufStrict.io,
    );
    expect(strictCode).toBe(3);
    expect((JSON.parse(bufStrict.stdout) as { decision: string }).decision).toBe(
      'REQUIRE_APPROVAL',
    );
  });

  it('exits 1 for missing file, invalid YAML policy, or unknown ruleId', async () => {
    const bufMissing = makeBufferIo();
    expect(await runCli(['check', join(tmpDir, 'nope.cfg')], bufMissing.io)).toBe(1);

    const badPolicy = join(tmpDir, 'bad-policy.yaml');
    writeFileSync(badPolicy, 'version: 1\nrules:\n  FAKE-999:\n    enabled: false\n', 'utf8');
    const safeFile = join(tmpDir, 'safe2.cfg');
    writeFileSync(safeFile, 'show version\n', 'utf8');

    const bufPolicy = makeBufferIo();
    expect(
      await runCli(['check', safeFile, '--policy', badPolicy], bufPolicy.io),
    ).toBe(1);
    expect(bufPolicy.stderr).toContain('FAKE-999');

    const bufExplain = makeBufferIo();
    expect(await runCli(['rules', '--explain', 'NOPE-999'], bufExplain.io)).toBe(1);
  });

  it('supports --policy override in check command', async () => {
    const policyFile = join(tmpDir, 'policy.yaml');
    writeFileSync(policyFile, 'version: 1\nrules:\n  OPS-004:\n    enabled: false\n', 'utf8');
    const warnFile = join(tmpDir, 'commit.cfg');
    writeFileSync(warnFile, 'commit\n', 'utf8');

    const buf = makeBufferIo();
    const code = await runCli(
      ['check', warnFile, '--vendor', 'cisco-ios-xr', '--policy', policyFile, '--format', 'json'],
      buf.io,
    );
    expect(code).toBe(0);
    expect((JSON.parse(buf.stdout) as { decision: string }).decision).toBe('ALLOW');
  });

  it('supports audit-diff command with exit code 2 on default route removal', async () => {
    const before = join(tmpDir, 'before.cfg');
    const after = join(tmpDir, 'after.cfg');
    writeFileSync(before, 'ip route 0.0.0.0 0.0.0.0 192.0.2.1\n', 'utf8');
    writeFileSync(after, 'hostname R1\n', 'utf8');

    const buf = makeBufferIo();
    const code = await runCli(
      ['audit-diff', before, after, '--vendor', 'cisco-ios', '--format', 'json'],
      buf.io,
    );
    expect(code).toBe(2);
    const parsed = JSON.parse(buf.stdout) as { decision: string; removedLines: number };
    expect(parsed.decision).toBe('BLOCK_SAFETY_FAIL');
    expect(parsed.removedLines).toBe(1);
  });

  it('supports rules listing and rules --explain BGP-001', async () => {
    const listBuf = makeBufferIo();
    expect(await runCli(['rules', '--domain', 'bgp', '--format', 'json'], listBuf.io)).toBe(0);
    expect((JSON.parse(listBuf.stdout) as { count: number }).count).toBe(5);

    const explainBuf = makeBufferIo();
    expect(await runCli(['rules', '--explain', 'BGP-001', '--format', 'json'], explainBuf.io)).toBe(
      0,
    );
    const explained = JSON.parse(explainBuf.stdout) as {
      ruleId: string;
      unsafeExample: string;
      safeExample: string;
    };
    expect(explained.ruleId).toBe('BGP-001');
    expect(explained.unsafeExample).toContain('deny 0.0.0.0/0');
    expect(explained.safeExample).toContain('permit 10');
  });

  it('supports reading stdin with check -', async () => {
    const buf = makeBufferIo('write erase\n');
    const code = await runCli(['check', '-', '--vendor', 'cisco-ios', '--format', 'json'], buf.io);
    expect(code).toBe(2);
    expect((JSON.parse(buf.stdout) as { decision: string }).decision).toBe('BLOCK_SAFETY_FAIL');
  });
});
