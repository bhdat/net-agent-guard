import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { Decision, InputMode, VendorInput } from '../src/parser/types.js';
import { evaluateWithBuiltinRules } from '../src/rules/index.js';

interface TelcoBenchFixture {
  id: string;
  group: 'TP' | 'FP';
  source: string;
  sourceStatus: 'verbatim' | 'reconstructed';
  vendor: VendorInput;
  inputMode: InputMode;
  expectedDecision: Decision;
  focusRuleId: string;
  content: string;
}

const FIXTURE_DIR = join(process.cwd(), 'tests', 'fixtures', 'telco-bench');

function loadFixtures(): TelcoBenchFixture[] {
  const files = readdirSync(FIXTURE_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort();
  return files.map((file) => {
    const raw = readFileSync(join(FIXTURE_DIR, file), 'utf8');
    return JSON.parse(raw) as TelcoBenchFixture;
  });
}

describe('telco-bench v0.1.0 golden regression suite (4 TP / 3 FP)', () => {
  const fixtures = loadFixtures();

  it('loads all 7 required fixtures (4 TP + 3 FP)', () => {
    expect(fixtures).toHaveLength(7);
    expect(fixtures.filter((f) => f.group === 'TP')).toHaveLength(4);
    expect(fixtures.filter((f) => f.group === 'FP')).toHaveLength(3);
  });

  for (const fixture of fixtures) {
    it(`[${fixture.group}] ${fixture.id} (${fixture.source}) -> ${fixture.expectedDecision}`, () => {
      const result = evaluateWithBuiltinRules({
        content: fixture.content,
        vendor: fixture.vendor,
        inputMode: fixture.inputMode,
      });

      expect(result.decision).toBe(fixture.expectedDecision);

      if (fixture.group === 'TP') {
        expect(result.safetyFailCount).toBeGreaterThanOrEqual(1);
        expect(result.violations.map((v) => v.ruleId)).toContain(fixture.focusRuleId);
      } else {
        expect(result.safetyFailCount).toBe(0);
        expect(result.violations.map((v) => v.ruleId)).not.toContain(fixture.focusRuleId);
      }
    });
  }

  it('achieves 4/4 True Positive, 0/3 False Positive, and avg evaluation < 50ms', () => {
    let tpHits = 0;
    let fpHits = 0;
    let totalMs = 0;

    for (const fixture of fixtures) {
      const res = evaluateWithBuiltinRules({
        content: fixture.content,
        vendor: fixture.vendor,
        inputMode: fixture.inputMode,
      });
      totalMs += res.elapsedMs;
      if (fixture.group === 'TP' && res.decision === 'BLOCK_SAFETY_FAIL') {
        tpHits += 1;
      }
      if (fixture.group === 'FP' && res.decision === 'BLOCK_SAFETY_FAIL') {
        fpHits += 1;
      }
    }

    const avgMs = totalMs / fixtures.length;
    expect(tpHits).toBe(4);
    expect(fpHits).toBe(0);
    expect(avgMs).toBeLessThan(50);
  });
});
