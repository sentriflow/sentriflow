// scripts/intake/check-file.ts with the real gitleaks (gecko#60, final review): every planted recall
// fixture, once sanitised, must come out of the maintainer's gitleaks check with no finding, or a
// correctly sanitised config would be labelled needs-sanitising. The other intake tests use a fake
// gitleaks; this one needs the real binary on PATH (the workflow pins 8.30.1) and is skipped without
// it. Run it before turning the intake on (docs/config-intake.md, "Turning intake on").

import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import { ROOT } from './helpers';

const PLANTED = join(ROOT, 'packages', 'core', 'test', 'fixtures', 'sanitize', 'planted');
const SCRIPT = join(ROOT, 'scripts', 'intake', 'check-file.ts');
const fixtures = readdirSync(PLANTED)
  .filter((f) => f.endsWith('.txt'))
  .sort();

/** True for the real gitleaks: it answers `version` with a version number (the fake of check-file.test.ts does not). */
const realGitleaks = (): boolean => {
  const bin = Bun.which('gitleaks');
  if (!bin) return false;
  const proc = Bun.spawnSync([bin, 'version'], { stdout: 'pipe', stderr: 'ignore' });
  return proc.exitCode === 0 && /^v?\d+\.\d+\.\d+/.test(proc.stdout.toString().trim());
};

describe.skipIf(!realGitleaks())('check-file.ts with the real gitleaks', () => {
  let temp = '';
  beforeAll(() => {
    temp = mkdtempSync(join(tmpdir(), 'sf-check-real-'));
  });
  afterAll(() => {
    if (temp !== '') rmSync(temp, { recursive: true, force: true });
  });

  const check = (name: string, text: string): { code: number; out: string } => {
    const file = join(temp, name);
    writeFileSync(file, text);
    const proc = Bun.spawnSync(['bun', SCRIPT, file], { stdout: 'pipe', stderr: 'pipe' });
    return { code: proc.exitCode ?? -1, out: `${proc.stdout.toString()}${proc.stderr.toString()}`.trim() };
  };

  test('there are 17 planted fixtures', () => {
    expect(fixtures.length).toBe(17);
  });

  for (const file of fixtures) {
    test(`${file}: the sanitised fixture has no finding`, () => {
      const vendorId = file.replace(/(-xml)?\.txt$/, '');
      const { text } = sanitizeConfig(readFileSync(join(PLANTED, file), 'utf8'), { vendorId });
      expect(check(file, text)).toEqual({ code: 0, out: 'gitleaks: no findings (scan complete).' });
    });
  }

  test('a secret shaped like a placeholder is clean once sanitised', () => {
    const { text } = sanitizeConfig('hostname router\nenable password $WINTER_2024\nusername admin secret <changeme>\n', { vendorId: 'cisco-ios' });
    expect(check('shaped.txt', text)).toEqual({ code: 0, out: 'gitleaks: no findings (scan complete).' });
  });

  test('a token that is left in the file is found, by rule id and line only', () => {
    // built here, so the repository holds no token-shaped text; the value is invented
    const token = ['gh', 'p_', 'x7Kq2Lm9Np4Rs6Tu8Vw0Yz1Ab3Cd5Ef7Gh9J'].join('');
    const { code, out } = check('token.txt', `hostname sfhost-1\n!\nevent manager environment _deploy_ref ${token}\nend\n`);
    expect(code).toBe(1);
    expect(out).toContain('gitleaks: 1 finding');
    expect(out).toContain(': line 3');
    expect(out).not.toContain(token);
  });
});
