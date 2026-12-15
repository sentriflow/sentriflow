import { afterAll, afterEach, describe, expect, spyOn, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { saveAssessmentReport } from '../src/assessmentReport';

type Request = Parameters<typeof saveAssessmentReport>[0];
type Scan = Parameters<typeof saveAssessmentReport>[1];

const root = realpathSync(mkdtempSync(join(tmpdir(), 'sf-report-save-')));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const spies: { mockRestore(): void }[] = [];
afterEach(() => {
  for (const spy of spies.splice(0)) spy.mockRestore();
});

let destinations = 0;
function request(formats: Request['formats'] = ['html', 'xlsx']): Request {
  return { directory: join(root, `report-${++destinations}`), formats, audience: 'internal' };
}

const scan: Scan = { files: [], root, rules: [], beganAt: Date.parse('2026-12-15T00:00:00Z'), version: '1.0.0' };

function failWith(name: 'link' | 'rm', code: string): void {
  spies.push(spyOn(fs, name).mockImplementation(async () => {
    throw Object.assign(new Error(`${name} failed`), { code });
  }));
}

describe('publishing on filesystems without hard links', () => {
  test.each(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'EXDEV', 'ENOSYS'])('copies exclusively when linking fails with %s', async (code) => {
    failWith('link', code);
    const target = request();
    await saveAssessmentReport(target, scan);
    expect(readdirSync(target.directory).toSorted()).toEqual(['assessment.html', 'assessment.xlsx']);
    expect(readFileSync(join(target.directory, 'assessment.html'), 'utf8')).toStartWith('<!doctype html>');
    expect(readFileSync(join(target.directory, 'assessment.xlsx')).subarray(0, 4).toString('hex')).toBe('504b0304');
    if (process.platform !== 'win32') {
      expect(statSync(join(target.directory, 'assessment.html')).mode & 0o777).toBe(0o600);
    }
  });

  test('keeps an existing report and rolls back the copied first artifact', async () => {
    failWith('link', 'EPERM');
    const target = request();
    mkdirSync(target.directory);
    writeFileSync(join(target.directory, 'assessment.xlsx'), 'preserve workbook');
    await expect(saveAssessmentReport(target, scan)).rejects.toThrow('assessment.xlsx already exists');
    expect(readdirSync(target.directory)).toEqual(['assessment.xlsx']);
    expect(readFileSync(join(target.directory, 'assessment.xlsx'), 'utf8')).toBe('preserve workbook');
  });

  test.skipIf(process.platform === 'win32')('keeps a dangling output symlink when copying', async () => {
    failWith('link', 'ENOTSUP');
    const target = request(['html']);
    mkdirSync(target.directory);
    symlinkSync('absent-target', join(target.directory, 'assessment.html'));
    await expect(saveAssessmentReport(target, scan)).rejects.toThrow('assessment.html already exists');
    expect(readlinkSync(join(target.directory, 'assessment.html'))).toBe('absent-target');
    expect(readdirSync(target.directory)).toEqual(['assessment.html']);
  });

  test('reports other link failures without copying', async () => {
    failWith('link', 'EACCES');
    const target = request();
    await expect(saveAssessmentReport(target, scan)).rejects.toThrow('Could not write the assessment report');
    expect(readdirSync(target.directory)).toEqual([]);
  });
});

describe('temporary folder cleanup', () => {
  test('retries and only warns when the folder cannot be removed after publishing', async () => {
    failWith('rm', 'EBUSY');
    const warnings: unknown[] = [];
    spies.push(spyOn(console, 'error').mockImplementation((message: unknown) => { warnings.push(message); }));
    const target = request();
    await saveAssessmentReport(target, scan);
    const names = readdirSync(target.directory);
    expect(names.filter((name) => !name.startsWith('.assessment-')).toSorted()).toEqual(['assessment.html', 'assessment.xlsx']);
    expect(fs.rm).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ maxRetries: expect.any(Number) }));
    expect(warnings).toEqual([expect.stringMatching(/^Warning: .*\.assessment-\w+/)]);
  });

  test('keeps the publishing error when cleanup also fails', async () => {
    failWith('rm', 'EPERM');
    spies.push(spyOn(console, 'error').mockImplementation(() => {}));
    const target = request(['html']);
    mkdirSync(target.directory);
    writeFileSync(join(target.directory, 'assessment.html'), 'preserve report');
    await expect(saveAssessmentReport(target, scan)).rejects.toThrow('assessment.html already exists');
    expect(readFileSync(join(target.directory, 'assessment.html'), 'utf8')).toBe('preserve report');
  });
});
