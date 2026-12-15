/**
 * Explorer scans keep their report input in a small store owned by the extension.
 * Notifications and the Coverage view hold only a key into it.
 */
import { afterEach, describe, expect, test } from 'bun:test';
import { fake, messages, quickPick, resetFake } from './fake-vscode';
import type { ReportInput } from '../../reports/src/model';

const extension = await import('../src/extension');
const { clearRetainedScanReports, retainScanReport, saveRetainedAssessmentReport } = await import('../src/commands/assessmentReport');

const gone = 'SentriFlow: This scan is no longer available for export. Run the scan again.';
const scan = (): ReportInput => Object.freeze({ files: [], generatedAt: '2026-12-15T00:00:00.000Z', version: '1.0.0' });
const workspace = fake.workspace as unknown as Record<string, unknown>;

afterEach(() => {
  clearRetainedScanReports();
  delete workspace['isTrusted'];
});

/** Opens the export and cancels at the first picker, so only availability shows. */
async function tryExport(key: number): Promise<boolean> {
  resetFake();
  workspace['isTrusted'] = true;
  let offered = false;
  quickPick.answer = () => { offered = true; return undefined; };
  await saveRetainedAssessmentReport(key);
  expect(offered).toBe(!messages.some(({ text }) => text === gone));
  return offered;
}

describe('retained Explorer scans', () => {
  test('keep the three most recently used scans', async () => {
    const [first, second, third] = [scan(), scan(), scan()].map(retainScanReport);
    expect(await tryExport(first ?? 0)).toBe(true);
    const fourth = retainScanReport(scan());
    expect(await tryExport(second ?? 0)).toBe(false);
    for (const key of [first, third, fourth]) expect(await tryExport(key ?? 0)).toBe(true);
  });

  test('are cleared when the extension is deactivated', async () => {
    const key = retainScanReport(scan());
    expect(await tryExport(key)).toBe(true);
    await extension.deactivate();
    expect(await tryExport(key)).toBe(false);
  });
});
