import { afterEach, beforeEach, describe, expect, spyOn, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parsePeerPolicy } from '@sentriflow/core';
import { fake, messages, openedExternal, quickPick, resetFake } from './fake-vscode';

const { saveAssessmentReport } = await import('../src/commands/assessmentReport');
const { saveConsistencyReport } = await import('../src/consistency/saveReport');
const { isLocalReportFile, writeReport } = await import('../src/utils/writeReport');

const generatedAt = '2026-07-01T00:00:00Z';
const openFile = fs.open;
let directory: string;
let output: string;
let trusted: boolean;
const restore: (() => void)[] = [];

beforeEach(() => {
  resetFake();
  directory = mkdtempSync(join(tmpdir(), 'sentriflow-report-writer-'));
  output = join(directory, 'report.html');
  trusted = true;

  const workspaceTrust = Object.getOwnPropertyDescriptor(fake.workspace, 'isTrusted');
  Object.defineProperty(fake.workspace, 'isTrusted', { configurable: true, get: () => trusted });
  restore.push(() => {
    if (workspaceTrust) Object.defineProperty(fake.workspace, 'isTrusted', workspaceTrust);
    else Reflect.deleteProperty(fake.workspace, 'isTrusted');
  });

  const dialog = Object.getOwnPropertyDescriptor(fake.window, 'showSaveDialog');
  Object.defineProperty(fake.window, 'showSaveDialog', {
    configurable: true,
    value: async () => ({ scheme: 'file', fsPath: output, path: output }),
  });
  restore.push(() => {
    if (dialog) Object.defineProperty(fake.window, 'showSaveDialog', dialog);
    else Reflect.deleteProperty(fake.window, 'showSaveDialog');
  });

  quickPick.answer = (items) => items[0];
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  rmSync(directory, { recursive: true, force: true });
});

function interceptReportFile(change: (file: Awaited<ReturnType<typeof openFile>>) => void): void {
  const spy = spyOn(fs, 'open').mockImplementation(async (path, flags, mode) => {
    const file = await openFile(path, flags, mode);
    if (path === output) change(file);
    return file;
  });
  restore.push(() => spy.mockRestore());
}

test('rejects authority, UNC, and relative destinations without opening them', async () => {
  for (const [authority, fsPath, path] of [
    ['server', output, output], ['', '//server/share/report.html', output],
    ['', output, '//server/share/report.html'], ['', 'report.html', 'report.html'],
  ]) {
    expect(isLocalReportFile({ scheme: 'file', authority, fsPath, path } as Parameters<typeof isLocalReportFile>[0])).toBe(false);
  }
  const spy = spyOn(fs, 'open');
  restore.push(() => spy.mockRestore());
  await expect(writeReport('//server/share/report.html', '', () => {})).rejects.toThrow('Choose a local file.');
  expect(spy).not.toHaveBeenCalled();
});

test('preserves a replacement at the destination and reports a failed save', async () => {
  interceptReportFile(file => {
    const close = file.close.bind(file);
    file.close = async () => {
      await close();
      renameSync(output, join(directory, 'original.html'));
      writeFileSync(output, 'replacement');
    };
  });
  await expect(writeReport(output, 'original', () => {})).rejects.toThrow('destination changed');
  expect(readFileSync(output, 'utf8')).toBe('replacement');
});

describe.each([
  {
    command: 'assessment',
    save: () => saveAssessmentReport({
      generatedAt,
      version: 'test',
      files: [{ name: 'capture.cfg', state: 'scanned', results: [] }],
    }),
  },
  {
    command: 'consistency',
    save: () => saveConsistencyReport({
      generatedAt,
      scope: [],
      report: { groups: [], excluded: [] },
      sources: new Map(),
      skipped: 0,
    }, {}, () => true),
  },
])('$command report writer', ({ save }) => {
  test.each([
    { description: 'removes an abandoned export', replace: false },
    { description: 'preserves a replacement at the destination', replace: true },
  ])('$description when trust changes during close', async ({ replace }) => {
    interceptReportFile((file) => {
      const close = file.close.bind(file);
      file.close = async () => {
        await close();
        if (replace) {
          renameSync(output, join(directory, 'original.html'));
          writeFileSync(output, 'replacement');
        }
        trusted = false;
      };
    });

    await save();

    if (replace) expect(readFileSync(output, 'utf8')).toBe('replacement');
    else expect(existsSync(output)).toBe(false);
    expect(messages.map(({ kind }) => kind)).toEqual(['warning']);
    expect(messages[0]?.text).toMatch(/trusted local workspace/i);
    expect(openedExternal).toHaveLength(0);
  });

  test('warns before leaving an unidentified file alone when stat fails', async () => {
    interceptReportFile((file) => {
      file.stat = async () => { throw new Error('unavailable file identity'); };
    });
    await save();
    expect(readFileSync(output, 'utf8')).toBe('');
    expect(messages[0]?.text).toMatch(/incomplete report/i);
    expect(openedExternal).toHaveLength(0);
  });

  test('cleans up a partially written file when writing fails', async () => {
    interceptReportFile((file) => {
      const writeFile = file.writeFile.bind(file);
      file.writeFile = async () => {
        await writeFile('partial report');
        throw new Error('simulated write failure');
      };
    });

    await save();

    expect(existsSync(output)).toBe(false);
    expect(messages.map(({ kind }) => kind)).toEqual(['warning']);
    expect(messages[0]?.text).toMatch(/could not save/i);
  });

  test('reports a trust validation failure even if close also fails', async () => {
    interceptReportFile((file) => {
      trusted = false;
      const close = file.close.bind(file);
      file.close = async () => {
        await close();
        throw new Error('simulated close failure');
      };
    });

    await save();

    expect(existsSync(output)).toBe(false);
    expect(messages.map(({ kind }) => kind)).toEqual(['warning']);
    expect(messages[0]?.text).toMatch(/trusted local workspace/i);
  });
});

test('exports version 2 policy coverage or advisory grouping in the selected audience', async () => {
  const snapshot = {
    generatedAt,
    scope: [],
    report: { groups: [], excluded: [] },
    sources: new Map(),
    skipped: 0,
  };
  const grouping = { by: 'inventory' };
  const advisory = parsePeerPolicy(JSON.stringify({ version: 2, grouping, platforms: {} }));
  await saveConsistencyReport(snapshot, {}, () => true, advisory);
  const advisoryReport = readFileSync(output, 'utf8');
  expect(advisoryReport).toContain('Grouped by inventory');
  expect(advisoryReport).toContain('No expectations');
  expect(advisoryReport).not.toContain('Group override');
  output = join(directory, 'policy.html');
  const policy = parsePeerPolicy(JSON.stringify({
    version: 2, grouping, platforms: {
      'cisco-ios': { groups: { 'private-policy-group': { ntp: ['192.0.2.40'] } } },
    },
  }));
  await saveConsistencyReport(snapshot, {}, () => true, policy);
  const policyReport = readFileSync(output, 'utf8');
  expect(policyReport).toContain('Group override');
  expect(policyReport).toContain('No eligible group');
  expect(policyReport).toContain('Incomplete');
  expect(policyReport).not.toMatch(/private-policy-group|192\.0\.2/);
});
