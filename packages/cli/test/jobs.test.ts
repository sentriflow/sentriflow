// packages/cli/test/jobs.test.ts
//
// --jobs parsing and worker-count policy (gecko#52).

import { describe, expect, test } from 'bun:test';
import os from 'os';
import {
  AUTO_JOBS_CAP,
  MAX_JOBS,
  MIN_FILES_FOR_WORKERS,
  availableCores,
  parseJobs,
  resolveJobs,
  workersForScan,
} from '../src/parallel/jobs';
import { isScanWorkerInit, ruleFingerprint, SCAN_WORKER_MARKER } from '../src/parallel/protocol';

describe('parseJobs', () => {
  test.each([
    ['1', 1],
    ['4', 4],
    [' 8 ', 8],
    [String(MAX_JOBS), MAX_JOBS],
    ['auto', 'auto'],
    ['AUTO', 'auto'],
  ])('%p -> %p', (input, expected) => {
    expect(parseJobs(input)).toBe(expected as number | 'auto');
  });

  test.each(['0', '-1', '1.5', '2e1', '', 'four', String(MAX_JOBS + 1), '0x4'])(
    'rejects %p',
    (input) => {
      expect(() => parseJobs(input)).toThrow(`Invalid --jobs value '${input}'`);
    }
  );
});

describe('resolveJobs', () => {
  test('a number is used as given', () => {
    expect(resolveJobs(3, 16)).toBe(3);
  });

  test('auto is the core count, capped', () => {
    expect(resolveJobs('auto', 1)).toBe(1);
    expect(resolveJobs('auto', 4)).toBe(4);
    expect(resolveJobs('auto', 64)).toBe(AUTO_JOBS_CAP);
  });

  test('availableCores is at least 1', () => {
    expect(availableCores()).toBeGreaterThanOrEqual(1);
  });

  test('availableCores falls back to os.cpus() without os.availableParallelism (Node < 18.14)', () => {
    const { availableParallelism, cpus } = os;
    const patched = os as { availableParallelism?: unknown; cpus: () => unknown[] };
    patched.availableParallelism = undefined;
    patched.cpus = () => [{}, {}, {}];
    try {
      expect(availableCores()).toBe(3);
    } finally {
      patched.availableParallelism = availableParallelism;
      patched.cpus = cpus;
    }
  });
});

describe('workersForScan', () => {
  test('one job is serial', () => {
    expect(workersForScan(1, 1000)).toBe(1);
  });

  test('small scans are serial', () => {
    expect(workersForScan(4, MIN_FILES_FOR_WORKERS - 1)).toBe(1);
    expect(workersForScan(4, MIN_FILES_FOR_WORKERS)).toBe(4);
  });

  test('never more workers than files', () => {
    expect(workersForScan(16, MIN_FILES_FOR_WORKERS)).toBe(MIN_FILES_FOR_WORKERS);
  });
});

describe('worker protocol', () => {
  test('only data with the marker starts a worker', () => {
    expect(isScanWorkerInit(undefined)).toBe(false);
    expect(isScanWorkerInit(null)).toBe(false);
    expect(isScanWorkerInit({ marker: 'other' })).toBe(false);
    expect(isScanWorkerInit({ marker: SCAN_WORKER_MARKER })).toBe(true);
  });

  test('rule fingerprint lists id and level in order', () => {
    expect(
      ruleFingerprint([
        { id: 'B', metadata: { level: 'error' } },
        { id: 'A', metadata: { level: 'info' } },
      ])
    ).toEqual(['B:error', 'A:info']);
  });
});
