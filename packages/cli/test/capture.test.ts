// packages/cli/test/capture.test.ts
//
// Output captured while a file is scanned (gecko#52, 0.10.0 review M2).

import { describe, expect, test } from 'bun:test';
import { captureOutput } from '../src/parallel/capture';

describe('captureOutput', () => {
  test('captures console.* and direct stream writes in order, then restores them', async () => {
    const before = { log: console.log, warn: console.warn, out: process.stdout.write, err: process.stderr.write };
    let called = 0;
    const { value, output } = await captureOutput(async () => {
      console.log('%s=%d', 'a', 1);
      console.warn({ b: [1, 2] });
      process.stderr.write('raw\n', () => called++);
      process.stdout.write(new TextEncoder().encode('bytes'), 'utf8', () => called++);
      console.error('plain %s');
      await Promise.resolve();
      return 42;
    });
    expect(value).toBe(42);
    expect(output).toEqual([
      { stream: 'out', text: 'a=1\n' },
      { stream: 'err', text: '{ b: [ 1, 2 ] }\n' },
      { stream: 'err', text: 'raw\n' },
      { stream: 'out', text: 'bytes' },
      { stream: 'err', text: 'plain %s\n' },
    ]);
    expect(called).toBe(2);
    expect(console.log).toBe(before.log);
    expect(console.warn).toBe(before.warn);
    expect(process.stdout.write).toBe(before.out);
    expect(process.stderr.write).toBe(before.err);
  });

  test('restores the originals when the scan throws', async () => {
    const before = process.stderr.write;
    const run = captureOutput(async () => {
      throw new Error('scan failed');
    });
    await expect(run).rejects.toThrow('scan failed');
    expect(process.stderr.write).toBe(before);
  });
});
