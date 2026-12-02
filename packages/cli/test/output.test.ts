// packages/cli/test/output.test.ts
//
// OutputWriter (gecko#60): reports are written with backpressure, and the CLI
// exits only after the last write has been flushed.

import { describe, expect, test } from 'bun:test';
import { EventEmitter } from 'events';
import { OutputWriter } from '../src/output';

/** A stream that takes writes but completes them only when told to. */
class FakeStream extends EventEmitter {
  readonly chunks: string[] = [];
  private readonly pending: Array<(error?: Error | null) => void> = [];
  constructor(private readonly highWaterMark: number) {
    super();
  }
  write(chunk: string, callback: (error?: Error | null) => void): boolean {
    this.chunks.push(chunk);
    this.pending.push(callback);
    return this.buffered() < this.highWaterMark;
  }
  buffered(): number {
    return this.chunks.slice(this.chunks.length - this.pending.length).join('').length;
  }
  /** Completes every pending write, then emits 'drain'. */
  complete(): void {
    for (const cb of this.pending.splice(0)) cb();
    this.emit('drain');
  }
}

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

describe('OutputWriter', () => {
  test('write() waits for drain when the stream buffer is full', async () => {
    const stream = new FakeStream(4);
    const writer = new OutputWriter(stream);
    let done = false;
    const p = writer.write('12345').then(() => {
      done = true;
    });
    await tick();
    expect(done).toBe(false);
    stream.complete();
    await p;
    expect(done).toBe(true);
  });

  test('write() does not wait while the buffer has room', async () => {
    const stream = new FakeStream(100);
    const writer = new OutputWriter(stream);
    await writer.write('abc');
    await writer.writeLine('def');
    expect(stream.chunks).toEqual(['abc', 'def\n']);
  });

  test('flushed() resolves only after the last write has completed', async () => {
    const stream = new FakeStream(100);
    const writer = new OutputWriter(stream);
    writer.writeNow('a');
    writer.writeNow('b');
    let flushed = false;
    const p = writer.flushed().then(() => {
      flushed = true;
    });
    await tick();
    expect(flushed).toBe(false);
    stream.complete();
    await p;
    expect(flushed).toBe(true);
  });

  test('flushed() resolves at once when nothing was written', async () => {
    const writer = new OutputWriter(new FakeStream(100));
    await writer.flushed();
  });

  test('empty writes are not passed to the stream', () => {
    const stream = new FakeStream(100);
    const writer = new OutputWriter(stream);
    expect(writer.writeNow('')).toBe(true);
    expect(stream.chunks).toEqual([]);
  });

  test('after a stream error (reader went away), waits end and later writes are dropped', async () => {
    const stream = new FakeStream(1);
    const writer = new OutputWriter(stream);
    const p = writer.write('xx');
    stream.emit('error', new Error('EPIPE'));
    await p;
    await writer.write('more');
    expect(stream.chunks).toEqual(['xx']);
  });
});
