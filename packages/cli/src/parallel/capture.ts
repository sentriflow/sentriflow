// packages/cli/src/parallel/capture.ts
//
// Output that rules and packs print while a file is scanned (gecko#52). Scan
// workers send it back with the file's result and the main thread prints it
// in input order, so output does not depend on --jobs. Serial scans capture
// and print it the same way, so it is also formatted the same way: console.*
// arguments go through util.format in both (Bun's own console formats
// objects differently), and direct process.stdout.write / process.stderr.write
// calls are captured too.

import { format } from 'util';
import { stderr, stdout } from '../output';
import type { CapturedLine } from './protocol';

type Route = (line: CapturedLine) => void;
type StreamWrite = typeof process.stdout.write;

/** console.* arguments as console.log prints them without colors, plus the newline. */
function formatArgs(args: readonly unknown[]): string {
  const text = args.length === 1 && typeof args[0] === 'string' ? args[0] : format(...args);
  return `${text}\n`;
}

/** Text of a chunk passed to stream.write (a string, or bytes decoded as UTF-8). */
function chunkText(chunk: unknown): string {
  if (typeof chunk === 'string') return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('utf8');
  return String(chunk);
}

/** A stream.write replacement that routes the text and reports success. */
function captureWrite(stream: CapturedLine['stream'], route: Route): StreamWrite {
  const write = (chunk: unknown, encodingOrCallback?: unknown, callback?: unknown): boolean => {
    route({ stream, text: chunkText(chunk) });
    const done = typeof encodingOrCallback === 'function' ? encodingOrCallback : callback;
    if (typeof done === 'function') queueMicrotask(() => done(null));
    return true;
  };
  // One function serves both stream.write overloads.
  return write as StreamWrite;
}

/**
 * Sends console.log/info/debug/warn/error output and process.stdout/stderr
 * writes to `route` instead of the terminal. Returns a function that puts the
 * originals back.
 */
export function redirectOutput(route: Route): () => void {
  const saved = {
    log: console.log,
    info: console.info,
    debug: console.debug,
    warn: console.warn,
    error: console.error,
    out: process.stdout.write,
    err: process.stderr.write,
  };
  const toOut = (...args: unknown[]): void => route({ stream: 'out', text: formatArgs(args) });
  const toErr = (...args: unknown[]): void => route({ stream: 'err', text: formatArgs(args) });
  console.log = toOut;
  console.info = toOut;
  console.debug = toOut;
  console.warn = toErr;
  console.error = toErr;
  process.stdout.write = captureWrite('out', route);
  process.stderr.write = captureWrite('err', route);
  return () => {
    console.log = saved.log;
    console.info = saved.info;
    console.debug = saved.debug;
    console.warn = saved.warn;
    console.error = saved.error;
    process.stdout.write = saved.out;
    process.stderr.write = saved.err;
  };
}

/** Runs `fn` with its output captured (see {@link redirectOutput}); prints it if `fn` throws. */
export async function captureOutput<T>(fn: () => Promise<T>): Promise<{ value: T; output: CapturedLine[] }> {
  const output: CapturedLine[] = [];
  const restore = redirectOutput((line) => output.push(line));
  let value: T;
  try {
    value = await fn();
  } catch (error) {
    restore();
    printCaptured(output);
    throw error;
  }
  restore();
  return { value, output };
}

/** Prints captured output (call with the originals in place). */
export function printCaptured(output: readonly CapturedLine[]): void {
  for (const line of output) {
    if (line.stream === 'out') stdout().writeNow(line.text);
    else stderr().writeNow(line.text);
  }
}
