// packages/cli/src/output.ts
//
// Report output on stdout (gecko#60).
//
// Under Node, writes to a pipe are asynchronous: calling process.exit() right
// after a large console.log drops whatever the pipe has not taken yet, so a
// report piped to another program was cut at 64 KiB whenever the exit code
// was not 0. Bun cuts output the same way after process.stdout.write. Reports
// are therefore written through one OutputWriter, and the CLI ends a run with
// a non-zero code through exitAfterOutput(), which waits until the last write
// has been handed to the operating system before exiting. The same holds for
// stderr: the warnings that explain an exit code 2 were cut too.
//
// JSON.stringify of a very large report exceeds V8's maximum string length
// (Node failed with "An unexpected error occurred"). JSON and SARIF reports
// are written with jsonChunks(), which produces the same text in pieces.

/** The members of a writable stream (process.stdout) that OutputWriter uses. */
export interface OutputStream {
  write(chunk: string, callback: (error?: Error | null) => void): boolean;
  on(event: 'error', listener: (error: Error) => void): unknown;
  once(event: 'drain' | 'close' | 'error', listener: () => void): unknown;
  removeListener(event: 'drain' | 'close' | 'error', listener: () => void): unknown;
}

/** Writes text to a stream, honouring backpressure and tracking when it is flushed. */
export class OutputWriter {
  private lastWrite: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(private readonly stream: OutputStream) {
    // Like console.log: a reader that went away (EPIPE, e.g. `| head`) is not a
    // scan error. Later writes are dropped.
    stream.on('error', () => {
      this.closed = true;
    });
  }

  /**
   * Writes text without waiting. Returns false when the stream's buffer is
   * full and the caller should wait before writing more (see {@link write}).
   */
  writeNow(text: string): boolean {
    // An empty write is skipped: under Bun its callback can run before earlier
    // writes have reached the pipe, which would break flushed().
    if (this.closed || text === '') return true;
    let settle: () => void = () => undefined;
    this.lastWrite = new Promise<void>((resolve) => {
      settle = resolve;
    });
    // The callback also runs when the write fails; the 'error' listener records that.
    return this.stream.write(text, () => settle());
  }

  /** Writes text, waiting for 'drain' when the stream's buffer is full. */
  async write(text: string): Promise<void> {
    if (!this.writeNow(text)) await this.drained();
  }

  /** Writes text followed by a newline (what console.log prints for a string). */
  async writeLine(text: string): Promise<void> {
    await this.write(`${text}\n`);
  }

  /** Writes `JSON.stringify(value, null, 2)` and a newline, in pieces (see {@link jsonChunks}). */
  async writeJson(value: unknown): Promise<void> {
    for (const chunk of jsonChunks(value)) await this.write(chunk);
    await this.write('\n');
  }

  /** Resolves once everything written so far has been handed to the operating system. */
  flushed(): Promise<void> {
    return this.lastWrite;
  }

  private drained(): Promise<void> {
    return new Promise<void>((resolve) => {
      const done = (): void => {
        this.stream.removeListener('drain', done);
        this.stream.removeListener('close', done);
        this.stream.removeListener('error', done);
        resolve();
      };
      this.stream.once('drain', done);
      this.stream.once('close', done);
      this.stream.once('error', done);
    });
  }
}

/** Size of the pieces jsonChunks() yields by default. */
const JSON_CHUNK_SIZE = 64 * 1024;

/**
 * Arrays and objects with at most this many entries in total (nested ones
 * included) are serialised with one JSON.stringify call.
 */
const SMALL_CONTAINER = 64;

/** SerializeJSONProperty's first steps: toJSON(key), then unboxing of Number, String, Boolean and BigInt objects. */
function toJsonValue(value: unknown, key: string): unknown {
  let v = value;
  if ((typeof v === 'object' && v !== null) || typeof v === 'bigint') {
    const toJSON: unknown = (Object(v) as { toJSON?: unknown }).toJSON;
    if (typeof toJSON === 'function') {
      v = (toJSON as (this: unknown, key: string) => unknown).call(v, key);
    }
  }
  if (v instanceof Number) return Number(v);
  if (v instanceof String) return String(v);
  if (v instanceof Boolean) return v.valueOf();
  if (v instanceof BigInt) return v.valueOf();
  return v;
}

/** False for values JSON.stringify leaves out of objects (and writes as null in arrays). */
function isSerialisable(v: unknown): boolean {
  return v !== undefined && typeof v !== 'function' && typeof v !== 'symbol';
}

/**
 * Counts the entries of a container and of the containers in it, giving up
 * (returning a negative number) once more than `budget` have been seen.
 * Returns the budget left.
 */
function remainingBudget(v: object, budget: number): number {
  const values: readonly unknown[] = Array.isArray(v) ? v : Object.values(v);
  let left = budget - values.length;
  for (let i = 0; i < values.length && left >= 0; i++) {
    const x = values[i];
    if (typeof x === 'object' && x !== null) left = remainingBudget(x, left);
  }
  return left;
}

/**
 * Serialises `value` exactly like `JSON.stringify(value, null, 2)`, yielding
 * the text in pieces of roughly `chunkSize` characters, so a report is never
 * held as one string (gecko#60). Like JSON.stringify, it throws a TypeError
 * for a circular structure or a BigInt, and yields nothing for a value that
 * does not serialise (undefined, a function or a symbol).
 */
export function* jsonChunks(
  value: unknown,
  chunkSize: number = JSON_CHUNK_SIZE
): Generator<string, void, undefined> {
  let parts: string[] = [];
  let size = 0;
  const ancestors = new Set<object>();

  /** Appends text; true when a piece is ready to be yielded. */
  const push = (text: string): boolean => {
    parts.push(text);
    size += text.length;
    return size >= chunkSize;
  };
  const take = (): string => {
    const text = parts.join('');
    parts = [];
    size = 0;
    return text;
  };

  function* write(v: unknown, indent: string): Generator<string, void, undefined> {
    if (v === null) {
      if (push('null')) yield take();
    } else if (typeof v === 'object') {
      yield* container(v, indent);
    } else if (typeof v === 'bigint') {
      throw new TypeError('Do not know how to serialize a BigInt');
    } else if (push(JSON.stringify(v))) {
      yield take();
    }
  }

  function* container(v: object, indent: string): Generator<string, void, undefined> {
    if (ancestors.has(v)) throw new TypeError('Converting circular structure to JSON');
    // Small containers in one native call. JSON.stringify calls toJSON (with
    // the right key) on everything inside, but would call this container's
    // own toJSON a second time, so not when it has one.
    if (
      typeof (v as { toJSON?: unknown }).toJSON !== 'function' &&
      remainingBudget(v, SMALL_CONTAINER) >= 0
    ) {
      const text = JSON.stringify(v, null, 2);
      if (push(indent === '' ? text : text.replace(/\n/g, `\n${indent}`))) yield take();
      return;
    }
    ancestors.add(v);
    const inner = `${indent}  `;
    if (Array.isArray(v)) {
      const items: readonly unknown[] = v;
      for (let i = 0; i < items.length; i++) {
        push(i === 0 ? `[\n${inner}` : `,\n${inner}`);
        const item = toJsonValue(items[i], String(i));
        if (isSerialisable(item)) yield* write(item, inner);
        else if (push('null')) yield take();
      }
      ancestors.delete(v);
      if (push(items.length === 0 ? '[]' : `\n${indent}]`)) yield take();
      return;
    }
    const record = v as Record<string, unknown>;
    let first = true;
    for (const key of Object.keys(record)) {
      const item = toJsonValue(record[key], key);
      if (!isSerialisable(item)) continue;
      push(`${first ? '{' : ','}\n${inner}${JSON.stringify(key)}: `);
      first = false;
      yield* write(item, inner);
    }
    ancestors.delete(v);
    if (push(first ? '{}' : `\n${indent}}`)) yield take();
  }

  const root = toJsonValue(value, '');
  if (!isSerialisable(root)) return;
  yield* write(root, '');
  if (size > 0) yield take();
}

let stdoutWriter: OutputWriter | undefined;
let stderrWriter: OutputWriter | undefined;

/** The writer for process.stdout (created on first use). */
export function stdout(): OutputWriter {
  stdoutWriter ??= new OutputWriter(process.stdout);
  return stdoutWriter;
}

/** The writer for process.stderr (created on first use), for raw text that is not written with console.*. */
export function stderr(): OutputWriter {
  stderrWriter ??= new OutputWriter(process.stderr);
  return stderrWriter;
}

/**
 * Resolves once the writes already queued on `stream` (console.error and
 * console.warn) have been handed to the operating system. Under Node, a
 * write waits behind the earlier ones, so an empty write's callback marks
 * them done. Bun writes console output synchronously (its empty-write
 * callback can run early, which does not matter for it); text written with
 * process.stderr.write under Bun goes through {@link stderr}, whose own
 * non-empty writes are tracked.
 */
function queuedWritesDone(stream: OutputStream): Promise<void> {
  return new Promise<void>((resolve) => {
    try {
      stream.write('', () => resolve());
    } catch {
      resolve();
    }
  });
}

/**
 * Exits with `code` once everything written to stdout and stderr (through
 * {@link stdout}, {@link stderr} or console.*) has been flushed.
 * `process.exitCode` is set first, so if the process ends on its own while
 * waiting, it still ends with this code.
 */
export async function exitAfterOutput(code: number): Promise<never> {
  process.exitCode = code;
  await Promise.all([stdoutWriter?.flushed(), stderrWriter?.flushed(), queuedWritesDone(process.stderr)]);
  process.exit(code);
}
