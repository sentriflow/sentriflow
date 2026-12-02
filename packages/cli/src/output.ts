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
// has been handed to the operating system before exiting.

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

let stdoutWriter: OutputWriter | undefined;

/** The writer for process.stdout (created on first use). */
export function stdout(): OutputWriter {
  stdoutWriter ??= new OutputWriter(process.stdout);
  return stdoutWriter;
}

/**
 * Exits with `code` once everything written through {@link stdout} has been
 * flushed. `process.exitCode` is set first, so if the process ends on its own
 * while waiting, it still ends with this code.
 */
export async function exitAfterOutput(code: number): Promise<never> {
  process.exitCode = code;
  await stdoutWriter?.flushed();
  process.exit(code);
}
