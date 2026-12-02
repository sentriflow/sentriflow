// packages/cli/src/parallel/pool.ts
//
// Worker pool for --jobs (gecko#52). Files are handed out from a queue (a few
// per worker in flight) and outcomes are delivered strictly in input order,
// whichever worker finishes first, so the caller's output does not depend on
// the job count.
//
// Failure policy:
// - workers that cannot start, fail to load the rules, or load a different
//   rule set: the pool reports `unavailable` before any file is delivered,
//   and the caller scans serially with its own rules (same results);
// - a worker that dies or fails after scanning has started: the pool rejects
//   with ScanWorkerError and the CLI exits 2 (fail closed).

import { Worker } from 'worker_threads';
import type { FileScanOutcome } from '../scanFile';
import type { CapturedLine, MainToWorker, ScanWorkerInit, WorkerToMain } from './protocol';

/** Files sent to a worker before it reports back, to hide message latency. */
const IN_FLIGHT_PER_WORKER = 2;

/** A worker failed while the scan was running. */
export class ScanWorkerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScanWorkerError';
  }
}

export interface ParallelScanOptions {
  inputs: readonly string[];
  workers: number;
  /** Module the workers run: the CLI entry, which starts as a worker when given the init data. */
  workerEntry: URL;
  init: ScanWorkerInit;
  /** Called once per input, in input order. */
  onOutcome: (index: number, outcome: FileScanOutcome, output: readonly CapturedLine[]) => void;
}

export type ParallelScanResult = { status: 'done' } | { status: 'unavailable'; reason: string };

/**
 * The Worker members used here. Declared locally because the workspace
 * resolves more than one @types/node, whose merged Worker type loses the
 * inherited EventEmitter methods.
 */
interface PoolWorker {
  postMessage(msg: MainToWorker): void;
  terminate(): Promise<number>;
  on(event: 'message', listener: (msg: WorkerToMain) => void): unknown;
  on(event: 'error', listener: (err: Error) => void): unknown;
  on(event: 'exit', listener: (code: number) => void): unknown;
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Scans `inputs` in worker threads. */
export async function scanInWorkers(opts: ParallelScanOptions): Promise<ParallelScanResult> {
  const { inputs, init } = opts;
  const workerCount = Math.max(1, Math.min(opts.workers, inputs.length));
  const workers: PoolWorker[] = [];
  let finished = false;
  const stopAll = async (): Promise<void> => {
    finished = true;
    await Promise.all(workers.map((w) => w.terminate().catch(() => 0)));
  };

  return new Promise<ParallelScanResult>((resolvePool, rejectPool) => {
    let started = false;
    let ready = 0;
    let nextToSend = 0;
    let nextToDeliver = 0;
    const pending = new Map<number, { outcome: FileScanOutcome; output: CapturedLine[] }>();
    const assigned = new Map<PoolWorker, number>();

    const settle = (result: ParallelScanResult | ScanWorkerError): void => {
      if (finished) return;
      void stopAll().then(() =>
        result instanceof ScanWorkerError ? rejectPool(result) : resolvePool(result)
      );
    };

    const fail = (reason: string): void => {
      // Before scanning starts nothing has been delivered: scan serially instead.
      if (!started) settle({ status: 'unavailable', reason });
      else settle(new ScanWorkerError(reason));
    };

    const feed = (worker: PoolWorker): void => {
      while ((assigned.get(worker) ?? 0) < IN_FLIGHT_PER_WORKER && nextToSend < inputs.length) {
        const index = nextToSend++;
        const input = inputs[index];
        if (input === undefined) continue;
        assigned.set(worker, (assigned.get(worker) ?? 0) + 1);
        worker.postMessage({ type: 'scan', index, input });
      }
    };

    const deliver = (): void => {
      for (let item = pending.get(nextToDeliver); item; item = pending.get(nextToDeliver)) {
        pending.delete(nextToDeliver);
        opts.onOutcome(nextToDeliver, item.outcome, item.output);
        nextToDeliver++;
      }
      if (nextToDeliver >= inputs.length) settle({ status: 'done' });
    };

    const onMessage = (worker: PoolWorker, msg: WorkerToMain): void => {
      if (finished) return;
      switch (msg.type) {
        case 'ready':
          ready++;
          if (ready === workerCount) {
            started = true;
            for (const w of workers) feed(w);
          }
          return;
        case 'init-error':
          fail(msg.message);
          return;
        case 'scan-error':
          fail(`scanning file ${msg.index + 1} failed: ${msg.message}`);
          return;
        case 'result':
          assigned.set(worker, (assigned.get(worker) ?? 1) - 1);
          pending.set(msg.index, { outcome: msg.outcome, output: msg.output });
          feed(worker);
          try {
            deliver();
          } catch (err) {
            settle(new ScanWorkerError(errorText(err)));
          }
          return;
      }
    };

    try {
      for (let i = 0; i < workerCount; i++) {
        const worker = new Worker(opts.workerEntry, { workerData: init }) as unknown as PoolWorker;
        workers.push(worker);
        worker.on('message', (msg) => onMessage(worker, msg));
        worker.on('error', (err) => fail(`a worker crashed: ${errorText(err)}`));
        worker.on('exit', (code) => {
          if (!finished) fail(`a worker exited unexpectedly (code ${code})`);
        });
      }
    } catch (err) {
      fail(`cannot start workers: ${errorText(err)}`);
    }
  });
}
