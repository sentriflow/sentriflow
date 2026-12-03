/**
 * Owns the engine Web Worker: one request at a time per `check`, a time limit
 * that kills a runaway scan and starts a fresh worker (plan 1b Task 5).
 */
import type { ScanOutcome, WorkerMessage, WorkerRequest } from '../lib/types';
import { TIME_LIMIT_MS } from './logic';

export type CheckResult = { outcome: ScanOutcome } | { timedOut: true } | { error: string };

interface Pending {
  settle: (r: CheckResult) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class EngineRunner {
  ready!: Promise<void>;
  private worker!: Worker;
  private nextId = 1;
  private pending = new Map<number, Pending>();

  constructor(
    private createWorker: () => Worker,
    private timers: { set: typeof setTimeout; clear: typeof clearTimeout },
    private limitMs = TIME_LIMIT_MS,
  ) {
    this.start();
  }

  private start(): void {
    const w = this.createWorker();
    this.worker = w;
    this.ready = new Promise<void>((resolve, reject) => {
      w.onmessage = (e: MessageEvent<WorkerMessage>) => {
        if (w !== this.worker) return;
        const m = e.data;
        if ('ready' in m) return resolve();
        const p = this.pending.get(m.id); // id -1 (malformed request) matches nothing
        if (!p) return;
        this.pending.delete(m.id);
        this.timers.clear(p.timer);
        p.settle('outcome' in m ? { outcome: m.outcome } : { error: m.error });
      };
      w.onerror = (e: ErrorEvent) => {
        if (w !== this.worker) return;
        const error = e.message || 'The engine failed to load';
        reject(new Error(error));
        this.failAll(error);
      };
    });
    this.ready.catch(() => undefined); // callers may never await it
  }

  private failAll(error: string): void {
    for (const [id, p] of this.pending) {
      this.timers.clear(p.timer);
      this.pending.delete(id);
      p.settle({ error });
    }
  }

  check(content: string, vendorId?: string): Promise<CheckResult> {
    return new Promise<CheckResult>((settle) => {
      const id = this.nextId++;
      const timer = this.timers.set(() => {
        this.pending.delete(id);
        this.worker.terminate();
        // Deliberate: the worker is serial, and re-posting the others could loop on a pathological config.
        this.failAll('The engine was restarted');
        this.start();
        settle({ timedOut: true });
      }, this.limitMs);
      this.pending.set(id, { settle, timer });
      const req: WorkerRequest = vendorId === undefined ? { id, content } : { id, content, vendorId };
      this.worker.postMessage(req);
    });
  }
}
