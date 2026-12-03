/**
 * Owns the engine Web Worker: one request at a time per `check` or `sanitize`,
 * a time limit that kills a runaway scan or sanitise and starts a fresh worker
 * (plan 1b Task 5; sanitise requests since gecko#60 Task 7).
 */
import type { SanitizeOutcome, ScanOutcome, WorkerMessage, WorkerRequest } from '../lib/types';
import { SANITIZE_LOAD_LIMIT_MS, TIME_LIMIT_MS } from './logic';

export type CheckResult = { outcome: ScanOutcome } | { timedOut: true } | { error: string };
export type SanitizeCheck = { sanitized: SanitizeOutcome } | { timedOut: true } | { error: string };

/** A worker reply to a request: a scan outcome, a sanitised outcome or an error. */
type Reply = Exclude<WorkerMessage, { ready: true }>;

interface Pending {
  /** Settles with the reply, a time-out or an error that is not the worker's reply. */
  settle: (r: Reply | { timedOut: true } | { error: string }) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class EngineRunner {
  ready!: Promise<void>;
  /**
   * True when the loaded engine has the sanitiser. Set by the ready message:
   * false until the first one, then what the latest worker's ready message said.
   */
  canSanitize = false;
  private worker!: Worker;
  private nextId = 1;
  private pending = new Map<number, Pending>();
  private rejectReady: ((e: Error) => void) | undefined;
  /** Set when the worker failed to load or died: every later check fails at once with it. */
  private fatal: string | undefined;
  /**
   * Whether the current worker has answered a sanitise request with a sanitised outcome, so it
   * has the sanitiser module. Until then a sanitise request gets `loadLimitMs` (the import's
   * download is included); a restarted worker starts without it.
   */
  private sanitizerLoaded = false;

  constructor(
    private createWorker: () => Worker,
    private timers: { set: typeof setTimeout; clear: typeof clearTimeout },
    private limitMs = TIME_LIMIT_MS,
    private loadLimitMs = SANITIZE_LOAD_LIMIT_MS,
  ) {
    this.start();
  }

  /** True once the engine failed to load or died; only a page reload brings it back. */
  get failed(): boolean {
    return this.fatal !== undefined;
  }

  private start(): void {
    // A restart before the old worker was ready must not leave the old promise pending forever.
    this.rejectReady?.(new Error('The engine was restarted'));
    const w = this.createWorker();
    this.worker = w;
    this.sanitizerLoaded = false;
    this.ready = new Promise<void>((resolve, reject) => {
      this.rejectReady = reject;
      const die = (error: string): void => {
        if (w !== this.worker) return;
        this.fatal = error;
        reject(new Error(error));
        this.failAll(error);
      };
      w.onmessage = (e: MessageEvent<WorkerMessage>) => {
        if (w !== this.worker) return;
        const m = e.data;
        if ('ready' in m) {
          this.canSanitize = m.sanitize === true;
          return resolve();
        }
        const p = this.pending.get(m.id); // id -1 (malformed request) matches nothing
        if (!p) return;
        this.pending.delete(m.id);
        this.timers.clear(p.timer);
        if ('sanitized' in m) this.sanitizerLoaded = true;
        p.settle(m);
      };
      w.onerror = (e: ErrorEvent) => die(e.message || 'The engine failed to load');
      // A reply that cannot be deserialised: its check cannot be told apart, so the engine counts as failed.
      w.onmessageerror = () => die('The engine sent a reply that could not be read');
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
    return this.request(vendorId === undefined ? { content } : { content, vendorId }, this.limitMs, (r) =>
      'outcome' in r ? { outcome: r.outcome } : 'error' in r ? { error: r.error } : { error: 'The engine sent the wrong reply' },
    );
  }

  /**
   * Sanitises `content` in the worker, with the time limit and restart of `check`, except that
   * until the worker has loaded the sanitiser module the limit is `loadLimitMs` (20 s), download included.
   */
  sanitize(content: string, vendorId?: string, keepText?: boolean): Promise<SanitizeCheck> {
    const body: Omit<WorkerRequest, 'id'> = {
      content,
      ...(vendorId === undefined ? {} : { vendorId }),
      kind: 'sanitize',
      ...(keepText === undefined ? {} : { keepText }),
    };
    return this.request(body, this.sanitizerLoaded ? this.limitMs : this.loadLimitMs, (r) =>
      'sanitized' in r ? { sanitized: r.sanitized } : 'error' in r ? { error: r.error } : { error: 'The engine sent the wrong reply' },
    );
  }

  /** Posts `body` with the next id; its reply settles it through `read`, the time limit `limitMs` with `{ timedOut: true }`. */
  private request<T>(body: Omit<WorkerRequest, 'id'>, limitMs: number, read: (r: Reply) => T | { error: string }): Promise<T | { timedOut: true } | { error: string }> {
    if (this.fatal !== undefined) return Promise.resolve({ error: this.fatal });
    return new Promise((settle) => {
      const id = this.nextId++;
      const timer = this.timers.set(() => {
        this.pending.delete(id);
        this.worker.terminate();
        // Deliberate: the other pending requests are failed, not re-posted to the new worker, since
        // re-posting could loop on a pathological config. (Replies need not come in request order:
        // a sanitise that waits for its module can be answered after a later scan.)
        this.failAll('The engine was restarted');
        this.start();
        settle({ timedOut: true });
      }, limitMs);
      this.pending.set(id, {
        settle: (r) => settle('timedOut' in r ? r : 'id' in r ? read(r) : r),
        timer,
      });
      const req: WorkerRequest = { id, ...body };
      this.worker.postMessage(req);
    });
  }
}
