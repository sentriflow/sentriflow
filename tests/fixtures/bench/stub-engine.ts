/**
 * A stand-in engine for tests/corpus/bench.test.ts. Each call records `<checkout>:<step>` in a
 * shared log and advances a shared virtual clock by a fixed cost, so the benchmark can be tested
 * without a real clock. The first `COLD_CALLS` calls of each step cost `COLD_COST` more (a cold
 * start), so only the best round shows the steady cost. A text is "detected" when it holds a
 * `hostname` line.
 */

export const COLD_CALLS = 6;
export const COLD_COST = 50;

export type StubStep = 'detect' | 'parse' | 'index' | 'rules';

export interface StubProbe {
  log: string[];
  now: number;
}

const KEY = Symbol.for('sentriflow.bench.stub-probe');

const isProbe = (v: unknown): v is StubProbe =>
  typeof v === 'object' && v !== null && Array.isArray((v as { log?: unknown }).log) && typeof (v as { now?: unknown }).now === 'number';

/** The probe every stub checkout writes to. */
export function stubProbe(): StubProbe {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[KEY];
  if (isProbe(existing)) return existing;
  const probe: StubProbe = { log: [], now: 0 };
  holder[KEY] = probe;
  return probe;
}

interface StubVendor {
  id: string;
}

export function stubCore(name: string, cost: Record<StubStep, number>) {
  const calls: Record<StubStep, number> = { detect: 0, parse: 0, index: 0, rules: 0 };
  const step = (s: StubStep): void => {
    const probe = stubProbe();
    probe.log.push(`${name}:${s}`);
    probe.now += cost[s] + (calls[s]++ < COLD_CALLS ? COLD_COST : 0);
  };
  return {
    detectVendorWithConfidence(text: string): { vendor: StubVendor | null } {
      step('detect');
      return { vendor: /^hostname /m.test(text) ? { id: 'stub-os' } : null };
    },
    SchemaAwareParser: class {
      constructor(readonly options: { vendor: StubVendor }) {}
      parse(text: string): unknown[] {
        step('parse');
        return text.split('\n').filter((line) => line !== '');
      }
    },
    RuleEngine: class {
      buildIndex(_rules: unknown[]): void {
        step('index');
      }
      run(nodes: unknown[]): unknown[] {
        step('rules');
        return nodes.map(() => ({ passed: true }));
      }
    },
  };
}

export function stubRules() {
  return {
    getRulesByVendor(_vendorId: string): unknown[] {
      return [{ id: 'STUB-1' }];
    },
  };
}
