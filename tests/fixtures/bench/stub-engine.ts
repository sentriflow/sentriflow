/**
 * A stand-in engine for tests/corpus/bench.test.ts. Each call records `<checkout>:<step>` in a
 * shared log and advances a shared virtual clock by a fixed cost, so the benchmark can be tested
 * without a real clock. A test can add to a call's cost with `probe.extra`, which is told how many
 * times this checkout has run this step on this text (1 for the untimed pass, then 1 more per
 * round). A text is "detected" when it holds a `hostname` line; parsing throws on a text that holds
 * `crash-<checkout>`. The index step costs its per-rule cost once per rule it is given, and records
 * the rule ids in `probe.indexed`.
 */

export type StubStep = 'detect' | 'parse' | 'index' | 'rules';

export interface StubProbe {
  log: string[];
  /** `<checkout>:<rule ids>` for every `buildIndex` call. */
  indexed: string[];
  now: number;
  /** Extra cost of one call; `visit` counts this checkout's calls of this step on this text. */
  extra: (side: string, step: StubStep, text: string, visit: number) => number;
  visits: Map<string, number>;
}

const KEY = Symbol.for('sentriflow.bench.stub-probe');

const isProbe = (v: unknown): v is StubProbe => typeof v === 'object' && v !== null && (v as { visits?: unknown }).visits instanceof Map;

/** The probe every stub checkout writes to. */
export function stubProbe(): StubProbe {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[KEY];
  if (isProbe(existing)) return existing;
  const probe: StubProbe = { log: [], indexed: [], now: 0, extra: () => 0, visits: new Map() };
  holder[KEY] = probe;
  return probe;
}

/** Clears the probe before a run. */
export function resetStubProbe(extra: StubProbe['extra'] = () => 0): StubProbe {
  const probe = stubProbe();
  probe.log.length = 0;
  probe.indexed.length = 0;
  probe.now = 0;
  probe.extra = extra;
  probe.visits.clear();
  return probe;
}

interface StubVendor {
  id: string;
}

interface StubRule {
  id: string;
}

export function stubCore(name: string, cost: Record<StubStep, number>) {
  // the text of the file in hand: detection is the first step of every file
  let current = '';
  const step = (s: StubStep, text: string, times = 1): void => {
    const probe = stubProbe();
    const key = `${name}\u0000${s}\u0000${text}`;
    const visit = (probe.visits.get(key) ?? 0) + 1;
    probe.visits.set(key, visit);
    probe.log.push(`${name}:${s}`);
    probe.now += cost[s] * times + probe.extra(name, s, text, visit);
  };
  return {
    detectVendorWithConfidence(text: string): { vendor: StubVendor | null } {
      current = text;
      step('detect', text);
      return { vendor: /^hostname /m.test(text) ? { id: 'stub-os' } : null };
    },
    SchemaAwareParser: class {
      constructor(readonly options: { vendor: StubVendor }) {}
      parse(text: string): string[] {
        step('parse', text);
        if (text.includes(`crash-${name}`)) throw new Error('stub parser failure');
        return text.split('\n').filter((line) => line !== '');
      }
    },
    RuleEngine: class {
      buildIndex(rules: unknown[]): void {
        const ids = rules.map((r) => (r as StubRule).id);
        stubProbe().indexed.push(`${name}:${ids.join(',')}`);
        step('index', current, rules.length);
      }
      run(nodes: unknown[]): unknown[] {
        step('rules', current);
        return nodes.map(() => ({ passed: true }));
      }
    },
  };
}

export function stubRules(ids: string[]) {
  return {
    getRulesByVendor(_vendorId: string): StubRule[] {
      return ids.map((id) => ({ id }));
    },
  };
}
