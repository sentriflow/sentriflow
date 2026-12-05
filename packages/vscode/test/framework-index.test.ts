/**
 * The pure framework modules (src/frameworks/frameworkIndex.ts): related controls
 * per rule, the Rules view filter and the grouping by framework and control.
 */
import { describe, it, expect } from 'bun:test';
import {
  FRAMEWORK_FILTER_ALL,
  buildFrameworkIndex,
  groupByFramework,
  narrowToFramework,
  resolveFrameworkFilter,
  type BundledControl,
  type BundledFramework,
  type FrameworkFilter,
  type FrameworkGroup,
} from '../src/frameworks/frameworkIndex';
import { frameworkIndex as bundledIndex } from '../src/frameworks/bundled';

const A1: BundledControl = { id: 'A1', title: 'Control A1', ruleIds: ['R1', 'R2'] };
const A: BundledFramework = {
  slug: 'A',
  label: 'Framework A 1.0',
  disclaimer: 'Disclaimer A.',
  pageUrl: 'https://www.sentriflow.com.au/frameworks/A/',
  controls: [
    A1,
    { id: 'A2', title: 'Control A2', ruleIds: ['R2'] },
  ],
};
const B: BundledFramework = {
  slug: 'B',
  label: 'Framework B v2',
  disclaimer: 'Disclaimer B.',
  titleNote: 'Titles are short labels.',
  pageUrl: 'https://www.sentriflow.com.au/frameworks/B/',
  controls: [{ id: 'B1', title: 'Control B1', ruleIds: ['R2', 'R3'] }],
};

const index = buildFrameworkIndex([A, B]);

interface R {
  readonly id: string;
}
const R1: R = { id: 'R1' };
const R2: R = { id: 'R2' };
const R3: R = { id: 'R3' };
const R4: R = { id: 'R4' };
const RULES: readonly R[] = [R1, R2, R3, R4];

const ALL: FrameworkFilter = { kind: 'all' };
const ONLY_A: FrameworkFilter = { kind: 'framework', framework: A };
const ONLY_B: FrameworkFilter = { kind: 'framework', framework: B };
const UNKNOWN: FrameworkFilter = { kind: 'unknown', value: 'cis' };

/** "slug/control id" for each related control. */
const refs = (ruleId: string): string[] => index.controlsForRule(ruleId).map((r) => `${r.framework.slug}/${r.control.id}`);

/** A compact view of groupByFramework's result: slug, then control id, then rule ids. */
function shape(result: { readonly groups: readonly FrameworkGroup<R>[]; readonly unrelated: readonly R[] }): unknown {
  return {
    groups: result.groups.map((g) => ({ slug: g.framework.slug, controls: g.controls.map((c) => ({ id: c.control.id, rules: c.rules.map((r) => r.id) })) })),
    unrelated: result.unrelated.map((r) => r.id),
  };
}

describe('buildFrameworkIndex', () => {
  it('keeps the frameworks in order and finds them by slug', () => {
    expect(index.frameworks).toEqual([A, B]);
    expect(index.get('A')).toBe(A);
    expect(index.get('B')).toBe(B);
    expect(index.get('cis')).toBeUndefined();
  });

  it('lists the related controls of a rule in framework order, then file order', () => {
    expect(refs('R2')).toEqual(['A/A1', 'A/A2', 'B/B1']);
    expect(refs('R1')).toEqual(['A/A1']);
    expect(refs('R3')).toEqual(['B/B1']);
    expect(index.controlsForRule('R4')).toEqual([]);
    const [first] = index.controlsForRule('R2');
    expect(first?.framework).toBe(A);
    expect(first?.control).toBe(A1);
  });

  it('gives the related rule ids of a framework, and an empty set for an unknown slug', () => {
    expect([...index.relatedRuleIds('A')].sort()).toEqual(['R1', 'R2']);
    expect([...index.relatedRuleIds('B')].sort()).toEqual(['R2', 'R3']);
    expect(index.relatedRuleIds('cis').size).toBe(0);
  });

  it('an empty index relates nothing', () => {
    const empty = buildFrameworkIndex([]);
    expect(empty.frameworks).toEqual([]);
    expect(empty.controlsForRule('R1')).toEqual([]);
    expect(groupByFramework(RULES, ALL, empty)).toEqual({ groups: [], unrelated: [...RULES] });
  });
});

describe('resolveFrameworkFilter', () => {
  it('reads all, a missing value, an empty string and any non-string as all rules', () => {
    expect(FRAMEWORK_FILTER_ALL).toBe('all');
    for (const value of ['all', undefined, '', 42, null, true, {}, ['A']]) expect(resolveFrameworkFilter(value, index)).toEqual({ kind: 'all' });
  });

  it('reads a bundled slug as that framework', () => {
    const filter = resolveFrameworkFilter('A', index);
    expect(filter).toEqual({ kind: 'framework', framework: A });
    expect(filter.kind === 'framework' ? filter.framework : undefined).toBe(A);
  });

  it('reads any other string as unknown', () => {
    expect(resolveFrameworkFilter('cis', index)).toEqual({ kind: 'unknown', value: 'cis' });
    expect(resolveFrameworkFilter('a', index)).toEqual({ kind: 'unknown', value: 'a' });
  });
});

describe('narrowToFramework', () => {
  it('keeps the related rules of one framework, in input order', () => {
    expect(narrowToFramework([R4, R2, R1], ONLY_A, index)).toEqual([R2, R1]);
    expect(narrowToFramework(RULES, ONLY_B, index)).toEqual([R2, R3]);
  });

  it('returns a copy of every rule for all and for an unknown value', () => {
    for (const filter of [ALL, UNKNOWN]) {
      const out = narrowToFramework(RULES, filter, index);
      expect(out).toEqual([R1, R2, R3, R4]);
      expect(out).not.toBe(RULES);
    }
  });

  it('never adds a rule', () => {
    for (const filter of [ALL, UNKNOWN, ONLY_A, ONLY_B]) {
      for (const input of [[], [R4], [R3, R4], [R2], RULES]) {
        for (const r of narrowToFramework(input, filter, index)) expect(input).toContain(r);
      }
    }
    expect(narrowToFramework([R4], ONLY_A, index)).toEqual([]);
  });
});

describe('groupByFramework', () => {
  it('all: every framework with its controls in file order, a rule under every control that names it, then the unrelated rules', () => {
    expect(shape(groupByFramework(RULES, ALL, index))).toEqual({
      groups: [
        { slug: 'A', controls: [{ id: 'A1', rules: ['R1', 'R2'] }, { id: 'A2', rules: ['R2'] }] },
        { slug: 'B', controls: [{ id: 'B1', rules: ['R2', 'R3'] }] },
      ],
      unrelated: ['R4'],
    });
    const { groups } = groupByFramework(RULES, ALL, index);
    expect(groups[0]?.framework).toBe(A);
    expect(groups[0]?.controls[0]?.control).toBe(A1);
    expect(groups[0]?.controls[0]?.rules[0]).toBe(R1);
  });

  it('an unknown value groups like all', () => {
    expect(shape(groupByFramework(RULES, UNKNOWN, index))).toEqual(shape(groupByFramework(RULES, ALL, index)));
  });

  it('one framework: only its group, and no unrelated rules', () => {
    expect(shape(groupByFramework(RULES, ONLY_B, index))).toEqual({
      groups: [{ slug: 'B', controls: [{ id: 'B1', rules: ['R2', 'R3'] }] }],
      unrelated: [],
    });
  });

  it('keeps only controls with rules, and drops frameworks with no control left', () => {
    expect(groupByFramework([R4], ALL, index)).toEqual({ groups: [], unrelated: [R4] });
    expect(shape(groupByFramework([R1, R4], ALL, index))).toEqual({
      groups: [{ slug: 'A', controls: [{ id: 'A1', rules: ['R1'] }] }],
      unrelated: ['R4'],
    });
    expect(shape(groupByFramework([R3], ALL, index))).toEqual({ groups: [{ slug: 'B', controls: [{ id: 'B1', rules: ['R3'] }] }], unrelated: [] });
    expect(groupByFramework([R1], ONLY_B, index)).toEqual({ groups: [], unrelated: [] });
  });

  it('a rule only under a later control of a framework is not unrelated, also when the first control has rules', () => {
    const C: BundledFramework = {
      slug: 'C',
      label: 'Framework C',
      disclaimer: 'Disclaimer C.',
      pageUrl: 'https://www.sentriflow.com.au/frameworks/C/',
      controls: [
        { id: 'C1', title: 'Control C1', ruleIds: ['X1'] },
        { id: 'C2', title: 'Control C2', ruleIds: ['X2'] },
      ],
    };
    const D: BundledFramework = {
      slug: 'D',
      label: 'Framework D',
      disclaimer: 'Disclaimer D.',
      pageUrl: 'https://www.sentriflow.com.au/frameworks/D/',
      controls: [
        { id: 'D1', title: 'Control D1', ruleIds: ['X1'] },
        { id: 'D2', title: 'Control D2', ruleIds: ['X3'] },
      ],
    };
    const later = buildFrameworkIndex([C, D]);
    // X2 and X3 sit only under the second control of their framework.
    expect(shape(groupByFramework([{ id: 'X1' }, { id: 'X2' }, { id: 'X3' }, { id: 'X4' }], ALL, later))).toEqual({
      groups: [
        { slug: 'C', controls: [{ id: 'C1', rules: ['X1'] }, { id: 'C2', rules: ['X2'] }] },
        { slug: 'D', controls: [{ id: 'D1', rules: ['X1'] }, { id: 'D2', rules: ['X3'] }] },
      ],
      unrelated: ['X4'],
    });
    expect(shape(groupByFramework([{ id: 'X2' }, { id: 'X3' }, { id: 'X4' }], ALL, later))).toEqual({
      groups: [
        { slug: 'C', controls: [{ id: 'C2', rules: ['X2'] }] },
        { slug: 'D', controls: [{ id: 'D2', rules: ['X3'] }] },
      ],
      unrelated: ['X4'],
    });
  });

  it('keeps the order of the input rules inside a control', () => {
    expect(shape(groupByFramework([R3, R2], ALL, index))).toEqual({
      groups: [
        { slug: 'A', controls: [{ id: 'A1', rules: ['R2'] }, { id: 'A2', rules: ['R2'] }] },
        { slug: 'B', controls: [{ id: 'B1', rules: ['R3', 'R2'] }] },
      ],
      unrelated: [],
    });
  });
});

describe('bundled index', () => {
  it('is empty when the source runs without the build-time data', () => {
    expect(bundledIndex.frameworks).toEqual([]);
  });
});
