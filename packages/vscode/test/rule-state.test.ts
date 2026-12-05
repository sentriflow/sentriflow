/**
 * One rule state for every view and for the scan (src/services/ruleState.ts).
 *
 * A rule turned off through one view (vendor, category, rule id, a pack's
 * `disables` request, its pack being off) must look the same from every other
 * grouping, and the scan must select rules with the same test.
 */
import { describe, it, expect } from 'bun:test';
import { RuleEngine, SchemaAwareParser, getVendor, ruleAppliesToVendor } from '@sentriflow/core';
import type { IRule, RulePack } from '@sentriflow/core';
import { allRules, getRulesByVendor } from '@sentriflow/rules-default';
import {
  CUSTOM_RULES_PACK,
  applyPackOverrideChange,
  enableGroupPlan,
  enableRulePlan,
  groupStateOf,
  groupStateOfEntries,
  isRuleActive,
  listForScope,
  namesNoVendor,
  normalizePackOverrides,
  packOverridesForScope,
  packRuleVendors,
  planComeBack,
  ruleCategories,
  ruleState,
  ruleVendors,
  selectActiveRules,
  sourcesAfterPlan,
  updateDisabledRules,
  vendorGroupStateOf,
  type DisableSources,
  type PackOverride,
} from '../src/services/ruleState';

const P = 'P';
const DEFAULT = 'sf-default';

function rule(id: string, vendor: IRule['vendor'], category?: IRule['category']): IRule {
  return {
    id,
    selector: 'hostname',
    vendor,
    category,
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: () => ({ passed: true, message: '', ruleId: id, nodeId: '', level: 'info' }),
  };
}

const R1 = rule('R1', 'cisco-ios', 'A');
const R2 = rule('R2', ['cisco-ios', 'cisco-nxos'], 'B');
const R3 = rule('R3', undefined, 'A');
/** An explicit `vendor: 'common'`, like NET-IP-001 in the built-in pack. */
const RC = rule('RC', 'common', 'A');
const R4 = rule('R4', 'cisco-ios', 'B');

interface SourceOverrides {
  disabledRules?: string[];
  packOverrides?: Record<string, PackOverride>;
  packsOff?: string[];
  defaultRequests?: { all?: boolean; rules?: string[]; vendors?: string[] };
}

function sources(o: SourceOverrides = {}): DisableSources {
  return {
    disabledRules: new Set(o.disabledRules ?? []),
    packOverrides: o.packOverrides ?? {},
    packsOff: new Set(o.packsOff ?? []),
    defaultRequests: {
      all: o.defaultRequests?.all ?? false,
      rules: new Set(o.defaultRequests?.rules ?? []),
      vendors: new Set(o.defaultRequests?.vendors ?? []),
    },
  };
}

const ids = (rules: readonly IRule[]): string[] => rules.map((r) => r.id);

describe('ruleVendors and ruleCategories', () => {
  it('fall back to common and Uncategorized', () => {
    expect(ruleVendors(R3)).toEqual(['common']);
    expect(ruleVendors(RC)).toEqual(['common']);
    expect(ruleVendors(R2)).toEqual(['cisco-ios', 'cisco-nxos']);
    expect(ruleCategories(rule('X', undefined))).toEqual(['Uncategorized']);
    expect(ruleCategories(R1)).toEqual(['A']);
  });
});

describe('cross-view state', () => {
  it('a vendor off shows the same in every view', () => {
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['cisco-ios'] } } });
    expect(ruleState(R1, P, DEFAULT, s)).toBe('disabled');
    expect(ruleState(R2, P, DEFAULT, s)).toBe('partial');
    expect(ruleState(R3, P, DEFAULT, s)).toBe('enabled');
    expect(ruleState(RC, P, DEFAULT, s)).toBe('enabled');
    // category A node
    expect(groupStateOf([R1, R3], P, DEFAULT, s)).toBe('partial');
    // a group holding a shared rule (a tag or a control with R1 and R2)
    expect(groupStateOf([R1, R2], P, DEFAULT, s)).toBe('partial');
    // vendor cisco-ios node: its state for IOS files, where neither runs
    expect(vendorGroupStateOf([R1, R2], P, DEFAULT, s, 'cisco-ios')).toBe('disabled');
    // vendor cisco-nxos node: R2 runs on NX-OS files
    expect(vendorGroupStateOf([R2], P, DEFAULT, s, 'cisco-nxos')).toBe('enabled');
    // a control holding R1
    expect(groupStateOf([R1], P, DEFAULT, s)).toBe('disabled');
    // vendor common node
    expect(vendorGroupStateOf([R3, RC], P, DEFAULT, s, 'common')).toBe('enabled');
    // the scan agrees: R1 never runs on IOS files, R3 and RC still do
    for (const r of [R3, RC]) expect(isRuleActive(r, P, DEFAULT, s, 'cisco-ios')).toBe(true);
    expect(isRuleActive(R1, P, DEFAULT, s, 'cisco-ios')).toBe(false);
    expect(isRuleActive(R2, P, DEFAULT, s, 'cisco-nxos')).toBe(true);
  });

  it('a vendor-less rule and an explicit common rule both follow the common switch', () => {
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['common'] } } });
    for (const r of [R3, RC]) {
      expect(ruleState(r, P, DEFAULT, s)).toBe('disabled');
      expect(isRuleActive(r, P, DEFAULT, s, 'cisco-ios')).toBe(false);
      expect(isRuleActive(r, P, DEFAULT, s, 'juniper-junos')).toBe(false);
      expect(isRuleActive(r, P, DEFAULT, s)).toBe(false);
    }
    expect(ruleState(R1, P, DEFAULT, s)).toBe('enabled');
  });

  it('a category off shows the same in every view', () => {
    const s = sources({ packOverrides: { [P]: { disabledCategories: ['A'] } } });
    expect(ruleState(R1, P, DEFAULT, s)).toBe('disabled');
    expect(ruleState(R3, P, DEFAULT, s)).toBe('disabled');
    expect(ruleState(R2, P, DEFAULT, s)).toBe('enabled');
    // vendor common node
    expect(vendorGroupStateOf([R3, RC], P, DEFAULT, s, 'common')).toBe('disabled');
    // vendor cisco-ios node
    expect(vendorGroupStateOf([R1, R2], P, DEFAULT, s, 'cisco-ios')).toBe('partial');
    // category A node, category B node
    expect(groupStateOf([R1, R3, RC], P, DEFAULT, s)).toBe('disabled');
    expect(groupStateOf([R2, R4], P, DEFAULT, s)).toBe('enabled');
    // the switch is pack-wide: other packs keep the category
    expect(ruleState(R1, 'Q', DEFAULT, s)).toBe('enabled');
  });

  it('a rule off by id shows the same in every view', () => {
    const s = sources({ disabledRules: ['R2'] });
    expect(ruleState(R2, P, DEFAULT, s)).toBe('disabled');
    // vendor cisco-nxos node [R2]
    expect(vendorGroupStateOf([R2], P, DEFAULT, s, 'cisco-nxos')).toBe('disabled');
    // vendor cisco-ios node [R1, R2, R4]
    expect(vendorGroupStateOf([R1, R2, R4], P, DEFAULT, s, 'cisco-ios')).toBe('partial');
    // category B node [R2, R4]
    expect(groupStateOf([R2, R4], P, DEFAULT, s)).toBe('partial');
    // a control holding only R2
    expect(groupStateOf([R2], P, DEFAULT, s)).toBe('disabled');
    // the scan agrees for both vendors
    expect(isRuleActive(R2, P, DEFAULT, s, 'cisco-ios')).toBe(false);
    expect(isRuleActive(R2, P, DEFAULT, s, 'cisco-nxos')).toBe(false);
  });

  it('a rule with an empty vendor list never runs and shows disabled', () => {
    const E = rule('E', [], 'A');
    expect(namesNoVendor(E)).toBe(true);
    expect(namesNoVendor(R3)).toBe(false);
    expect(ruleVendors(E)).toEqual(['common']);
    expect(ruleState(E, CUSTOM_RULES_PACK, DEFAULT, sources())).toBe('disabled');
    for (const vendorId of ['cisco-ios', 'juniper-junos', undefined]) {
      expect(
        selectActiveRules({ defaultPack: DEFAULT, defaultRules: [], packs: [], customRules: [E], sources: sources(), vendorId }),
      ).toEqual([]);
    }
  });

  it('a pack turned off shows every rule disabled', () => {
    const s = sources({ packsOff: [P] });
    expect(groupStateOf([R1, R2, R3], P, DEFAULT, s)).toBe('disabled');
    expect(groupStateOf([R1, R2, R3], 'Q', DEFAULT, s)).toBe('enabled');
  });

  it("a pack's disables request shows on the built-in pack only", () => {
    const s = sources({ defaultRequests: { vendors: ['cisco-ios'] } });
    expect(ruleState(R1, DEFAULT, DEFAULT, s)).toBe('disabled');
    expect(ruleState(R2, DEFAULT, DEFAULT, s)).toBe('partial');
    // common rules do not run on IOS files while the request stands
    expect(ruleState(R3, DEFAULT, DEFAULT, s)).toBe('partial');
    expect(ruleState(R1, P, DEFAULT, s)).toBe('enabled');
    const all = sources({ defaultRequests: { all: true } });
    expect(groupStateOf([R1, R2, R3], DEFAULT, DEFAULT, all)).toBe('disabled');
    const byId = sources({ defaultRequests: { rules: ['R3'] } });
    expect(ruleState(R3, DEFAULT, DEFAULT, byId)).toBe('disabled');
  });

  it("a request for a vendor whose scans run no common rules leaves common rules enabled", () => {
    const base = sources({ defaultRequests: { vendors: ['aruba-aoscx', 'cisco-ios'] } });
    const withScans: DisableSources = {
      ...base,
      defaultRequests: {
        ...base.defaultRequests,
        vendorRuleIds: new Map([
          ['aruba-aoscx', new Set(['R-ARUBA'])],
          ['cisco-ios', new Set(['R1', 'R3'])],
        ]),
      },
    };
    expect(ruleState(R3, DEFAULT, DEFAULT, withScans)).toBe('partial');
    const arubaOnly: DisableSources = {
      ...withScans,
      defaultRequests: { ...withScans.defaultRequests, vendors: new Set(['aruba-aoscx']) },
    };
    expect(ruleState(R3, DEFAULT, DEFAULT, arubaOnly)).toBe('enabled');
  });

  it('By Tag state is computed over (rule, pack) pairs', () => {
    // R1 lives in the built-in pack and in a registered pack X that overrides it
    const s = sources({ packOverrides: { X: { disabledVendors: ['cisco-ios'] } } });
    const tag = [
      { rule: R1, pack: DEFAULT },
      { rule: R1, pack: 'X' },
    ];
    expect(groupStateOfEntries(tag, DEFAULT, s)).toBe('partial');
    expect(groupStateOfEntries([{ rule: R1, pack: 'X' }], DEFAULT, s)).toBe('disabled');
    expect(groupStateOfEntries([], DEFAULT, s)).toBe('enabled');
  });

  it('groupStateOf of no rules is enabled', () => {
    expect(groupStateOf([], P, DEFAULT, sources())).toBe('enabled');
  });
});

describe('selectActiveRules', () => {
  const base = { defaultPack: DEFAULT, packs: [], customRules: [] };

  it('the scan honours every source, for the built-in pack too', () => {
    // The caller narrows the built-in rules to the file's vendor, as getRulesByVendor does
    const defaultRulesFor = (vendorId: string): IRule[] =>
      [R1, R2, R3, RC].filter((r) => ruleAppliesToVendor(r, vendorId));
    const select = (s: DisableSources, vendorId: string): string[] =>
      ids(selectActiveRules({ ...base, defaultRules: defaultRulesFor(vendorId), sources: s, vendorId }));

    const vendorOff = sources({ packOverrides: { [DEFAULT]: { disabledVendors: ['cisco-ios'] } } });
    expect(select(vendorOff, 'cisco-ios')).toEqual(['R3', 'RC']);
    expect(select(vendorOff, 'cisco-nxos')).toEqual(['R2', 'R3', 'RC']);

    const categoryOff = sources({ packOverrides: { [DEFAULT]: { disabledCategories: ['A'] } } });
    expect(select(categoryOff, 'cisco-ios')).toEqual(['R2']);

    expect(select(sources({ packsOff: [DEFAULT] }), 'cisco-ios')).toEqual([]);

    const requested = sources({ defaultRequests: { vendors: ['cisco-ios'] } });
    expect(select(requested, 'cisco-ios')).toEqual([]);
    expect(select(requested, 'cisco-nxos')).toEqual(['R2', 'R3', 'RC']);

    expect(select(sources({ disabledRules: ['R2'] }), 'cisco-nxos')).toEqual(['R3', 'RC']);
  });

  it('a disabled vendor removes real findings', () => {
    const vendor = getVendor('cisco-ios');
    const config = ['hostname r1', 'line vty 0 4', ' transport input telnet', ''].join('\n');
    const nodes = new SchemaAwareParser({ vendor }).parse(config);
    const iosOnly = new Set(
      allRules
        .filter((r) => ruleVendors(r).length === 1 && ruleVendors(r)[0] === 'cisco-ios')
        .map((r) => r.id),
    );

    const failedIosOnly = (s: DisableSources): string[] => {
      const engine = new RuleEngine();
      engine.buildIndex(
        selectActiveRules({
          ...base,
          defaultRules: getRulesByVendor('cisco-ios'),
          sources: s,
          vendorId: 'cisco-ios',
        }),
      );
      return engine
        .run(nodes)
        .filter((r) => !r.passed && iosOnly.has(r.ruleId))
        .map((r) => r.ruleId);
    };

    expect(failedIosOnly(sources()).length).toBeGreaterThan(0);
    expect(
      failedIosOnly(sources({ packOverrides: { [DEFAULT]: { disabledVendors: ['cisco-ios'] } } })),
    ).toEqual([]);
  });

  it('registered packs and custom rules follow the same rules', () => {
    const X1 = rule('R1', 'cisco-ios', 'A');
    const X: RulePack = {
      name: 'X',
      version: '1.0.0',
      publisher: 'test',
      priority: 300,
      rules: [X1, rule('X2', 'cisco-ios', 'B')],
    };
    const xIosOff = sources({ packOverrides: { X: { disabledVendors: ['cisco-ios'] } } });
    expect(
      ids(selectActiveRules({ ...base, defaultRules: [], packs: [X], sources: xIosOff, vendorId: 'cisco-ios' })),
    ).not.toContain('R1');
    // X's version wins while it runs
    const selected = selectActiveRules({ ...base, defaultRules: [R1], packs: [X], sources: sources(), vendorId: 'cisco-ios' });
    expect(selected).toEqual([X1, X.rules[1] as IRule]);
    // With X's version off, the built-in R1 runs: its own node shows it enabled
    expect(
      selectActiveRules({ ...base, defaultRules: [R1], packs: [X], sources: xIosOff, vendorId: 'cisco-ios' }),
    ).toEqual([R1]);
    // registered-pack rules for another vendor are not selected
    expect(
      selectActiveRules({ ...base, defaultRules: [], packs: [X], sources: sources(), vendorId: 'juniper-junos' }),
    ).toEqual([]);

    const C1 = rule('C1', undefined, 'A');
    expect(
      ids(selectActiveRules({ ...base, defaultRules: [], customRules: [C1], sources: sources(), vendorId: 'cisco-ios' })),
    ).toEqual(['C1']);
    expect(
      selectActiveRules({
        ...base,
        defaultRules: [],
        customRules: [C1],
        sources: sources({ packsOff: [CUSTOM_RULES_PACK] }),
        vendorId: 'cisco-ios',
      }),
    ).toEqual([]);
    expect(
      selectActiveRules({
        ...base,
        defaultRules: [],
        customRules: [C1],
        sources: sources({ packOverrides: { [CUSTOM_RULES_PACK]: { disabledCategories: ['A'] } } }),
        vendorId: 'cisco-ios',
      }),
    ).toEqual([]);
  });
});

describe('enable plans', () => {
  const packRules = [R1, R2, R3, R4];

  it('enableRulePlan turns on one rule under a disabled vendor', () => {
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['cisco-ios'] } } });
    expect(enableRulePlan(R1, P, DEFAULT, packRules, s)).toEqual({
      enableVendors: ['cisco-ios'],
      enableCategories: [],
      enableRules: [],
      disableRules: ['R4'],
    });
  });

  it('enableRulePlan turns on one rule under a disabled category', () => {
    const s = sources({ packOverrides: { [P]: { disabledCategories: ['A'] } } });
    expect(enableRulePlan(R1, P, DEFAULT, packRules, s)).toEqual({
      enableVendors: [],
      enableCategories: ['A'],
      enableRules: [],
      disableRules: ['R3'],
    });
  });

  it('enableRulePlan removes the rule id when it is off by id', () => {
    const s = sources({ disabledRules: ['R1', 'R4'] });
    expect(enableRulePlan(R1, P, DEFAULT, packRules, s)).toEqual({
      enableVendors: [],
      enableCategories: [],
      enableRules: ['R1'],
      disableRules: [],
    });
  });

  it('enabling a partly disabled vendor node turns every rule under it on', () => {
    // vendor cisco-ios node [R1, R2, R4]; R1 is also off by id
    const s = sources({ disabledRules: ['R1'], packOverrides: { [P]: { disabledVendors: ['cisco-ios'] } } });
    expect(groupStateOf([R1, R2, R4], P, DEFAULT, s)).toBe('partial');
    const plan = enableGroupPlan([R1, R2, R4], P, DEFAULT, packRules, s);
    expect(plan).toEqual({ enableVendors: ['cisco-ios'], enableCategories: [], enableRules: ['R1'], disableRules: [] });
    expect(groupStateOf([R1, R2, R4], P, DEFAULT, sourcesAfterPlan(s, P, plan))).toBe('enabled');
  });

  it('enabling a category node clears the vendor switches its rules need', () => {
    // category B node [R2, R4]; cisco-ios is off, R1 (category A) stays off
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['cisco-ios'] } } });
    const plan = enableGroupPlan([R2, R4], P, DEFAULT, packRules, s);
    expect(plan).toEqual({ enableVendors: ['cisco-ios'], enableCategories: [], enableRules: [], disableRules: ['R1'] });
    const after = sourcesAfterPlan(s, P, plan);
    expect(groupStateOf([R2, R4], P, DEFAULT, after)).toBe('enabled');
    expect(ruleState(R1, P, DEFAULT, after)).toBe('disabled');
  });

  it('a vendor node is enabled for its own files, other vendor switches stay', () => {
    // vendor cisco-ios node [R1, R2, R4] with both Cisco switches off
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['cisco-ios', 'cisco-nxos'] } } });
    expect(vendorGroupStateOf([R1, R2, R4], P, DEFAULT, s, 'cisco-ios')).toBe('disabled');
    const plan = enableGroupPlan([R1, R2, R4], P, DEFAULT, packRules, s, { vendorId: 'cisco-ios' });
    expect(plan).toEqual({ enableVendors: ['cisco-ios'], enableCategories: [], enableRules: [], disableRules: [] });
    const after = sourcesAfterPlan(s, P, plan);
    expect(vendorGroupStateOf([R1, R2, R4], P, DEFAULT, after, 'cisco-ios')).toBe('enabled');
    expect(isRuleActive(R2, P, DEFAULT, after, 'cisco-nxos')).toBe(false);
  });

  it('enabling one rule under a disabled vendor brings shared rules back and keeps the others off', () => {
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['cisco-ios'] } } });
    const plan = enableRulePlan(R1, P, DEFAULT, packRules, s);
    expect(plan.disableRules).toEqual(['R4']);
    // R2 was off on IOS files only; the switch is back on and R2 runs everywhere
    expect(planComeBack(plan, [R1], P, DEFAULT, packRules, s)).toEqual(['R2']);
    expect(ruleState(R2, P, DEFAULT, sourcesAfterPlan(s, P, plan))).toBe('enabled');
  });

  it('an id another pack also provides is never kept off by an enable plan', () => {
    const s = sources({ packOverrides: { [P]: { disabledVendors: ['cisco-ios'] } } });
    const plan = enableGroupPlan([R1], P, DEFAULT, packRules, s, { otherPackIds: new Set(['R4']) });
    expect(plan.disableRules).toEqual([]);
    expect(planComeBack(plan, [R1], P, DEFAULT, packRules, s)).toEqual(['R2', 'R4']);
  });

  it('enabling a group whose rules are all enabled changes nothing', () => {
    expect(enableGroupPlan([R1, R2], P, DEFAULT, packRules, sources())).toEqual({
      enableVendors: [],
      enableCategories: [],
      enableRules: [],
      disableRules: [],
    });
  });
});

describe('setting writers', () => {
  it('updateDisabledRules', () => {
    expect(updateDisabledRules(['X'], ['R1', 'R2'], true)).toEqual(['X', 'R1', 'R2']);
    expect(updateDisabledRules(['R1,X'], ['R1'], true)).toEqual(['R1', 'X']);
    expect(updateDisabledRules(['R1,X', 'R2'], ['R1', 'R2'], false)).toEqual(['X']);
    expect(updateDisabledRules([], ['R1'], false)).toEqual([]);
    expect(updateDisabledRules([' R1 ', 'R1'], [], true)).toEqual(['R1']);
  });

  it('applyPackOverrideChange merges into the pack entry', () => {
    const current = { [P]: { disabledVendors: ['cisco-ios'], disabledCategories: ['A'] }, Q: { disabledVendors: ['vyos'] } };
    expect(applyPackOverrideChange(current, P, { disableVendors: ['cisco-nxos'] })).toEqual({
      [P]: { disabledVendors: ['cisco-ios', 'cisco-nxos'], disabledCategories: ['A'] },
      Q: { disabledVendors: ['vyos'] },
    });
    expect(applyPackOverrideChange(current, P, { enableCategories: ['A'] })).toEqual({
      [P]: { disabledVendors: ['cisco-ios'] },
      Q: { disabledVendors: ['vyos'] },
    });
    // an empty pack entry is deleted, an empty map is undefined
    expect(applyPackOverrideChange(current, P, { enableVendors: ['cisco-ios'], enableCategories: ['A'] })).toEqual({
      Q: { disabledVendors: ['vyos'] },
    });
    expect(applyPackOverrideChange({ Q: { disabledVendors: ['vyos'] } }, 'Q', { enableVendors: ['vyos'] })).toBeUndefined();
    expect(applyPackOverrideChange({}, P, { disableCategories: ['A', 'A'] })).toEqual({ [P]: { disabledCategories: ['A'] } });
    // the input is not changed
    expect(current[P].disabledVendors).toEqual(['cisco-ios']);
  });

  it('listForScope masks a lower scope with an empty list', () => {
    expect(listForScope(['R1'], ['R2'])).toEqual(['R1']);
    expect(listForScope([], ['R2'])).toEqual([]);
    expect(listForScope([], [])).toBeUndefined();
    expect(listForScope([], undefined)).toBeUndefined();
  });

  it('packOverridesForScope masks lower-scope switches so the merge gives the wanted value', () => {
    const lower = { [P]: { disabledVendors: ['cisco-ios'], disabledCategories: ['A'] }, Q: { disabledVendors: ['vyos'] } };
    expect(packOverridesForScope({ [P]: { disabledCategories: ['A'] } }, lower)).toEqual({
      [P]: { disabledVendors: [], disabledCategories: ['A'] },
      Q: { disabledVendors: [] },
    });
    expect(packOverridesForScope(undefined, undefined)).toBeUndefined();
    expect(packOverridesForScope({ R: { disabledVendors: ['x'] } }, {})).toEqual({ R: { disabledVendors: ['x'] } });
  });

  it('normalizePackOverrides keeps string lists only', () => {
    expect(
      normalizePackOverrides({
        P: { disabledVendors: ['cisco-ios', 3], disabledCategories: 'A' },
        Q: null,
        R: { disabledCategories: ['B'] },
      }),
    ).toEqual({ P: { disabledVendors: ['cisco-ios'] }, R: { disabledCategories: ['B'] } });
    expect(normalizePackOverrides(['P'])).toEqual({});
    expect(normalizePackOverrides(undefined)).toEqual({});
  });
});

describe('built-in rules count under the vendors whose scans run them', () => {
  /** R2 names IOS and NX-OS, but only the IOS scan runs it (like NET-IP-001 and the Aruba platforms). */
  const builtInVendors = new Map<IRule, readonly string[]>([
    [R1, ['cisco-ios']],
    [R2, ['cisco-ios']],
    [RC, ['cisco-ios', 'cisco-nxos']],
  ]);
  const withScans = (o: SourceOverrides = {}): DisableSources => ({ ...sources(o), builtInVendors });

  it('packRuleVendors keeps only scanned vendors for the built-in pack', () => {
    expect(packRuleVendors(R2, DEFAULT, DEFAULT, withScans())).toEqual(['cisco-ios']);
    expect(packRuleVendors(R2, P, DEFAULT, withScans())).toEqual(['cisco-ios', 'cisco-nxos']);
    expect(packRuleVendors(R2, DEFAULT, DEFAULT, sources())).toEqual(['cisco-ios', 'cisco-nxos']);
    expect(packRuleVendors(RC, DEFAULT, DEFAULT, withScans())).toEqual(['common']);
    // a rule the map does not know keeps its names
    expect(packRuleVendors(R4, DEFAULT, DEFAULT, withScans())).toEqual(['cisco-ios']);
  });

  it('a vendor switch the scan never reaches does not change the rule state', () => {
    const off = withScans({ packOverrides: { [DEFAULT]: { disabledVendors: ['cisco-nxos'] } } });
    expect(ruleState(R2, DEFAULT, DEFAULT, off)).toBe('enabled');
    expect(isRuleActive(R2, DEFAULT, DEFAULT, off, 'cisco-ios')).toBe(true);
    // without the scan map, the named NX-OS vendor counts
    expect(ruleState(R2, DEFAULT, DEFAULT, sources({ packOverrides: { [DEFAULT]: { disabledVendors: ['cisco-nxos'] } } }))).toBe('partial');
    // another pack's rule keeps every vendor it names
    expect(ruleState(R2, P, DEFAULT, withScans({ packOverrides: { [P]: { disabledVendors: ['cisco-nxos'] } } }))).toBe('partial');
  });

  it('Enable never turns on a vendor switch the scan never reaches', () => {
    const off = withScans({ disabledRules: ['R2'], packOverrides: { [DEFAULT]: { disabledVendors: ['cisco-nxos'] } } });
    expect(enableRulePlan(R2, DEFAULT, DEFAULT, [R1, R2], off).enableVendors).toEqual([]);
  });
});
