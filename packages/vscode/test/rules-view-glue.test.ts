/**
 * The glue between the rule-state module and VS Code: the Rules view's node
 * states, its Enable and Disable commands, the settings they write (user and
 * workspace scopes) and the rules a scan selects (getAllRules). Runs on the
 * fake `vscode` module in fake-vscode.ts.
 */
import { describe, it, expect, beforeEach } from 'bun:test';
import { effective, env, messages, quickPick, resetFake, scopes } from './fake-vscode';
import type { PickItem } from './fake-vscode';
import type { IRule, JsonRule, RulePack } from '@sentriflow/core';
import type { ExtensionState } from '../src/state/context';
import type { RuleTreeItem as RuleTreeItemType } from '../src/providers/RulesTreeProvider';
import type { RuleState } from '../src/services/ruleState';

const { initState } = await import('../src/state/context');
const ruleManager = await import('../src/services/ruleManager');
const { RulesTreeProvider } = await import('../src/providers/RulesTreeProvider');
const commands = await import('../src/commands/rules');
const toggles = await import('../src/commands/ruleToggles');
const packManager = await import('../src/services/packManager');
const packsCommands = await import('../src/commands/packs');
const { SettingsWebviewProvider } = await import('../src/providers/SettingsWebviewProvider');
const { allRules, getRulesByVendor } = await import('@sentriflow/rules-default');
const { bundledFrameworks } = await import('../scripts/framework-data');
const { buildFrameworkIndex } = await import('../src/frameworks/frameworkIndex');
const { SentriFlowHoverProvider } = await import('../src/providers/HoverProvider');
const { RuleEngine, SchemaAwareParser, getVendor, compileJsonRule } = await import('@sentriflow/core');
const { onConfigurationChange } = await import('../src/handlers/events');
const { FILTERED_SCOPE_NOTE, FILTERED_TAG_NOTE } = await import('../src/frameworks/frameworkText');

const DEFAULT = 'sf-default';
const defaultPack: RulePack = { name: DEFAULT, version: '0', publisher: '', priority: 0, rules: [] };
const registeredPacks = new Map<string, RulePack>();
const disabledRuleIds = new Set<string>();
let customRules: JsonRule[] = [];
const customRulesLoader = {
  getRules: (): JsonRule[] => (effective('customRules.enabled') === false ? [] : customRules),
  getRulesForDisplay: (): JsonRule[] => customRules,
};

// The frameworks the built extension bundles (the build's define is absent in tests)
const FRAMEWORKS = buildFrameworkIndex(bundledFrameworks({ published: true }));
const tree = new RulesTreeProvider();
tree.initialize(
  () => defaultPack,
  () => registeredPacks,
  () => allRules,
  ruleManager.readDisableSources,
  () => customRules,
  FRAMEWORKS,
);
const state = {
  defaultPack,
  registeredPacks,
  disabledRuleIds,
  currentRuleMap: new Map<string, IRule>(),
  rulesVersion: 0,
  lastIndexedVersion: -1,
  lastIndexedVendorId: null,
  outputChannel: { appendLine() {}, show() {} },
  rulesTreeProvider: tree,
  settingsWebviewProvider: { refresh() {} },
  customRulesLoader,
  debugMode: false,
  scanVersions: new Map<string, number>(),
  debounceTimers: new Map<string, unknown>(),
  documentVendorOverrides: new Map<string, string>(),
  // a rule pack's disables prompt counts as already answered
  context: { workspaceState: { get: () => true, update: async () => undefined } },
};
initState(state as unknown as ExtensionState);

function find<T>(list: readonly T[], test: (value: T) => boolean, what: string): T {
  const found = list.find(test);
  if (found === undefined) throw new Error(`not found: ${what}`);
  return found;
}

const iosOnly = allRules.filter((r) => r.vendor === 'cisco-ios');
const R_IOS = find(iosOnly, () => true, 'an IOS-only rule');
const R_IOS2 = find(iosOnly, (r) => r.id !== R_IOS.id, 'a second IOS-only rule');
const R_SHARED = find(
  allRules,
  (r) => Array.isArray(r.vendor) && r.vendor.includes('cisco-ios') && r.vendor.includes('cisco-nxos'),
  'an IOS and NX-OS rule',
);
const R_COMMON = find(allRules, (r) => r.vendor === 'common' || r.vendor === undefined, 'a common rule');

type Item = RuleTreeItemType;

function grouping(value: string): void {
  scopes.workspace['treeGrouping'] = value;
  tree.refresh();
}
function packNode(pack = DEFAULT): Item {
  tree.refresh();
  return find(tree.getChildren(undefined), (n) => n.itemType === 'pack' && n.packName === pack, `pack ${pack}`);
}
function vendorNode(vendor: string, pack = DEFAULT): Item {
  return find(tree.getChildren(packNode(pack)), (n) => n.vendorId === vendor, `vendor ${vendor}`);
}
function ruleNode(id: string, vendor: string, pack = DEFAULT): Item {
  return find(tree.getChildren(vendorNode(vendor, pack)), (n) => n.rule?.id === id, `rule ${id}`);
}
const scan = (vendor: string): IRule[] => ruleManager.getAllRules(vendor);
const scanIds = (vendor: string): string[] => scan(vendor).map((r) => r.id);
const warnings = (): string[] => messages.filter((m) => m.kind === 'warning').map((m) => m.text);
const infos = (): string[] => messages.filter((m) => m.kind === 'info').map((m) => m.text);

function rule(id: string, vendor: IRule['vendor'], category: string, tag?: string): IRule {
  return {
    id,
    selector: 'hostname',
    vendor,
    category,
    metadata: { level: 'warning', obu: 't', owner: 't', ...(tag ? { tags: [{ type: 'security', label: tag }] } : {}) },
    check: () => ({ passed: true, message: '', ruleId: id, nodeId: '', level: 'info' }),
  };
}

beforeEach(() => {
  resetFake();
  registeredPacks.clear();
  disabledRuleIds.clear();
  customRules = [];
  tree.refresh();
});

describe('settings scopes', () => {
  it('a rule disabled in user settings is enabled from the tree with a folder open', async () => {
    scopes.user['disabledRules'] = [R_IOS.id];
    expect(ruleNode(R_IOS.id, 'cisco-ios').state).toBe('disabled');
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(effective('disabledRules')).toEqual([]);
    expect(scopes.workspace['disabledRules']).toEqual([]);
    expect(ruleNode(R_IOS.id, 'cisco-ios').state).toBe('enabled');
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(warnings()).toEqual([]);
  });

  it('a rule disabled in workspace settings only is enabled', async () => {
    scopes.workspace['disabledRules'] = [R_IOS.id, R_IOS2.id];
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(effective('disabledRules')).toEqual([R_IOS2.id]);
    expect(scopes.user['disabledRules']).toBeUndefined();
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(scanIds('cisco-ios')).not.toContain(R_IOS2.id);
  });

  it('enabling a rule never turns on or off a rule it does not name, with both scopes set', async () => {
    // the workspace list replaces the user list: R_IOS2 runs, R_IOS does not
    scopes.user['disabledRules'] = [R_IOS2.id];
    scopes.workspace['disabledRules'] = [R_IOS.id];
    expect(scanIds('cisco-ios')).toContain(R_IOS2.id);
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(scanIds('cisco-ios')).toContain(R_IOS2.id);
    expect(ruleNode(R_IOS2.id, 'cisco-ios').state).toBe('enabled');
  });

  it('disabling a rule keeps the user list in force', async () => {
    scopes.user['disabledRules'] = [R_IOS2.id];
    await commands.cmdDisableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(effective('disabledRules')).toEqual([R_IOS2.id, R_IOS.id]);
    expect(scanIds('cisco-ios')).not.toContain(R_IOS2.id);
  });

  it('a vendor switched off in user settings is enabled from the tree', async () => {
    scopes.user['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios'] } };
    expect(vendorNode('cisco-ios').state).toBe('disabled');
    await commands.cmdEnableTreeItem(vendorNode('cisco-ios'));
    expect(vendorNode('cisco-ios').state).toBe('enabled');
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(warnings()).toEqual([]);
  });

  it('a category in user settings is enabled while other workspace switches stay', async () => {
    const category = String(R_IOS.category);
    scopes.user['packOverrides'] = { [DEFAULT]: { disabledCategories: [category] } };
    scopes.workspace['packOverrides'] = { Other: { disabledVendors: ['vyos'] } };
    grouping('category');
    const node = find(tree.getChildren(packNode()), (n) => n.categoryId === category, `category ${category}`);
    expect(node.state).toBe('disabled');
    await commands.cmdEnableTreeItem(node);
    expect(scopes.workspace['packOverrides']).toEqual({
      [DEFAULT]: { disabledCategories: [] },
      Other: { disabledVendors: ['vyos'] },
    });
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    grouping('category');
    expect(find(tree.getChildren(packNode()), (n) => n.categoryId === category, 'category').state).toBe('enabled');
  });

  it('with no folder open, writes go to user settings', async () => {
    env.folderOpen = false;
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    await commands.cmdDisableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(scopes.user['packOverrides']).toEqual({ [DEFAULT]: { disabledVendors: ['cisco-ios'] } });
    expect(scopes.user['disabledRules']).toEqual([R_IOS.id]);
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(scopes.workspace).toEqual({});
  });

  it('the rule-pack warning appears only when a pack request names the rule', async () => {
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { rules: [R_IOS.id] } });
    scopes.user['disabledRules'] = [R_IOS2.id];
    await commands.cmdEnableTreeItem(ruleNode(R_IOS2.id, 'cisco-ios'));
    expect(warnings()).toEqual([]);
    messages.length = 0;
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(warnings().length).toBe(1);
    expect(warnings()[0]).toContain("'Asker'");
    expect(infos()).toEqual([]);
  });
});

describe('pack nodes show their rules', () => {
  it('a pack with every vendor off shows disabled and the scan runs nothing', async () => {
    for (const vendor of tree.getChildren(packNode())) await commands.cmdDisableTreeItem(vendor);
    expect(packNode().state).toBe('disabled');
    expect(packNode().contextValue).toBe('pack-disabled');
    expect(scan('cisco-ios')).toEqual([]);
    expect(scan('juniper-junos')).toEqual([]);
  });

  it('a pack with one vendor off is partly disabled, and Enable turns every rule on', async () => {
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    expect(packNode().state).toBe('partial');
    expect(packNode().contextValue).toBe('pack-partial');
    await commands.cmdEnableTreeItem(packNode());
    expect(packNode().state).toBe('enabled');
    expect(effective('packOverrides')).toEqual({});
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
  });

  it('a pack turned off shows disabled', async () => {
    await commands.cmdDisableTreeItem(packNode());
    expect(packNode().state).toBe('disabled');
    expect(scan('cisco-ios')).toEqual([]);
  });
});

describe('vendor switches', () => {
  it('getAllRules applies the built-in pack switches', async () => {
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios'] } };
    expect(scanIds('cisco-ios')).not.toContain(R_IOS.id);
    expect(scanIds('cisco-ios')).not.toContain(R_SHARED.id);
    expect(scanIds('cisco-nxos')).toContain(R_SHARED.id);
  });

  it('a vendor node shows disabled for its files when its switch is off, and Disable again changes nothing', async () => {
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    expect(vendorNode('cisco-ios').state).toBe('disabled');
    // the shared rule still runs on NX-OS files
    expect(ruleNode(R_SHARED.id, 'cisco-ios').state).toBe('partial');
    const before = JSON.stringify(scopes);
    messages.length = 0;
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    expect(JSON.stringify(scopes)).toBe(before);
    expect(infos()).toEqual([`SentriFlow: Vendor 'cisco-ios' in pack '${DEFAULT}' is already disabled`]);
  });

  it('enabling one rule under a disabled vendor brings back the shared rules and says how many', async () => {
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    messages.length = 0;
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    const ios = scanIds('cisco-ios');
    expect(ios).toContain(R_IOS.id);
    expect(ios).not.toContain(R_IOS2.id);
    expect(ios).toContain(R_SHARED.id);
    const kept = effective('disabledRules');
    expect(Array.isArray(kept) && kept.includes(R_IOS2.id)).toBe(true);
    const text = infos()[0] ?? '';
    expect(text).toMatch(/vendor 'cisco-ios' enabled, \d+ other rules come back with it, \d+ other rules stay disabled$/);
  });

  it('enabling a vendor node leaves the switches of other vendors alone', async () => {
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios', 'cisco-nxos'] } };
    await commands.cmdEnableTreeItem(vendorNode('cisco-ios'));
    expect(effective('packOverrides')).toEqual({ [DEFAULT]: { disabledVendors: ['cisco-nxos'] } });
    expect(vendorNode('cisco-ios').state).toBe('enabled');
  });

  it('Enable on an enabled node says it is already enabled', async () => {
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(infos()).toEqual([`SentriFlow: Rule '${R_IOS.id}' is already enabled`]);
    expect(scopes.workspace).toEqual({});
  });

  it("common rules are not partly disabled by a request for a vendor whose scans skip them", () => {
    expect(getRulesByVendor('aruba-aoscx').some((r) => r.id === R_COMMON.id)).toBe(false);
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { vendors: ['aruba-aoscx'] } });
    expect(ruleNode(R_COMMON.id, 'common').state).toBe('enabled');
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { vendors: ['cisco-ios'] } });
    expect(ruleNode(R_COMMON.id, 'common').state).toBe('partial');
    // the common vendor node holds rules for every vendor: partly disabled too
    expect(vendorNode('common').state).toBe('partial');
    expect(scanIds('cisco-ios')).not.toContain(R_COMMON.id);
  });

  it('a vendor node of a registered pack turns its common switch on when its rules need it', async () => {
    const both = rule('X-BOTH', ['cisco-ios', 'common'], 'A');
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [both] });
    scopes.workspace['packOverrides'] = { X: { disabledVendors: ['common'] } };
    expect(vendorNode('cisco-ios', 'X').state).toBe('disabled');
    await commands.cmdEnableTreeItem(vendorNode('cisco-ios', 'X'));
    expect(effective('packOverrides')).toEqual({});
    expect(scanIds('cisco-ios')).toContain('X-BOTH');
  });
});

describe('every disable source reaches the tree and the scan', () => {
  it('ids disabled through the extension API', async () => {
    disabledRuleIds.add(R_IOS.id);
    expect(ruleNode(R_IOS.id, 'cisco-ios').state).toBe('disabled');
    expect(scanIds('cisco-ios')).not.toContain(R_IOS.id);
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(disabledRuleIds.has(R_IOS.id)).toBe(false);
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
  });

  it('customRules.enabled and the custom rules lists', () => {
    customRules = [
      { id: 'CUST-1', vendor: 'cisco-ios', category: 'A', metadata: { level: 'warning', obu: 't', owner: 't' }, check: { type: 'match', pattern: 'zz' } },
    ] as JsonRule[];
    expect(scanIds('cisco-ios')).toContain('CUST-1');
    scopes.workspace['customRules.enabled'] = false;
    expect(ruleManager.readDisableSources().packsOff.has('Custom Rules')).toBe(true);
    expect(packNode('Custom Rules').state).toBe('disabled');
    scopes.workspace['customRules.enabled'] = true;
    scopes.workspace['disabledRules'] = ['CUST-1'];
    expect(scanIds('cisco-ios')).not.toContain('CUST-1');
  });

  it('a custom rule with an empty vendor list shows disabled and says why', () => {
    customRules = [
      { id: 'CUST-EMPTY', vendor: [], category: 'A', metadata: { level: 'warning', obu: 't', owner: 't' }, check: { type: 'match', pattern: 'zz' } },
    ] as unknown as JsonRule[];
    const node = ruleNode('CUST-EMPTY', 'common', 'Custom Rules');
    expect(node.state).toBe('disabled');
    const tooltip = node.tooltip as { value?: string } | undefined;
    expect(tooltip?.value).toContain('names no vendor');
    expect(scanIds('cisco-ios')).not.toContain('CUST-EMPTY');
    expect(ruleManager.getAllRules().map((r) => r.id)).not.toContain('CUST-EMPTY');
  });

  it('By Tag rules carry their own pack', () => {
    const tagged = find(iosOnly, (r) => (r.metadata.tags?.length ?? 0) > 0, 'a tagged IOS rule');
    const tag = tagged.metadata.tags?.[0]?.label ?? '';
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule(tagged.id, 'cisco-ios', 'A', tag)] });
    scopes.workspace['packOverrides'] = { X: { disabledVendors: ['cisco-ios'] } };
    tree.refresh();
    const section = find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag');
    const tagNode = find(tree.getChildren(section), (n) => n.tagId === tag, `tag ${tag}`);
    expect(tagNode.state).toBe('partial');
    const items = tree.getChildren(tagNode).filter((n) => n.rule?.id === tagged.id);
    expect(find(items, (n) => n.packName === 'X', 'X item').state).toBe('disabled');
    expect(find(items, (n) => n.packName === DEFAULT, 'built-in item').state).toBe('enabled');
  });

  it('Enable on a category under a vendor turns on only that vendor and category', async () => {
    const category = String(R_IOS.category);
    const otherCategory = find(iosOnly, (r) => String(r.category) !== category, 'an IOS rule in another category');
    scopes.workspace['disabledRules'] = [R_IOS.id, otherCategory.id];
    grouping('vendor-category');
    const node = find(tree.getChildren(vendorNode('cisco-ios')), (n) => n.categoryId === category, `category ${category}`);
    await commands.cmdEnableTreeItem(node);
    expect(effective('disabledRules')).toEqual([otherCategory.id]);
  });
});

describe('rule ids shared between packs', () => {
  it('re-enabling a built-in rule never keeps another pack’s rule of the same id off', async () => {
    const xVersion = rule(R_IOS2.id, 'cisco-ios', 'X-Cat');
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [xVersion] });
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    expect(scan('cisco-ios')).toContain(xVersion);
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(scan('cisco-ios')).toContain(xVersion);
    const kept = effective('disabledRules');
    expect(Array.isArray(kept) && kept.includes(R_IOS2.id)).toBe(false);
  });
});

describe('pack Enable', () => {
  const tuned = (): void => {
    scopes.workspace['packOverrides'] = {
      [DEFAULT]: { disabledVendors: ['juniper-junos'], disabledCategories: ['Documentation'] },
    };
    scopes.workspace['disabledRules'] = [R_IOS.id, R_IOS2.id];
  };

  it('Disable then Enable on a pack is a round trip, and a second Enable turns every rule on', async () => {
    tuned();
    const before = JSON.stringify(scopes.workspace);
    const iosBefore = scanIds('cisco-ios').length;
    expect(packNode().state).toBe('partial');
    await commands.cmdDisableTreeItem(packNode());
    expect(packNode().state).toBe('disabled');
    expect(scan('cisco-ios')).toEqual([]);
    messages.length = 0;
    await commands.cmdEnableTreeItem(packNode());
    const { enableDefaultRules, ...rest } = scopes.workspace;
    expect(enableDefaultRules).toBe(true);
    expect(JSON.stringify(rest)).toBe(before);
    expect(scanIds('cisco-ios').length).toBe(iosBefore);
    expect(packNode().state).toBe('partial');
    expect(infos()).toHaveLength(1);
    expect(infos()[0]).toMatch(/^SentriFlow: Pack 'sf-default' enabled - its own vendor, category and rule switches keep \d+ rules? off(?: and \d+ rules? partly off \(off for some of their vendors\))?; Enable the pack again to turn them on$/);

    messages.length = 0;
    await commands.cmdEnableTreeItem(packNode());
    expect(packNode().state).toBe('enabled');
    expect(effective('disabledRules')).toEqual([]);
    expect(effective('packOverrides')).toEqual({});
    expect(infos()[0]).toBe(
      "SentriFlow: Pack 'sf-default' enabled - vendor 'juniper-junos' enabled, category 'Documentation' enabled, 2 individually disabled rules enabled"
    );
  });

  it('Show Rule Packs and Toggle Pack use the same Enable as the tree', async () => {
    tuned();
    await toggles.disableNode({ itemType: 'pack', packName: DEFAULT });
    await toggles.enableNode({ itemType: 'pack', packName: DEFAULT });
    expect(effective('disabledRules')).toEqual([R_IOS.id, R_IOS2.id]);
    expect(packNode().state).toBe('partial');
  });

  it('pack Disable and Enable with no folder write to user settings', async () => {
    env.folderOpen = false;
    await commands.cmdDisableTreeItem(packNode());
    expect(scopes.user['enableDefaultRules']).toBe(false);
    await commands.cmdEnableTreeItem(packNode());
    expect(scopes.user['enableDefaultRules']).toBe(true);
    expect(scopes.workspace).toEqual({});
    expect(infos()).toEqual(['SentriFlow: Default rules disabled', "SentriFlow: Pack 'sf-default' enabled"]);
  });

  it('Enable writes nothing when a rule pack asks to disable every built-in rule', async () => {
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { all: true } });
    scopes.user['disabledRules'] = [R_IOS.id];
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['juniper-junos'] } };
    scopes.workspace['enableDefaultRules'] = false;
    const before = JSON.stringify(scopes);
    await commands.cmdEnableTreeItem(packNode());
    expect(JSON.stringify(scopes)).toBe(before);
    expect(infos()).toEqual([]);
    expect(warnings()).toHaveLength(1);
    expect(warnings()[0]).toContain("'Asker'");
    // and with the pack switch on
    delete scopes.workspace['enableDefaultRules'];
    messages.length = 0;
    await commands.cmdEnableTreeItem(packNode());
    expect(scopes.workspace['packOverrides']).toEqual({ [DEFAULT]: { disabledVendors: ['juniper-junos'] } });
    expect(infos()).toEqual([]);
  });

  it('a registered pack already blocked says so and writes nothing', async () => {
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule('X-1', 'cisco-ios', 'A')] });
    scopes.workspace['blockedPacks'] = ['X'];
    const before = JSON.stringify(scopes);
    await toggles.disableNode({ itemType: 'pack', packName: 'X' });
    expect(JSON.stringify(scopes)).toBe(before);
    expect(infos()).toEqual(["SentriFlow: Pack 'X' is already disabled"]);
    await toggles.enableNode({ itemType: 'pack', packName: 'X' });
    expect(effective('blockedPacks')).toEqual([]);
    expect(scanIds('cisco-ios')).toContain('X-1');
  });
});

describe('Enable that cannot turn anything on', () => {
  it('a rule a rule pack asks to disable: nothing is written, the vendor stays off', async () => {
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { rules: [R_IOS.id] } });
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios'] } };
    const before = JSON.stringify(scopes);
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(JSON.stringify(scopes)).toBe(before);
    expect(infos()).toEqual([]);
    expect(warnings()).toEqual([
      "SentriFlow: 1 built-in rule stays off because the rule pack 'Asker' asks to disable it. Disable that pack to run it.",
    ]);
  });

  it('a vendor under a switched-off pack: nothing is written, the pack is named', async () => {
    await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
    await commands.cmdDisableTreeItem(packNode());
    const before = JSON.stringify(scopes);
    messages.length = 0;
    await commands.cmdEnableTreeItem(vendorNode('cisco-ios'));
    expect(JSON.stringify(scopes)).toBe(before);
    expect(infos()).toEqual([]);
    expect(warnings()).toEqual([
      "SentriFlow: Pack 'sf-default' is disabled, so its rules do not run. Enable the pack to run them.",
    ]);
  });
});

describe('categories under a vendor node', () => {
  it('show and enable the state for that vendor\u2019s files', async () => {
    const category = String(R_SHARED.category);
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-nxos'] } };
    grouping('vendor-category');
    const node = (): Item =>
      find(tree.getChildren(vendorNode('cisco-ios')), (n) => n.categoryId === category, `category ${category}`);
    // the shared rule is off on NX-OS files only: for IOS files the category is on
    expect(node().state).toBe('enabled');
    scopes.workspace['disabledRules'] = [R_SHARED.id];
    expect(node().state).not.toBe('enabled');
    await commands.cmdEnableTreeItem(node());
    expect(effective('disabledRules')).toEqual([]);
    expect(effective('packOverrides')).toEqual({ [DEFAULT]: { disabledVendors: ['cisco-nxos'] } });
    expect(node().state).toBe('enabled');
    // a rule keeps one state in every view: partly disabled (off on NX-OS)
    expect(find(tree.getChildren(node()), (n) => n.rule?.id === R_SHARED.id, 'shared rule').state).toBe('partial');
  });
});

describe('registered packs whose ids are built-in', () => {
  it('enabling a rule in pack X never keeps a built-in id off', async () => {
    const xOwn = rule('X-OWN', 'cisco-ios', 'A');
    const xMirror = rule(R_IOS2.id, 'cisco-ios', 'A');
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [xOwn, xMirror] });
    scopes.workspace['packOverrides'] = { X: { disabledVendors: ['cisco-ios'] } };
    expect(scan('cisco-ios')).toContain(R_IOS2);
    await commands.cmdEnableTreeItem(ruleNode('X-OWN', 'cisco-ios', 'X'));
    expect(effective('disabledRules')).toEqual([]);
    expect(scan('cisco-ios')).toContain(xMirror);
    expect(infos()[0]).toBe("SentriFlow: Rule 'X-OWN' enabled - vendor 'cisco-ios' enabled, 1 other rule comes back with it");
  });
});

describe('rule and vendor scope', () => {
  it('a rule under a vendor node is enabled for every vendor it names', async () => {
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-nxos'] } };
    const node = ruleNode(R_SHARED.id, 'cisco-ios');
    expect(node.state).toBe('partial');
    await commands.cmdEnableTreeItem(node);
    expect(effective('packOverrides')).toEqual({});
    expect(scanIds('cisco-nxos')).toContain(R_SHARED.id);
    expect(ruleNode(R_SHARED.id, 'cisco-ios').state).toBe('enabled');
  });

  it('a vendor node Enable warns only about rules still off for its own files', async () => {
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { vendors: ['cisco-nxos'] } });
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios'] } };
    await commands.cmdEnableTreeItem(vendorNode('cisco-ios'));
    expect(vendorNode('cisco-ios').state).toBe('enabled');
    // shared IOS and NX-OS rules stay off on NX-OS files, which this node does not show
    expect(ruleNode(R_SHARED.id, 'cisco-ios').state).toBe('partial');
    expect(warnings()).toEqual([]);
    expect(infos()).toEqual([`SentriFlow: Vendor 'cisco-ios' in pack '${DEFAULT}' enabled - vendor 'cisco-ios' enabled`]);
  });
});

describe('blocked packs and their requests', () => {
  const asker = (disables: RulePack['disables']): RulePack => ({
    name: 'Asker',
    version: '1',
    publisher: 't',
    priority: 10,
    rules: [rule('ASKER-1', 'cisco-ios', 'A')],
    disables,
  });

  it('blocking a pack stops its disables.rules request at once, unblocking restores it', async () => {
    registeredPacks.set('Asker', asker({ rules: [R_IOS.id] }));
    expect(scanIds('cisco-ios')).not.toContain(R_IOS.id);
    expect(packNode().state).toBe('partial');
    await toggles.disableNode({ itemType: 'pack', packName: 'Asker' });
    expect(effective('blockedPacks')).toEqual(['Asker']);
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(scanIds('cisco-ios')).not.toContain('ASKER-1');
    expect(packNode().state).toBe('enabled');
    await toggles.enableNode({ itemType: 'pack', packName: 'Asker' });
    expect(scanIds('cisco-ios')).not.toContain(R_IOS.id);
    expect(scanIds('cisco-ios')).toContain('ASKER-1');
  });

  it('blocking a pack stops its disables.all request at once, unblocking restores it', async () => {
    registeredPacks.set('Asker', asker({ all: true }));
    expect(scanIds('cisco-ios')).toEqual(['ASKER-1']);
    expect(packNode().state).toBe('disabled');
    await toggles.disableNode({ itemType: 'pack', packName: 'Asker' });
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    expect(packNode().state).toBe('enabled');
    await toggles.enableNode({ itemType: 'pack', packName: 'Asker' });
    expect(scanIds('cisco-ios')).toEqual(['ASKER-1']);
  });

  it('the remedy in the request warning works without a reload', async () => {
    registeredPacks.set('Asker', asker({ rules: [R_IOS.id] }));
    await commands.cmdEnableTreeItem(ruleNode(R_IOS.id, 'cisco-ios'));
    expect(warnings()[0]).toContain('Disable that pack to run it');
    await toggles.disableNode({ itemType: 'pack', packName: 'Asker' });
    expect(ruleNode(R_IOS.id, 'cisco-ios').state).toBe('enabled');
  });

  it('Toggle Pack offers Enable, not Disable, on a pack another pack keeps disabled, and writes nothing', async () => {
    registeredPacks.set('Asker', asker({ all: true }));
    quickPick.answer = (items) => items.find((i) => i['packName'] === DEFAULT);
    const before = JSON.stringify(scopes);
    await commands.cmdTogglePack();
    expect(find(quickPick.shown, (i) => i['packName'] === DEFAULT, 'sf-default item').description).toBe('Disabled');
    expect(JSON.stringify(scopes)).toBe(before);
    expect(effective('enableDefaultRules')).toBe(true);
    expect(infos()).toEqual([]);
    expect(warnings()[0]).toContain("'Asker'");
  });

  it('Toggle Pack twice is a round trip on a partly disabled pack', async () => {
    scopes.workspace['disabledRules'] = [R_IOS.id];
    quickPick.answer = (items) => items.find((i) => i['packName'] === DEFAULT);
    await commands.cmdTogglePack();
    expect(packNode().state).toBe('disabled');
    await commands.cmdTogglePack();
    expect(packNode().state).toBe('partial');
    expect(effective('disabledRules')).toEqual([R_IOS.id]);
  });

  it('after a pack switch flip the message counts own switches and requests apart', async () => {
    registeredPacks.set('Asker', asker({ rules: [R_IOS.id] }));
    scopes.workspace['disabledRules'] = [R_IOS2.id];
    await commands.cmdDisableTreeItem(packNode());
    messages.length = 0;
    await commands.cmdEnableTreeItem(packNode());
    expect(infos()).toEqual([
      "SentriFlow: Pack 'sf-default' enabled - its own vendor, category and rule switches keep 1 rule off; Enable the pack again to turn them on",
    ]);
    expect(warnings()).toEqual([
      "SentriFlow: 1 built-in rule stays off because the rule pack 'Asker' asks to disable it. Disable that pack to run it.",
    ]);
  });

  it('a hand-edited blockedPacks naming the built-in pack is removed by Enable, which says so', async () => {
    scopes.user['blockedPacks'] = [DEFAULT, 'Other'];
    expect(packNode().state).toBe('disabled');
    await commands.cmdEnableTreeItem(packNode());
    expect(effective('blockedPacks')).toEqual(['Other']);
    expect(packNode().state).toBe('enabled');
    expect(infos()).toEqual(["SentriFlow: Pack 'sf-default' enabled (removed from sentriflow.blockedPacks)"]);
  });

  it('a blocked pack from another extension is registered turned off, stays visible and can be enabled', async () => {
    scopes.workspace['blockedPacks'] = ['X'];
    const x: RulePack = {
      name: 'X',
      version: '1',
      publisher: 't',
      priority: 300,
      rules: [rule('X-1', 'cisco-ios', 'A')],
      disables: { rules: [R_IOS.id] },
    };
    expect(packManager.addRegisteredPack(x, 10_000)).toEqual({ ok: true, blocked: true });
    expect(registeredPacks.get('X')).toBe(x);
    expect(packNode('X').state).toBe('disabled');
    expect(packNode('X').contextValue).toBe('pack-disabled');
    expect(toggles.packNodeState('X')).toBe('disabled');
    expect(scanIds('cisco-ios')).not.toContain('X-1');
    // its request does not apply while it is blocked
    expect(scanIds('cisco-ios')).toContain(R_IOS.id);
    quickPick.answer = () => undefined;
    await commands.cmdTogglePack();
    expect(find(quickPick.shown, (i) => i['packName'] === 'X', 'X item').description).toBe('Disabled');
    await commands.cmdEnableTreeItem(packNode('X'));
    expect(effective('blockedPacks')).toEqual([]);
    expect(scanIds('cisco-ios')).toContain('X-1');
    expect(scanIds('cisco-ios')).not.toContain(R_IOS.id);
  });

  it('a pack over the rule limit is refused', () => {
    const big: RulePack = { name: 'Big', version: '1', publisher: 't', priority: 1, rules: [rule('B-1', 'cisco-ios', 'A'), rule('B-2', 'cisco-ios', 'A')] };
    expect(packManager.addRegisteredPack(big, 1)).toEqual({ ok: false, error: "Pack 'Big' has too many rules (2). Maximum allowed: 1" });
    expect(registeredPacks.has('Big')).toBe(false);
  });
});

describe('pack switches: one code path, and what their messages count', () => {
  const asker = (name: string, disables: RulePack['disables']): RulePack => ({
    name,
    version: '1',
    publisher: 't',
    priority: 10,
    rules: [rule(`${name}-1`, 'cisco-ios', 'A')],
    disables,
  });

  it('the request warning names only packs that are not blocked', async () => {
    registeredPacks.set('A', asker('A', { all: true }));
    registeredPacks.set('B', asker('B', { all: true }));
    scopes.workspace['blockedPacks'] = ['A'];
    await commands.cmdEnableTreeItem(packNode());
    expect(warnings()).toEqual([
      `SentriFlow: ${allRules.length} built-in rules stay off because the rule pack 'B' asks to disable them. Disable that pack to run them.`,
    ]);
  });

  it('Show Rule Packs shows each pack in the state of its Rules view node', async () => {
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule('X-1', 'cisco-ios', 'A')] });
    scopes.workspace['blockedPacks'] = ['X'];
    scopes.workspace['disabledRules'] = [R_IOS.id];
    quickPick.answer = () => undefined;
    await packsCommands.cmdShowRulePacks();
    const description = (pack: string): string | undefined =>
      find(quickPick.shown, (i) => i['packName'] === pack && i['action'] === 'selectPack', pack).description;
    expect(description('X')).toBe('1 rules | Priority: 300 | Disabled');
    expect(description(DEFAULT)).toBe(`${allRules.length} rules | Priority: 0 | Partly disabled`);
    scopes.workspace['blockedPacks'] = [];
    scopes.workspace['disabledRules'] = [];
    await packsCommands.cmdShowRulePacks();
    expect(description('X')).toBe('1 rules | Priority: 300 | Enabled');
    expect(description(DEFAULT)).toBe(`${allRules.length} rules | Priority: 0 | Enabled`);
  });

  it('after a pack switch flip, rules off for some vendors only are counted apart', async () => {
    const nxos = allRules.filter((r) => {
      const vendors = Array.isArray(r.vendor) ? r.vendor : [r.vendor];
      return vendors.includes('cisco-nxos');
    });
    const off = nxos.filter((r) => !Array.isArray(r.vendor) || r.vendor.length === 1).length;
    const partly = nxos.length - off;
    expect(off).toBeGreaterThan(0);
    expect(partly).toBeGreaterThan(0);
    scopes.workspace['enableDefaultRules'] = false;
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-nxos'] } };
    await commands.cmdEnableTreeItem(packNode());
    expect(infos()).toEqual([
      `SentriFlow: Pack 'sf-default' enabled - its own vendor, category and rule switches keep ${off} rules off and ${partly} rules partly off (off for some of their vendors); Enable the pack again to turn them on`,
    ]);
  });

  /** The Settings view, with a fake webview that records what it posts. */
  function settingsView(): { send: (message: Record<string, unknown>) => Promise<void>; posted: unknown[] } {
    const view = new SettingsWebviewProvider(undefined as never);
    view.initialize(() => defaultPack, () => registeredPacks, () => allRules, ruleManager.getDisabledRulesSet);
    let handler: (message: unknown) => Promise<void> = async () => undefined;
    const posted: unknown[] = [];
    const webviewView = {
      webview: {
        options: {},
        html: '',
        onDidReceiveMessage: (h: (message: unknown) => Promise<void>) => {
          handler = h;
          return { dispose() {} };
        },
        postMessage: async (message: unknown) => {
          posted.push(message);
          return true;
        },
      },
    };
    view.resolveWebviewView(webviewView as never, {} as never, {} as never);
    return { send: (message) => handler(message), posted };
  }

  it('the Settings view pack switch is the Rules view Disable and Enable on the pack', async () => {
    scopes.workspace['disabledRules'] = [R_IOS.id];
    const { send } = settingsView();
    await send({ command: 'togglePack', pack: DEFAULT });
    expect(packNode().state).toBe('disabled');
    expect(effective('enableDefaultRules')).toBe(false);
    expect(infos()).toEqual(['SentriFlow: Default rules disabled']);
    messages.length = 0;
    await send({ command: 'togglePack', pack: DEFAULT });
    // a round trip: the rule disabled by id stays off
    expect(packNode().state).toBe('partial');
    expect(effective('disabledRules')).toEqual([R_IOS.id]);
    expect(infos()[0]).toStartWith("SentriFlow: Pack 'sf-default' enabled - its own vendor, category and rule switches keep 1 rule off");
  });

  it('the Settings view Blocked packs field turns packs off and on through the pack switch', async () => {
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule('X-1', 'cisco-ios', 'A')] });
    scopes.user['blockedPacks'] = ['Old'];
    const { send } = settingsView();
    await send({ command: 'setBlockedPacks', packs: ['Old', 'X', 'Later'] });
    expect(effective('blockedPacks')).toEqual(['Old', 'X', 'Later']);
    expect(packNode('X').state).toBe('disabled');
    expect(scanIds('cisco-ios')).not.toContain('X-1');
    expect(infos()).toEqual(["SentriFlow: Pack 'X' disabled"]);
    messages.length = 0;
    await send({ command: 'setBlockedPacks', packs: [DEFAULT] });
    // the built-in pack is turned off by its own switch; the others come off the list
    expect(effective('enableDefaultRules')).toBe(false);
    expect(effective('blockedPacks')).toEqual([]);
    expect(scopes.workspace['blockedPacks']).toEqual([]);
    expect(scanIds('cisco-ios')).toEqual(['X-1']);
    expect(infos()).toEqual(['SentriFlow: Default rules disabled', "SentriFlow: Pack 'X' enabled"]);
  });

  it('the Settings view never writes a pack or rule switch directly', async () => {
    const { send } = settingsView();
    for (const key of ['enableDefaultRules', 'blockedPacks', 'customRules.enabled', 'packOverrides', 'disabledRules', 'customRules.disabledRules']) {
      await send({ command: 'updateSetting', key, value: key === 'enableDefaultRules' || key === 'customRules.enabled' ? false : ['Z'] });
    }
    expect(scopes.workspace).toEqual({});
    await send({ command: 'updateSetting', key: 'treeGrouping', value: 'category' });
    expect(scopes.workspace).toEqual({ treeGrouping: 'category' });
  });

  it('the Settings view shows each pack card in the state of its Rules view node', async () => {
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule('X-1', 'cisco-ios', 'A')] });
    scopes.workspace['packOverrides'] = { X: { disabledVendors: ['cisco-ios'] } };
    scopes.workspace['disabledRules'] = [R_IOS.id];
    const { send, posted } = settingsView();
    posted.length = 0;
    await send({ command: 'getSettings' });
    const last = posted[posted.length - 1] as { packs: { name: string; isEnabled: boolean; isPartial: boolean }[] };
    const card = (name: string) => find(last.packs, (p) => p.name === name, name);
    // X is not blocked, but every rule of it is off: its node is disabled
    expect(card('X')).toMatchObject({ isEnabled: false, isPartial: false });
    expect(card(DEFAULT)).toMatchObject({ isEnabled: true, isPartial: true });
  });

  it('a pack switch on a pack that shows disabled with its own switch on turns its rules on', async () => {
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule('X-1', 'cisco-ios', 'A')] });
    scopes.workspace['packOverrides'] = { X: { disabledVendors: ['cisco-ios'] } };
    expect(toggles.packNodeState('X')).toBe('disabled');
    const { send } = settingsView();
    await send({ command: 'togglePack', pack: 'X' });
    expect(effective('blockedPacks')).toEqual([]);
    expect(toggles.packNodeState('X')).toBe('enabled');
    expect(scanIds('cisco-ios')).toContain('X-1');
  });
});

describe('framework and control nodes', () => {
  const NIST = 'nist-csf';
  const PCI = 'pci-dss';
  const nistFramework = FRAMEWORKS.get(NIST);
  const pciFramework = FRAMEWORKS.get(PCI);
  if (nistFramework === undefined || pciFramework === undefined) throw new Error('both frameworks are bundled');
  const controlIds = (slug: string, id: string): string[] =>
    find(FRAMEWORKS.get(slug)?.controls ?? [], (c) => c.id === id, `${slug} ${id}`).ruleIds.slice();
  /** A rule under PR.DS-02 (NIST) and 2.2.7 (PCI). */
  const SHARED = find(controlIds(NIST, 'PR.DS-02'), (id) => controlIds(PCI, '2.2.7').includes(id), 'a rule under both');
  const sharedVendor = String(find(allRules, (r) => r.id === SHARED, SHARED).vendor);
  /** The Cisco IOS rule under PR.DS-02 (VTY without Telnet). */
  const IOS_RULE = 'NET-MGMT-001';

  function frameworkNode(slug: string, pack = DEFAULT): Item {
    grouping('framework');
    return find(tree.getChildren(packNode(pack)), (n) => n.itemType === 'framework' && n.frameworkSlug === slug, `framework ${slug}`);
  }
  function controlNode(slug: string, id: string, pack = DEFAULT): Item {
    return find(tree.getChildren(frameworkNode(slug, pack)), (n) => n.controlId === id, `control ${id}`);
  }
  function unrelatedNode(pack = DEFAULT): Item {
    grouping('framework');
    return find(tree.getChildren(packNode(pack)), (n) => n.itemType === 'unrelated', 'No related controls');
  }
  const ruleById = (id: string): IRule => find(allRules, (r) => r.id === id, id);

  /** The hover on a finding of `rule`, with the bundled framework data. */
  function hoverText(rule: IRule): string {
    const range = { start: { line: 0 }, contains: () => true, union: () => range };
    const diagnostics = { get: () => [{ range, code: rule.id, severity: 1 }] };
    const hover = new SentriFlowHoverProvider(diagnostics as never, (id) => (id === rule.id ? rule : undefined), FRAMEWORKS);
    const result = hover.provideHover({ uri: {} } as never, {} as never, {} as never) as { contents?: { value?: string } } | undefined;
    return result?.contents?.value ?? '';
  }

  /**
   * Every rule item of the built-in pack shows the same state under every
   * grouping and in By Tag, and that is the state the scan agrees with.
   */
  function expectViewsAgree(): void {
    const seen = new Map<string, RuleState>();
    const record = (items: readonly Item[], where: string): void => {
      for (const item of items) {
        if (item.itemType !== 'rule' || item.packName !== DEFAULT || !item.rule) continue;
        const previous = seen.get(item.rule.id);
        expect({ id: item.rule.id, where, state: item.state }).toEqual({ id: item.rule.id, where, state: previous ?? item.state });
        seen.set(item.rule.id, item.state);
      }
    };
    const walk = (items: readonly Item[], where: string): void => {
      for (const item of items) {
        if (item.itemType === 'rule') record([item], where);
        else walk(tree.getChildren(item), where);
      }
    };
    for (const mode of ['vendor', 'category', 'vendor-category', 'category-vendor', 'framework']) {
      grouping(mode);
      walk(tree.getChildren(packNode()), mode);
    }
    const section = tree.getChildren(undefined).find((n) => n.itemType === 'tags-section');
    if (section) walk(tree.getChildren(section), 'tags');
    expect(seen.size).toBe(allRules.length);
    for (const vendor of ['cisco-ios', 'cisco-nxos', 'mikrotik-routeros', 'extreme-exos', sharedVendor]) {
      const ran = new Set(scanIds(vendor));
      for (const r of getRulesByVendor(vendor)) {
        if (seen.get(r.id) === 'enabled') expect({ id: r.id, vendor, ran: ran.has(r.id) }).toEqual({ id: r.id, vendor, ran: true });
        if (seen.get(r.id) === 'disabled') expect({ id: r.id, vendor, ran: ran.has(r.id) }).toEqual({ id: r.id, vendor, ran: false });
      }
    }
  }

  it('grouping framework shows both frameworks, no counts, then No related controls', () => {
    grouping('framework');
    const nodes = tree.getChildren(packNode());
    expect(nodes.map((n) => n.label)).toEqual(['NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1', 'No related controls']);
    expect(nodes.map((n) => n.contextValue)).toEqual(['framework-enabled', 'framework-enabled', 'unrelated']);
    // the PCI title note is always visible on its framework node, and first under it
    expect(frameworkNode(PCI).description).toBe(pciFramework.titleNote ?? 'missing');
    expect(frameworkNode(NIST).description).toBeUndefined();
    const pciChildren = tree.getChildren(frameworkNode(PCI));
    expect(pciChildren[0]).toMatchObject({ itemType: 'note', label: pciFramework.titleNote, contextValue: 'note' });
    expect(pciChildren.slice(1).map((n) => n.controlId)).toEqual(pciFramework.controls.map((c) => c.id));
    expect(tree.getChildren(frameworkNode(NIST)).some((n) => n.itemType === 'note')).toBe(false);
    const controls = tree.getChildren(frameworkNode(NIST));
    expect(controls.map((n) => n.label)).toEqual(nistFramework.controls.map((c) => c.id));
    expect(controls.map((n) => n.description)).toEqual(nistFramework.controls.map((c) => c.title));
    const related = new Set([...FRAMEWORKS.relatedRuleIds(NIST), ...FRAMEWORKS.relatedRuleIds(PCI)]);
    expect(tree.getChildren(unrelatedNode()).length).toBe(allRules.filter((r) => !related.has(r.id)).length);
    const rules = tree.getChildren(controlNode(NIST, 'PR.DS-02'));
    expect(rules.map((n) => n.rule?.id).sort()).toEqual(controlIds(NIST, 'PR.DS-02').sort());
    expect(rules.every((n) => n.contextValue === 'rule-enabled')).toBe(true);
  });

  it('disabling a control disables its rules everywhere, and their other parents show partly disabled', async () => {
    await commands.cmdDisableTreeItem(controlNode(NIST, 'PR.DS-02'));
    expect(infos()).toEqual(['SentriFlow: Rules related to PR.DS-02 disabled']);
    expect(effective('disabledRules')).toEqual(controlIds(NIST, 'PR.DS-02'));
    expect(controlNode(NIST, 'PR.DS-02').state).toBe('disabled');
    expect(controlNode(NIST, 'PR.DS-02').description).toBe(`disabled · ${find(nistFramework.controls, (c) => c.id === 'PR.DS-02', 'c').title}`);
    expect((controlNode(NIST, 'PR.DS-02').tooltip as { value?: string }).value).toStartWith('**PR.DS-02** ');
    expect((controlNode(NIST, 'PR.DS-02').tooltip as { value?: string }).value).toContain(' (disabled)\n\n');
    expect((frameworkNode(NIST).tooltip as { value?: string }).value).toStartWith('**NIST Cybersecurity Framework 2.0** (partly disabled)');
    expect(controlNode(PCI, '2.2.7').state).toBe('partial');
    expect(frameworkNode(NIST).state).toBe('partial');
    expect(frameworkNode(PCI).state).toBe('partial');
    expect(frameworkNode(PCI).description).toBe(`partly disabled · ${pciFramework.titleNote ?? ''}`);
    grouping('vendor');
    expect(vendorNode('cisco-ios').state).toBe('partial');
    expect(ruleNode(IOS_RULE, 'cisco-ios').state).toBe('disabled');
    expect(scanIds('cisco-ios')).not.toContain(IOS_RULE);
    expect(scanIds(sharedVendor)).not.toContain(SHARED);
    expectViewsAgree();

    // enabling any parent re-enables the shared rule
    messages.length = 0;
    await commands.cmdEnableTreeItem(controlNode(PCI, '2.2.7'));
    expect(infos()[0]).toStartWith('SentriFlow: Rules related to 2.2.7 enabled');
    expect(controlNode(PCI, '2.2.7').state).toBe('enabled');
    expect(scanIds(sharedVendor)).toContain(SHARED);
    expect(controlNode(NIST, 'PR.DS-02').state).toBe('partial');
    await commands.cmdEnableTreeItem(frameworkNode(NIST));
    expect(frameworkNode(NIST).state).toBe('enabled');
    expect(effective('disabledRules')).toEqual([]);
    expectViewsAgree();
  });

  it('Enable on a control applies the merged plan: switches back on, other rules kept off', async () => {
    const otherIos = R_IOS.id === IOS_RULE ? R_IOS2.id : R_IOS.id;
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios'] } };
    expect(controlNode(NIST, 'PR.DS-02').state).toBe('partial');
    await commands.cmdEnableTreeItem(controlNode(NIST, 'PR.DS-02'));
    expect(infos()[0]).toStartWith("SentriFlow: Rules related to PR.DS-02 enabled - vendor 'cisco-ios' enabled");
    expect(effective('packOverrides')).toEqual({});
    expect(controlNode(NIST, 'PR.DS-02').state).toBe('enabled');
    expect(scanIds('cisco-ios')).toContain(IOS_RULE);
    // the vendor's other rules that were fully off stay off
    expect(scanIds('cisco-ios')).not.toContain(otherIos);
    const kept = effective('disabledRules');
    expect(Array.isArray(kept) && kept.includes(otherIos)).toBe(true);
    expect(Array.isArray(kept) && kept.includes(IOS_RULE)).toBe(false);
    expectViewsAgree();
  });

  it('Enable on a framework turns its categories back on', async () => {
    const pciRule = ruleById(controlIds(PCI, '2.2.2')[0] ?? '');
    const category = String(pciRule.category);
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledCategories: [category] } };
    expect(frameworkNode(PCI).state).not.toBe('enabled');
    await commands.cmdEnableTreeItem(frameworkNode(PCI));
    expect(frameworkNode(PCI).state).toBe('enabled');
    expect(infos()[0]).toContain(`category '${category}' enabled`);
    expectViewsAgree();
  });

  it('Enable on an enabled framework writes nothing', async () => {
    const node = frameworkNode(NIST);
    const before = JSON.stringify(scopes);
    await commands.cmdEnableTreeItem(node);
    expect(JSON.stringify(scopes)).toBe(before);
    expect(infos()).toEqual(['SentriFlow: Rules related to NIST Cybersecurity Framework 2.0 are already enabled']);
  });

  it('a rule disabled under one control leaves another control disabled when it was that control\'s only rule', async () => {
    // PR.PS-04 holds FGT-LOG-001 and VOSS-LOG-003; PCI 10.3.3 and 10.2.1.2 hold one of them each
    expect(controlIds(PCI, '10.3.3')).toHaveLength(1);
    await commands.cmdDisableTreeItem(controlNode(NIST, 'PR.PS-04'));
    expect(controlNode(PCI, '10.3.3').state).toBe('disabled');
    expect(controlNode(PCI, '10.2.1.2').state).toBe('disabled');
    expect(frameworkNode(PCI).state).toBe('partial');
  });

  /** Tooltip text of a rule item. */
  const tooltipOf = (item: Item): string => (item.tooltip as { value?: string } | undefined)?.value ?? '';

  it('a custom rule that reuses a mapped id has no related controls and sits under No related controls', () => {
    customRules = [
      { id: IOS_RULE, vendor: 'cisco-ios', category: 'Mine', metadata: { level: 'warning', obu: 't', owner: 't', description: 'My own check' }, check: { type: 'match', pattern: 'banner' } },
    ] as JsonRule[];
    grouping('framework');
    const nodes = tree.getChildren(packNode('Custom Rules'));
    expect(nodes.map((n) => n.itemType)).toEqual(['unrelated']);
    expect(tree.getChildren(find(nodes, () => true, 'unrelated')).map((n) => n.rule?.id)).toEqual([IOS_RULE]);
    grouping('vendor');
    expect(tooltipOf(ruleNode(IOS_RULE, 'cisco-ios', 'Custom Rules'))).not.toContain('Related controls');
    // the built-in rule keeps its related controls
    expect(tooltipOf(ruleNode(IOS_RULE, 'cisco-ios'))).toContain('**Related controls**');

    // the hover on a finding of the custom rule, which the scan runs in place of the built-in one
    const custom = find(scan('cisco-ios'), (r) => r.id === IOS_RULE, 'the custom rule in the scan');
    expect(allRules.includes(custom)).toBe(false);
    expect(hoverText(custom)).not.toContain('Related controls');
    expect(hoverText(compileJsonRule(customRules[0] as JsonRule))).not.toContain('Related controls');
  });

  it('another extension\'s rule that reuses a mapped id has no related controls, in the tree and in By Tag', () => {
    const tag = ruleById(IOS_RULE).metadata.tags?.[0]?.label ?? 'management';
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule(IOS_RULE, 'cisco-ios', 'X-Cat', tag), rule('X-OTHER', 'cisco-ios', 'X-Cat')] });
    grouping('framework');
    const nodes = tree.getChildren(packNode('X'));
    expect(nodes.map((n) => n.itemType)).toEqual(['unrelated']);
    const children = tree.getChildren(find(nodes, () => true, 'unrelated'));
    expect(children.map((n) => n.rule?.id).sort()).toEqual([IOS_RULE, 'X-OTHER']);
    expect(children.every((n) => n.packName === 'X' && registeredPacks.get('X')?.rules.includes(n.rule as IRule))).toBe(true);
    expect(children.every((n) => !tooltipOf(n).includes('Related controls'))).toBe(true);
    // the built-in pack's control still holds only the built-in rule
    expect(tree.getChildren(controlNode(NIST, 'PR.DS-02')).filter((n) => n.rule?.id === IOS_RULE).map((n) => n.packName)).toEqual([DEFAULT]);

    const section = find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag');
    const items = tree.getChildren(find(tree.getChildren(section), (n) => n.tagId === tag, tag)).filter((n) => n.rule?.id === IOS_RULE);
    expect(tooltipOf(find(items, (n) => n.packName === 'X', 'X item'))).not.toContain('Related controls');
    expect(tooltipOf(find(items, (n) => n.packName === DEFAULT, 'built-in item'))).toContain('Related controls');
    // the hover for X's version, which the scan runs
    expect(hoverText(find(scan('cisco-ios'), (r) => r.id === IOS_RULE, 'X version'))).not.toContain('Related controls');
  });

  it('the Rules view redraws when the grouping or the tag settings change', () => {
    const counts = { tree: 0, view: 0 };
    const refresh = tree.refresh.bind(tree);
    tree.refresh = () => {
      counts.tree++;
      refresh();
    };
    state.settingsWebviewProvider = { refresh: () => void counts.view++ };
    try {
      for (const key of ['sentriflow.treeGrouping', 'sentriflow.showTagsSection', 'sentriflow.tagTypeFilter']) {
        counts.tree = 0;
        counts.view = 0;
        onConfigurationChange({ affectsConfiguration: (section: string) => section === key });
        expect({ key, ...counts }).toEqual({ key, tree: 1, view: 1 });
      }
    } finally {
      tree.refresh = refresh;
      state.settingsWebviewProvider = { refresh() {} };
    }
  });

  it('No related controls cannot be toggled', async () => {
    const node = unrelatedNode();
    expect(node.contextValue).toBe('unrelated');
    await commands.cmdDisableTreeItem(node);
    await commands.cmdEnableTreeItem(node);
    expect(scopes.workspace).toEqual({ treeGrouping: 'framework' });
    expect(messages).toEqual([]);
  });

  it('with no folder open, a control writes user settings', async () => {
    env.folderOpen = false;
    scopes.user['treeGrouping'] = 'framework';
    const node = find(
      tree.getChildren(find(tree.getChildren(packNode()), (n) => n.frameworkSlug === NIST, 'NIST')),
      (n) => n.controlId === 'PR.DS-02',
      'PR.DS-02',
    );
    await commands.cmdDisableTreeItem(node);
    expect(scopes.user['disabledRules']).toEqual(controlIds(NIST, 'PR.DS-02'));
    expect(scopes.workspace).toEqual({});
  });

  it('a rule tooltip lists its related controls; a rule without any does not', () => {
    const tooltip = (ruleNode(IOS_RULE, 'cisco-ios').tooltip as { value?: string } | undefined)?.value ?? '';
    expect(tooltip).toContain('**Related controls**');
    expect(tooltip).toContain('- [NIST Cybersecurity Framework 2.0](https://www.sentriflow.com.au/frameworks/nist-csf/): `PR.DS-02`');
    const unrelated = find(iosOnly, (r) => FRAMEWORKS.controlsForRule(r.id).length === 0, 'an unrelated IOS rule');
    const plain = (ruleNode(unrelated.id, 'cisco-ios').tooltip as { value?: string } | undefined)?.value ?? '';
    expect(plain).not.toContain('Related controls');
  });

  it('the hover lists related controls after the tags and before the description', () => {
    const rule = find(allRules, (r) => FRAMEWORKS.controlsForRule(r.id).length > 1 && (r.metadata.tags?.length ?? 0) > 0 && !!r.metadata.description, 'a tagged, described rule under two controls');
    const text = hoverText(rule);
    const tags = text.indexOf('**Tags:**');
    const related = text.indexOf('**Related controls**');
    const description = text.indexOf(rule.metadata.description ?? 'missing');
    expect(tags).toBeGreaterThanOrEqual(0);
    expect(related).toBeGreaterThan(tags);
    expect(description).toBeGreaterThan(related);
    expect(text).toContain('*This rule checks a setting related to these controls. Passing it is not evidence of compliance.*');
  });

  it('disabling a control removes its rule\'s finding from a real Cisco configuration', async () => {
    const config = ['hostname r1', 'line vty 0 4', ' transport input telnet', ''].join('\n');
    const nodes = new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse(config);
    const failed = (): string[] => {
      const engine = new RuleEngine();
      engine.buildIndex(scan('cisco-ios'));
      return engine.run(nodes).filter((r) => !r.passed).map((r) => r.ruleId);
    };
    expect(failed()).toContain(IOS_RULE);
    await commands.cmdDisableTreeItem(controlNode(NIST, 'PR.DS-02'));
    expect(scopes.workspace['disabledRules']).toEqual(controlIds(NIST, 'PR.DS-02'));
    expect(failed()).not.toContain(IOS_RULE);
    // enabling a sibling parent of the rule (its vendor) brings it back
    grouping('vendor');
    await commands.cmdEnableTreeItem(vendorNode('cisco-ios'));
    expect(failed()).toContain(IOS_RULE);
  });
});

describe('built-in rules sit under the vendors whose scans run them', () => {
  const ARUBA = ['aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc'];
  /** A built-in rule that names vendors whose scans do not run it (NET-IP-001 names the Aruba platforms). */
  const gap = allRules.find((r) => {
    const named = Array.isArray(r.vendor) ? r.vendor : [];
    return named.some((v) => typeof v === 'string' && v !== 'common' && !getRulesByVendor(v).includes(r));
  });

  it('NET-IP-001 is not under the Aruba vendor nodes, which its scans skip', () => {
    const netIp = find(allRules, (r) => r.id === 'NET-IP-001', 'NET-IP-001');
    grouping('vendor');
    for (const vendor of ARUBA) {
      expect(getRulesByVendor(vendor).includes(netIp)).toBe(false);
      expect(tree.getChildren(vendorNode(vendor)).some((n) => n.rule === netIp)).toBe(false);
      expect(tree.getNodeRules(DEFAULT, vendor).includes(netIp)).toBe(false);
    }
    // it stays under the vendors whose scans run it
    expect(tree.getChildren(vendorNode('cisco-ios')).some((n) => n.rule === netIp)).toBe(true);
    grouping('vendor-category');
    for (const vendor of ARUBA) {
      const categories = tree.getChildren(vendorNode(vendor));
      expect(categories.some((c) => tree.getChildren(c).some((n) => n.rule === netIp))).toBe(false);
    }
  });

  it('turning an Aruba vendor off leaves NET-IP-001 enabled, as every scan that runs it does', async () => {
    grouping('vendor');
    await commands.cmdDisableTreeItem(vendorNode('aruba-wlc'));
    expect(ruleNode('NET-IP-001', 'cisco-ios').state).toBe('enabled');
    const netIp = find(allRules, (r) => r.id === 'NET-IP-001', 'NET-IP-001');
    const runs = ruleManager.builtInVendors().get(netIp) ?? [];
    expect(runs.length).toBeGreaterThan(0);
    for (const vendor of runs) expect(scanIds(vendor)).toContain('NET-IP-001');
  });

  it('Show Rule Packs lists a built-in rule with the vendors whose scans run it', async () => {
    const answers = [
      (items: readonly PickItem[]) => items.find((i) => i['packName'] === DEFAULT && i['action'] === 'selectPack'),
      (items: readonly PickItem[]) => items.find((i) => i['action'] === 'rules'),
      () => undefined,
    ];
    let shownRules: readonly PickItem[] = [];
    quickPick.answer = (items) => {
      const answer = answers.shift();
      if (answers.length === 0) shownRules = items;
      return answer ? answer(items) : undefined;
    };
    await packsCommands.cmdShowRulePacks();
    const row = find(shownRules, (i) => i['ruleId'] === 'NET-IP-001', 'NET-IP-001 row');
    const netIp = find(allRules, (r) => r.id === 'NET-IP-001', 'NET-IP-001');
    const runs = ruleManager.builtInVendors().get(netIp) ?? [];
    const named = Array.isArray(netIp.vendor) ? netIp.vendor : [];
    expect(row.description).toBe(named.filter((v) => runs.includes(v)).join(', '));
    expect(row.description).not.toContain('aruba');
    expect(find(shownRules, (i) => i['ruleId'] === 'NET-DOC-001', 'NET-DOC-001 row').description).toBe('common');
  });

  it('every built-in rule is listed exactly under the vendors whose scans run it', () => {
    grouping('vendor');
    const listed = new Map<IRule, string[]>();
    for (const node of tree.getChildren(packNode())) {
      for (const item of tree.getChildren(node)) {
        if (item.rule) listed.set(item.rule, [...(listed.get(item.rule) ?? []), node.vendorId ?? '']);
      }
    }
    expect(gap?.id).toBe('NET-IP-001');
    for (const r of allRules) {
      const named = Array.isArray(r.vendor) ? r.vendor : r.vendor !== undefined ? [r.vendor] : [];
      const where = listed.get(r) ?? [];
      for (const vendor of where) {
        if (vendor === 'common') continue;
        expect({ id: r.id, vendor, scanned: getRulesByVendor(vendor).includes(r) }).toEqual({ id: r.id, vendor, scanned: true });
      }
      if (named.length > 0 && !named.includes('common')) expect({ id: r.id, listed: where.length > 0 }).toEqual({ id: r.id, listed: true });
    }
  });
});

describe('the framework filter', () => {
  const PCI = 'pci-dss';
  const NIST = 'nist-csf';
  const pciFramework = FRAMEWORKS.get(PCI);
  if (pciFramework === undefined) throw new Error('PCI DSS is bundled');
  const pciIds = FRAMEWORKS.relatedRuleIds(PCI);
  /** The built-in rules the PCI DSS filter shows. */
  const pciRules = allRules.filter((r) => pciIds.has(r.id));
  /** A Cisco IOS rule with no PCI DSS related control: hidden by the filter. */
  const HIDDEN = find(iosOnly, (r) => !pciIds.has(r.id), 'an IOS rule unrelated to PCI DSS');
  const VISIBLE = find(getRulesByVendor('cisco-ios'), (r) => pciIds.has(r.id), 'a Cisco IOS rule related to PCI DSS');
  const GROUPINGS = ['vendor', 'category', 'vendor-category', 'category-vendor', 'framework'];

  function filter(value: string | undefined): void {
    if (value === undefined) delete scopes.workspace['frameworkFilter'];
    else scopes.workspace['frameworkFilter'] = value;
    tree.refresh();
  }

  /** Every node of the tree, depth first, with a key built from ids (not labels) along its path. */
  function walkTree(): { key: string; item: Item }[] {
    const out: { key: string; item: Item }[] = [];
    const visit = (items: readonly Item[], parent: string): void => {
      for (const item of items) {
        const own = [item.itemType, item.packName, item.vendorId, item.categoryId, item.tagId, item.frameworkSlug, item.controlId, item.rule?.id]
          .map((v) => v ?? '')
          .join(':');
        const key = `${parent}/${own}`;
        out.push({ key, item });
        visit(tree.getChildren(item), key);
      }
    };
    tree.refresh();
    visit(tree.getChildren(undefined), '');
    return out;
  }

  const ruleIdsOf = (nodes: readonly { item: Item }[], pack = DEFAULT): Set<string> =>
    new Set(nodes.filter(({ item }) => item.itemType === 'rule' && item.packName === pack && !item.tagId).map(({ item }) => item.rule?.id ?? ''));

  it('narrows every grouping and By Tag to the built-in rules related to the framework', async () => {
    // a disabled related rule stays listed, as disabled
    await commands.cmdDisableTreeItem(ruleNode(VISIBLE.id, 'cisco-ios'));
    filter(PCI);
    for (const mode of GROUPINGS) {
      grouping(mode);
      const nodes = walkTree();
      const rules = nodes.filter(({ item }) => item.itemType === 'rule');
      const underPacks = rules.filter(({ key }) => !key.startsWith('/tags-section'));
      expect({ mode, ids: [...new Set(underPacks.map(({ item }) => item.rule?.id ?? ''))].sort() }).toEqual({
        mode,
        ids: pciRules.map((r) => r.id).sort(),
      });
      const tagged = rules.filter(({ key }) => key.startsWith('/tags-section'));
      expect(tagged.length).toBeGreaterThan(0);
      for (const { item } of tagged) expect({ mode, id: item.rule?.id, related: pciIds.has(item.rule?.id ?? '') }).toMatchObject({ related: true });
      const visible = find(underPacks, ({ item }) => item.rule?.id === VISIBLE.id, 'the disabled rule');
      expect(visible.item.state).toBe('disabled');
      // no node is listed without a related rule under it
      for (const { key, item } of nodes) {
        if (item.itemType === 'rule' || item.itemType === 'note') continue;
        expect({ mode, key, holdsRule: rules.some((r) => r.key.startsWith(`${key}/`)) }).toEqual({ mode, key, holdsRule: true });
      }
    }
    // grouping framework: only that framework, no "No related controls"
    grouping('framework');
    const first = tree.getChildren(packNode());
    expect(first.map((n) => n.itemType)).toEqual(['framework']);
    expect(first[0]?.frameworkSlug).toBe(PCI);
    expect(tree.getChildren(first[0] as Item).slice(1).map((n) => n.controlId)).toEqual(pciFramework.controls.map((c) => c.id));
    // the tags listed are exactly the tags of related rules
    const section = find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag');
    const tags = tree.getChildren(section).map((n) => n.tagId);
    const relatedTags = new Set(pciRules.flatMap((r) => (r.metadata.tags ?? []).map((t) => t.label)));
    expect(new Set(tags)).toEqual(relatedTags);
  });

  it('hides packs with no related rule: custom rules and other extensions, also when they reuse a mapped id', () => {
    registeredPacks.set('X', { name: 'X', version: '1', publisher: 't', priority: 300, rules: [rule(VISIBLE.id, 'cisco-ios', 'X-Cat', 'x-tag'), rule('X-OTHER', 'cisco-ios', 'X-Cat')] });
    customRules = [
      { id: VISIBLE.id, vendor: 'cisco-ios', category: 'Mine', metadata: { level: 'warning', obu: 't', owner: 't' }, check: { type: 'match', pattern: 'banner' } },
    ] as JsonRule[];
    expect(tree.getChildren(undefined).filter((n) => n.itemType === 'pack').map((n) => n.packName)).toEqual([DEFAULT, 'X', 'Custom Rules']);
    filter(PCI);
    for (const mode of GROUPINGS) {
      grouping(mode);
      expect(tree.getChildren(undefined).filter((n) => n.itemType === 'pack').map((n) => n.packName)).toEqual([DEFAULT]);
      const nodes = walkTree();
      expect(nodes.filter(({ item }) => item.packName === 'X' || item.packName === 'Custom Rules')).toEqual([]);
    }
    filter(NIST);
    expect(tree.getChildren(undefined).filter((n) => n.itemType === 'pack').map((n) => n.packName)).toEqual([DEFAULT]);
    filter('all');
    expect(tree.getChildren(undefined).filter((n) => n.itemType === 'pack').map((n) => n.packName)).toEqual([DEFAULT, 'X', 'Custom Rules']);
  });

  it('pack, vendor, category and tag labels carry no counts under a filter, and get them back with All rules', () => {
    filter(PCI);
    for (const mode of GROUPINGS) {
      grouping(mode);
      for (const { item } of walkTree()) {
        expect({ mode, label: item.label, count: /\(\d+ (rules|tags)\)/.test(item.label) }).toMatchObject({ count: false });
      }
    }
    grouping('vendor');
    expect(packNode().label).toBe(DEFAULT);
    expect(vendorNode('cisco-ios').label).toBe('cisco-ios');
    expect(find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag').label).toBe('By Tag');
    filter('all');
    expect(packNode().label).toBe(`${DEFAULT} (${allRules.length} rules)`);
    expect(vendorNode('cisco-ios').label).toMatch(/^cisco-ios \(\d+ rules\)$/);
    expect(find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag').label).toMatch(/^By Tag \(\d+ tags\)$/);
  });

  it('the filter changes no node’s state or menus, and never what a scan runs', async () => {
    // switches that touch hidden and listed rules alike
    scopes.workspace['disabledRules'] = [HIDDEN.id];
    scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-nxos'], disabledCategories: [String(pciRules[0]?.category)] } };
    const vendors = (await import('@sentriflow/core')).getAvailableVendors();
    const scans = (): string[][] => vendors.map((v) => scanIds(v));
    for (const mode of GROUPINGS) {
      grouping(mode);
      filter('all');
      const before = new Map(walkTree().map(({ key, item }) => [key, `${item.state} ${item.contextValue ?? ''}`]));
      const scanBefore = scans();
      for (const value of [PCI, NIST, 'cis']) {
        filter(value);
        const after = walkTree();
        expect(after.length).toBeGreaterThan(0);
        for (const { key, item } of after) {
          expect({ mode, value, key, shown: `${item.state} ${item.contextValue ?? ''}` }).toEqual({ mode, value, key, shown: before.get(key) ?? 'missing' });
        }
        expect(scans()).toEqual(scanBefore);
      }
    }
    // the pack and vendor nodes list only related rules, all enabled, yet show the hidden one's state
    delete scopes.workspace['packOverrides'];
    filter(PCI);
    grouping('vendor');
    expect(tree.getChildren(vendorNode('cisco-ios')).some((n) => n.rule?.id === HIDDEN.id)).toBe(false);
    expect(tree.getChildren(vendorNode('cisco-ios')).every((n) => n.state === 'enabled')).toBe(true);
    expect(vendorNode('cisco-ios').state).toBe('partial');
    expect(packNode().state).toBe('partial');
  });

  it('pack, vendor and category tooltips say their switch acts on hidden rules too', () => {
    const tip = (item: Item): string => (typeof item.tooltip === 'string' ? item.tooltip : ((item.tooltip as { value?: string } | undefined)?.value ?? ''));
    filter(PCI);
    grouping('vendor-category');
    expect(tip(packNode())).toBe(`Pack: ${DEFAULT} (enabled) Enable and Disable apply to all its rules, including rules the framework filter hides.`);
    expect(tip(vendorNode('cisco-ios')).endsWith(`for those vendors. ${FILTERED_SCOPE_NOTE}`)).toBe(true);
    const category = find(tree.getChildren(vendorNode('cisco-ios')), (n) => n.itemType === 'category', 'a category');
    expect(tip(category).endsWith(` ${FILTERED_SCOPE_NOTE}`)).toBe(true);
    const ruleItem = find(tree.getChildren(category), (n) => n.itemType === 'rule', 'a rule');
    expect(tip(ruleItem)).not.toContain(FILTERED_SCOPE_NOTE);
    grouping('framework');
    for (const { item } of walkTree()) {
      if (['framework', 'control', 'note', 'tag', 'tags-section', 'rule'].includes(item.itemType)) {
        expect({ type: item.itemType, note: tip(item).includes(FILTERED_SCOPE_NOTE) }).toEqual({ type: item.itemType, note: false });
      }
      // a tag has no toggle: its tooltip says only that its state includes the hidden rules
      const tagNote = item.itemType === 'tag';
      expect({ type: item.itemType, tagNote: tip(item).endsWith(`\n\n${FILTERED_TAG_NOTE}`) }).toEqual({ type: item.itemType, tagNote });
    }
    filter('all');
    grouping('vendor-category');
    expect(tip(packNode())).toBe(`Pack: ${DEFAULT} (enabled)`);
    expect(tip(vendorNode('cisco-ios'))).not.toContain(FILTERED_SCOPE_NOTE);
    const tags = tree.getChildren(find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag'));
    expect(tags.some((t) => tip(t).includes(FILTERED_TAG_NOTE))).toBe(false);
  });

  it('a tag partly disabled by a hidden rule says why', () => {
    const tip = (item: Item): string => (item.tooltip as { value?: string } | undefined)?.value ?? '';
    const pciTags = new Set(pciRules.flatMap((r) => (r.metadata.tags ?? []).map((t) => t.label)));
    const hidden = find(allRules, (r) => !pciIds.has(r.id) && (r.metadata.tags ?? []).some((t) => pciTags.has(t.label)), 'a hidden rule sharing a tag with a PCI DSS rule');
    const tag = find(hidden.metadata.tags ?? [], (t) => pciTags.has(t.label), 'the shared tag').label;
    scopes.workspace['disabledRules'] = [hidden.id];
    filter(PCI);
    const section = find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag');
    const node = find(tree.getChildren(section), (n) => n.tagId === tag, tag);
    expect(node.state).toBe('partial');
    expect(tree.getChildren(node).every((r) => r.state === 'enabled')).toBe(true);
    expect(tip(node)).toStartWith(`**${tag}** [`);
    expect(tip(node)).toContain('(partly disabled)');
    expect(tip(node).endsWith(`\n\n${FILTERED_TAG_NOTE}`)).toBe(true);
    // exactly the tooltip the tag has without the filter, plus the note as a new paragraph
    filter('all');
    const plain = find(tree.getChildren(find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag')), (n) => n.tagId === tag, tag);
    filter(PCI);
    expect(tip(find(tree.getChildren(section), (n) => n.tagId === tag, tag))).toBe(`${tip(plain)}\n\n${FILTERED_TAG_NOTE}`);
  });

  /** Runs `steps` once without and once with the PCI DSS filter; both must write and say the same. */
  async function sameWithFilter(steps: () => Promise<void>): Promise<void> {
    const runs: string[] = [];
    for (const value of ['all', PCI]) {
      resetFake();
      filter(value);
      grouping('vendor');
      await steps();
      const { frameworkFilter: _ignored, ...written } = scopes.workspace;
      runs.push(JSON.stringify({ written, user: scopes.user, messages }));
    }
    expect(runs[1]).toBe(runs[0] ?? '');
  }

  it('Enable and Disable under the filter write exactly what they write without it', async () => {
    // a vendor: its switch acts on the hidden rules too
    await sameWithFilter(async () => {
      await commands.cmdDisableTreeItem(vendorNode('cisco-ios'));
      expect(scanIds('cisco-ios')).not.toContain(HIDDEN.id);
    });
    // a listed rule under a disabled vendor: the vendor comes back, the hidden rules stay off
    await sameWithFilter(async () => {
      scopes.workspace['packOverrides'] = { [DEFAULT]: { disabledVendors: ['cisco-ios'] } };
      await commands.cmdEnableTreeItem(ruleNode(VISIBLE.id, 'cisco-ios'));
      expect(scanIds('cisco-ios')).toContain(VISIBLE.id);
      expect(scanIds('cisco-ios')).not.toContain(HIDDEN.id);
    });
    // a vendor partly disabled by a hidden rule: Enable turns the hidden rule on, as the node's state promised
    await sameWithFilter(async () => {
      scopes.workspace['disabledRules'] = [HIDDEN.id];
      expect(vendorNode('cisco-ios').state).toBe('partial');
      await commands.cmdEnableTreeItem(vendorNode('cisco-ios'));
      expect(scanIds('cisco-ios')).toContain(HIDDEN.id);
    });
    // the pack and a category
    await sameWithFilter(async () => {
      await commands.cmdDisableTreeItem(packNode());
      await commands.cmdEnableTreeItem(packNode());
    });
  });

  it('the view description names the filter, or the ignored value', () => {
    const view: { description?: string } = {};
    tree.attachView(view as never);
    expect(view.description).toBeUndefined();
    filter(PCI);
    expect(view.description).toBe('Filter: PCI DSS v4.0.1');
    filter('cis');
    expect(view.description).toBe('Unknown framework filter "cis", showing all rules');
    filter('all');
    expect(view.description).toBeUndefined();
    // a view attached later shows the filter at once
    filter(NIST);
    const later: { description?: string } = {};
    tree.attachView(later as never);
    expect(later.description).toBe('Filter: NIST Cybersecurity Framework 2.0');
  });

  it('By Tag follows a filter change even before the view is refreshed', () => {
    const section = (): Item => find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag');
    filter('all');
    const all = tree.getChildren(section()).length;
    const nistIds = FRAMEWORKS.relatedRuleIds(NIST);
    const tagsOf = (ids: ReadonlySet<string>): string[] =>
      [...new Set(allRules.filter((r) => ids.has(r.id)).flatMap((r) => (r.metadata.tags ?? []).map((t) => t.label)))].sort();
    expect(tagsOf(pciIds)).not.toEqual(tagsOf(nistIds));
    // one framework to another, then back to all, never refreshed in between
    for (const [value, ids] of [[PCI, pciIds], [NIST, nistIds], [PCI, pciIds]] as const) {
      scopes.workspace['frameworkFilter'] = value; // no refresh
      const tags = tree.getChildren(section());
      expect({ value, tags: tags.map((t) => t.tagId ?? '').sort() }).toEqual({ value, tags: tagsOf(ids) });
      for (const tagItem of tags) for (const r of tree.getChildren(tagItem)) expect({ value, id: r.rule?.id, related: ids.has(r.rule?.id ?? '') }).toMatchObject({ related: true });
    }
    delete scopes.workspace['frameworkFilter'];
    expect(tree.getChildren(section()).length).toBe(all);
  });

  it('an unknown value shows every rule, with counts', () => {
    filter('cis');
    grouping('vendor');
    expect(packNode().label).toBe(`${DEFAULT} (${allRules.length} rules)`);
    expect(ruleIdsOf(walkTree()).size).toBe(new Set(allRules.map((r) => r.id)).size);
    grouping('framework');
    expect(tree.getChildren(packNode()).map((n) => n.itemType)).toEqual(['framework', 'framework', 'unrelated']);
  });

  it('Filter by Framework: the choices, the current one marked, the setting and the message', async () => {
    quickPick.answer = (items) => items.find((i) => i['value'] === PCI);
    await commands.cmdFilterByFramework();
    expect(quickPick.shown.map((i) => i.label)).toEqual(['$(check) All rules', 'NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1']);
    expect(quickPick.shown.map((i) => i['detail'])).toEqual([
      'Show every rule',
      'Show only the rules related to NIST Cybersecurity Framework 2.0 controls',
      'Show only the rules related to PCI DSS v4.0.1 controls',
    ]);
    expect(quickPick.options).toEqual({ title: 'SentriFlow: Filter Rules by Framework', placeHolder: 'Show the rules related to one framework' });
    expect(scopes.workspace['frameworkFilter']).toBe(PCI);
    expect(infos()).toEqual(['SentriFlow: Rules view shows the rules related to PCI DSS v4.0.1 controls. Scanning still runs every enabled rule.']);

    // the current one is marked; All rules turns the filter off
    messages.length = 0;
    quickPick.answer = (items) => items.find((i) => i['value'] === 'all');
    await commands.cmdFilterByFramework();
    expect(quickPick.shown.map((i) => i.label)).toEqual(['All rules', 'NIST Cybersecurity Framework 2.0', '$(check) PCI DSS v4.0.1']);
    expect(scopes.workspace['frameworkFilter']).toBe('all');
    expect(infos()).toEqual(['SentriFlow: Rules view shows all rules']);

    // cancelling writes nothing; an unknown value marks no choice
    messages.length = 0;
    scopes.workspace['frameworkFilter'] = 'cis';
    quickPick.answer = () => undefined;
    await commands.cmdFilterByFramework();
    expect(quickPick.shown.map((i) => i.label)).toEqual(['All rules', 'NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1']);
    expect(scopes.workspace['frameworkFilter']).toBe('cis');
    expect(messages).toEqual([]);
  });

  it('Filter by Framework with no folder open writes user settings', async () => {
    env.folderOpen = false;
    quickPick.answer = (items) => items.find((i) => i['value'] === NIST);
    await commands.cmdFilterByFramework();
    expect(scopes.user['frameworkFilter']).toBe(NIST);
    expect(scopes.workspace).toEqual({});
    // the tag-type filter too
    quickPick.answer = (items) => items.find((i) => i['value'] === 'security');
    await commands.cmdFilterTagType();
    expect(scopes.user['tagTypeFilter']).toBe('security');
    expect(scopes.workspace).toEqual({});
  });

  it('Filter by Framework in a build without framework mappings says so and writes nothing', async () => {
    const empty = buildFrameworkIndex([]);
    tree.initialize(() => defaultPack, () => registeredPacks, () => allRules, ruleManager.readDisableSources, () => customRules, empty);
    try {
      quickPick.answer = (items) => items[0];
      await commands.cmdFilterByFramework();
      expect(infos()).toEqual(['SentriFlow: No framework mappings are available in this build.']);
      expect(quickPick.shown).toEqual([]);
      expect(scopes.workspace).toEqual({});
    } finally {
      tree.initialize(() => defaultPack, () => registeredPacks, () => allRules, ruleManager.readDisableSources, () => customRules, FRAMEWORKS);
    }
  });

  it('a filter change redraws the Rules and Settings views, warns about an unknown value and never rescans', () => {
    const counts = { tree: 0, view: 0 };
    const refresh = tree.refresh.bind(tree);
    tree.refresh = () => {
      counts.tree++;
      refresh();
    };
    state.settingsWebviewProvider = { refresh: () => void counts.view++ };
    try {
      const version = state.rulesVersion;
      const change = { affectsConfiguration: (section: string) => section === 'sentriflow.frameworkFilter' };
      scopes.workspace['frameworkFilter'] = PCI;
      onConfigurationChange(change);
      expect(counts).toEqual({ tree: 1, view: 1 });
      expect(messages).toEqual([]);
      scopes.workspace['frameworkFilter'] = 'cis';
      onConfigurationChange(change);
      expect(counts).toEqual({ tree: 2, view: 2 });
      expect(warnings()).toEqual(['SentriFlow: The framework filter "cis" is not available, so the Rules view shows all rules.']);
      expect(state.rulesVersion).toBe(version);
    } finally {
      tree.refresh = refresh;
      state.settingsWebviewProvider = { refresh() {} };
    }
  });

  it('the tag-type filter applies on top: tags of that type with a related rule', () => {
    const section = (): Item => find(tree.getChildren(undefined), (n) => n.itemType === 'tags-section', 'By Tag');
    // a tag's type is that of its first occurrence among all built-in rules, with or without the filter
    const typeOf = new Map<string, string>();
    for (const r of allRules) for (const t of r.metadata.tags ?? []) if (!typeOf.has(t.label)) typeOf.set(t.label, t.type);
    const tagsOfType = (rules: readonly IRule[], type: string): Set<string> =>
      new Set(rules.flatMap((r) => (r.metadata.tags ?? []).map((t) => t.label)).filter((label) => type === 'all' || typeOf.get(label) === type));
    for (const type of ['all', 'general', 'security', 'operational']) {
      scopes.workspace['tagTypeFilter'] = type;
      filter(PCI);
      const listed = tree.getChildren(section()).map((n) => n.tagId);
      expect({ type, tags: new Set(listed) }).toEqual({ type, tags: tagsOfType(pciRules, type) });
      for (const tagItem of tree.getChildren(section())) {
        for (const r of tree.getChildren(tagItem)) expect(pciIds.has(r.rule?.id ?? '')).toBe(true);
      }
      // neither filter resets the other
      expect(scopes.workspace['tagTypeFilter']).toBe(type);
      expect(scopes.workspace['frameworkFilter']).toBe(PCI);
      // without the framework filter, the tag-type filter alone lists the tags of every rule
      filter('all');
      expect({ type, tags: new Set(tree.getChildren(section()).map((n) => n.tagId)) }).toEqual({ type, tags: tagsOfType(allRules, type) });
    }
    // each filter alone lists tags; together, the built-in data leaves no security tag with a PCI DSS related rule
    expect(tagsOfType(allRules, 'security').size).toBeGreaterThan(0);
    expect(tagsOfType(pciRules, 'all').size).toBeGreaterThan(0);
    expect(tagsOfType(pciRules, 'security').size).toBe(0);
    expect(tagsOfType(allRules, 'general').size).toBeGreaterThan(tagsOfType(pciRules, 'general').size);
  });

  it('the Settings view offers the framework filter and writes it like the tag-type filter', async () => {
    const view = new SettingsWebviewProvider(undefined as never);
    const odd = buildFrameworkIndex([{ slug: 'a"b', label: 'A <b> & \'c\'', disclaimer: '', pageUrl: '', controls: [] }]);
    for (const [index, expected] of [
      [FRAMEWORKS, ['<option value="all">All rules</option>', '<option value="nist-csf">NIST Cybersecurity Framework 2.0</option>', '<option value="pci-dss">PCI DSS v4.0.1</option>']],
      [odd, ['<option value="all">All rules</option>', '<option value="a&quot;b">A &lt;b&gt; &amp; &#39;c&#39;</option>']],
    ] as const) {
      view.initialize(() => defaultPack, () => registeredPacks, () => allRules, ruleManager.getDisabledRulesSet, index);
      let handler: (message: unknown) => Promise<void> = async () => undefined;
      const posted: unknown[] = [];
      const webviewView = {
        webview: {
          options: {},
          html: '',
          onDidReceiveMessage: (h: (message: unknown) => Promise<void>) => {
            handler = h;
            return { dispose() {} };
          },
          postMessage: async (message: unknown) => {
            posted.push(message);
            return true;
          },
        },
      };
      view.resolveWebviewView(webviewView as never, {} as never, {} as never);
      const select = webviewView.webview.html.match(/<select id="frameworkFilter">([\s\S]*?)<\/select>/)?.[1] ?? '';
      expect(select.split('\n').map((l) => l.trim()).filter(Boolean)).toEqual([...expected]);
      expect(webviewView.webview.html).toContain('Rules view only; scanning is unchanged');
      // the page script: the select writes frameworkFilter, and shows the stored value
      const script = webviewView.webview.html;
      const listener = script.match(/frameworkFilterSelect\.addEventListener\('change', \(\) => \{([\s\S]*?)\}\);/)?.[1] ?? '';
      expect(listener).toContain("command: 'updateSetting'");
      expect(listener).toContain("key: 'frameworkFilter'");
      expect(listener).toContain('value: frameworkFilterSelect.value');
      expect(listener).not.toContain('tagTypeFilter');
      expect(script).toContain("const frameworkFilterSelect = document.getElementById('frameworkFilter');");
      expect(script).toContain("frameworkFilterSelect.value = data.settings.frameworkFilter || 'all';");
      expect(script.match(/frameworkFilterSelect\.value = /g)?.length).toBe(1);
      // after Tag Type Filter
      expect(webviewView.webview.html.indexOf('id="frameworkFilter"')).toBeGreaterThan(webviewView.webview.html.indexOf('id="tagTypeFilter"'));

      scopes.workspace['frameworkFilter'] = PCI;
      posted.length = 0;
      await handler({ command: 'getSettings' });
      const last = posted[posted.length - 1] as { settings: { frameworkFilter?: string } };
      expect(last.settings.frameworkFilter).toBe(PCI);
      await handler({ command: 'updateSetting', key: 'frameworkFilter', value: NIST });
      expect(scopes.workspace['frameworkFilter']).toBe(NIST);
    }
  });
});
