/**
 * The glue between the rule-state module and VS Code: the Rules view's node
 * states, its Enable and Disable commands, the settings they write (user and
 * workspace scopes) and the rules a scan selects (getAllRules). Runs on the
 * fake `vscode` module in fake-vscode.ts.
 */
import { describe, it, expect, beforeEach } from 'bun:test';
import { effective, env, messages, resetFake, scopes } from './fake-vscode';
import type { IRule, JsonRule, RulePack } from '@sentriflow/core';
import type { ExtensionState } from '../src/state/context';
import type { RuleTreeItem as RuleTreeItemType } from '../src/providers/RulesTreeProvider';

const { initState } = await import('../src/state/context');
const ruleManager = await import('../src/services/ruleManager');
const { RulesTreeProvider } = await import('../src/providers/RulesTreeProvider');
const commands = await import('../src/commands/rules');
const { allRules, getRulesByVendor } = await import('@sentriflow/rules-default');

const DEFAULT = 'sf-default';
const defaultPack: RulePack = { name: DEFAULT, version: '0', publisher: '', priority: 0, rules: [] };
const registeredPacks = new Map<string, RulePack>();
const disabledRuleIds = new Set<string>();
let customRules: JsonRule[] = [];
const customRulesLoader = {
  getRules: (): JsonRule[] => (effective('customRules.enabled') === false ? [] : customRules),
  getRulesForDisplay: (): JsonRule[] => customRules,
};

const tree = new RulesTreeProvider();
tree.initialize(
  () => defaultPack,
  () => registeredPacks,
  () => allRules,
  ruleManager.readDisableSources,
  () => customRules,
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
    expect(infos()).toEqual([`SENTRIFLOW: Vendor 'cisco-ios' in pack '${DEFAULT}' is already disabled`]);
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
    expect(infos()).toEqual([`SENTRIFLOW: Rule '${R_IOS.id}' is already enabled`]);
    expect(scopes.workspace).toEqual({});
  });

  it("common rules are not partly disabled by a request for a vendor whose scans skip them", () => {
    expect(getRulesByVendor('aruba-aoscx').some((r) => r.id === R_COMMON.id)).toBe(false);
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { vendors: ['aruba-aoscx'] } });
    expect(ruleNode(R_COMMON.id, 'common').state).toBe('enabled');
    registeredPacks.set('Asker', { name: 'Asker', version: '1', publisher: 't', priority: 10, rules: [], disables: { vendors: ['cisco-ios'] } });
    expect(ruleNode(R_COMMON.id, 'common').state).toBe('partial');
    expect(scanIds('cisco-ios')).not.toContain(R_COMMON.id);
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
