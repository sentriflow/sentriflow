// packages/vscode/test/settings-manifest.test.ts
//
// The settings declared in package.json must match what the extension and
// core accept: a vendor id core does not know silently falls back to auto.

import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { getAvailableVendors } from '@sentriflow/core';
import { bundledFrameworks } from '../scripts/framework-data';
import { buildFrameworkIndex } from '../src/frameworks/frameworkIndex';
import { frameworkFilterOptions } from '../src/frameworks/frameworkText';

interface SettingSchema {
  type?: string;
  default?: unknown;
  description?: string;
  enum?: unknown[];
  enumDescriptions?: unknown[];
  items?: SettingSchema;
  properties?: Record<string, SettingSchema | undefined>;
  additionalProperties?: SettingSchema | boolean;
}

interface MenuEntry {
  command: string;
  when?: string;
  group?: string;
}

const PKG_DIR = join(import.meta.dir, '..');
const pkgText = readFileSync(join(PKG_DIR, 'package.json'), 'utf8');
const pkg = JSON.parse(pkgText) as {
  activationEvents: string[];
  contributes: {
    commands: { command: string; title: string; category?: string; icon?: string; enablement?: string }[];
    configuration: { properties: Record<string, SettingSchema | undefined> };
    submenus: { id: string; label: string }[];
    menus: Record<string, MenuEntry[] | undefined>;
  };
};
const defaultVendor = pkg.contributes.configuration.properties['sentriflow.defaultVendor'];

describe('scan entry points', () => {
  test('opening an XML document can activate SentriFlow without changing its language', () => {
    expect(pkg.activationEvents).toContain('onLanguage:xml');
  });

  for (const surface of ['editor', 'explorer']) {
    test(surface + ' contributes one SentriFlow submenu with scoped actions', () => {
      const submenu = 'sentriflow.' + surface;
      expect(pkg.contributes.submenus).toContainEqual({ id: submenu, label: 'SentriFlow' });
      const top = pkg.contributes.menus[surface + '/context'];
      expect(top).toHaveLength(1);
      expect(top?.[0]).toMatchObject({ submenu });
      const actions = pkg.contributes.menus[submenu]!;
      expect(actions.map(a => a.command.slice('sentriflow.'.length))).toEqual(surface === 'editor'
        ? ['scan', 'scanSelection', 'editConsistencyPolicy', 'selectVendor', 'sanitiseConfig']
        : ['scanBulk', 'scanMatchingFiles', 'checkConsistency', 'sanitiseConfig', 'configureLayout', 'excludeFolder', 'sanitiseFolder', 'suppressInExplorer']);
      for (const action of actions) {
        const command = pkg.contributes.commands.find(c => c.command === action.command);
        expect(command?.category).toBe('SentriFlow');
        expect(command?.title).not.toContain('SentriFlow:');
        expect(action.when).toBeTruthy();
        if (surface === 'explorer') {
          expect(action.when?.includes('!listMultiSelection')).toBe(/sanitise|scanMatching|configureLayout|excludeFolder/.test(action.command));
        }
      }
    });
  }

  test('the Command Palette keeps the SentriFlow category for editor commands', () => {
    for (const id of ['scan', 'scanSelection', 'editConsistencyPolicy', 'selectVendor']) {
      const command = `sentriflow.${id}`;
      expect(pkg.contributes.menus['sentriflow.editor']?.some((entry) => entry.command === command)).toBe(true);
      const title = pkg.contributes.commands.find((entry) => entry.command === command);
      expect(title?.category).toBe('SentriFlow');
    }
  });

  test('local sanitise commands are discoverable in the editor, Explorer and palette', () => {
    for (const id of ['sanitiseConfig', 'sanitiseFolder']) {
      const command = `sentriflow.${id}`;
      expect(pkg.contributes.commands.find((entry) => entry.command === command)?.title).toMatch(/^Sanitise/);
      expect(pkg.contributes.menus['sentriflow.explorer']?.some((entry) => entry.command === command)).toBe(true);
      expect(pkg.contributes.menus.commandPalette?.some((entry) => entry.command === command && entry.when === 'false')).toBe(false);
    }
    expect(pkg.contributes.menus['sentriflow.editor']?.find((entry) => entry.command === 'sentriflow.sanitiseConfig')).toBeDefined();
  });

  test('the assessment report command is offered in trusted workspaces', () => {
    const command = 'sentriflow.generateAssessmentReport';
    expect(pkg.contributes.commands.find((entry) => entry.command === command)).toMatchObject({
      title: 'SentriFlow: Generate Assessment Report',
      enablement: 'isWorkspaceTrusted',
    });
    expect(pkg.contributes.menus.commandPalette?.find((entry) => entry.command === command)?.when).toBe('isWorkspaceTrusted');
    const source = readFileSync(join(PKG_DIR, 'src', 'extension.ts'), 'utf8');
    expect(source).toMatch(/registerCommand\(\s*'sentriflow\.generateAssessmentReport',\s*cmdGenerateAssessmentReport\s*\)/);
  });

  test('a folder can be scanned by pattern from the Explorer', () => {
    expect(pkg.contributes.menus['sentriflow.explorer']?.find((entry) => entry.command === 'sentriflow.scanMatchingFiles')?.when)
      .toBe('explorerResourceIsFolder && !listMultiSelection');
  });
});

describe('sentriflow.defaultVendor', () => {
  test('enum is exactly core vendor ids plus auto', () => {
    const ids = [...(defaultVendor?.enum ?? [])].map(String).sort();
    expect(ids).toEqual(['auto', ...getAvailableVendors()].sort());
  });

  test('auto comes first and every value has a description', () => {
    expect(defaultVendor?.enum?.[0]).toBe('auto');
    expect(defaultVendor?.enumDescriptions?.length).toBe(defaultVendor?.enum?.length);
  });
});

/** Every .ts file under a directory, recursively. */
function tsFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return tsFiles(path);
    return name.endsWith('.ts') ? [path] : [];
  });
}

describe('sentriflow.packOverrides', () => {
  test('packOverrides replaces packVendorOverrides', () => {
    const props = pkg.contributes.configuration.properties;
    const entry = props['sentriflow.packOverrides']?.additionalProperties;
    expect(typeof entry).toBe('object');
    const fields = typeof entry === 'object' ? entry.properties ?? {} : {};
    expect(fields['disabledVendors']?.type).toBe('array');
    expect(fields['disabledVendors']?.items?.type).toBe('string');
    expect(fields['disabledCategories']?.type).toBe('array');
    expect(fields['disabledCategories']?.items?.type).toBe('string');

    expect(pkgText).not.toContain('packVendorOverrides');
    const readers = tsFiles(join(PKG_DIR, 'src')).filter((file) =>
      readFileSync(file, 'utf8').includes('packVendorOverrides'),
    );
    expect(readers).toEqual([]);
  });
});

describe('Rules view menus', () => {
  /** The regex literal in each `when` of the given command's view/item/context entries. */
  function menuRegexes(command: string): RegExp[] {
    const entries = (pkg.contributes.menus['view/item/context'] ?? []).filter((m) => m.command === command);
    expect(entries.length).toBeGreaterThan(0);
    return entries.map((entry) => {
      const literal = entry.when?.match(/viewItem =~ \/(.+)\/$/);
      const source = literal?.[1];
      if (!source) throw new Error(`no viewItem regex in: ${entry.when ?? '(none)'}`);
      return new RegExp(source);
    });
  }

  function expectEvery(regexes: RegExp[], value: string, matches: boolean): void {
    for (const re of regexes) expect({ value, matches: re.test(value) }).toEqual({ value, matches });
  }

  test('enable and disable menus offer both actions on a partly disabled node', () => {
    const disable = menuRegexes('sentriflow.disableTreeItem');
    const enable = menuRegexes('sentriflow.enableTreeItem');
    expect(disable.length).toBe(2);
    expect(enable.length).toBe(2);

    for (const value of ['vendor-enabled', 'category-partial', 'rule-custom-enabled', 'pack-enabled']) {
      expectEvery(disable, value, true);
    }
    expectEvery(disable, 'vendor-disabled', false);

    for (const value of ['category-disabled', 'vendor-partial', 'rule-disabled']) {
      expectEvery(enable, value, true);
    }
    expectEvery(enable, 'rule-enabled', false);
  });
});

describe('sentriflow.treeGrouping', () => {
  const grouping = pkg.contributes.configuration.properties['sentriflow.treeGrouping'];
  const values = (grouping?.enum ?? []).map(String);

  test('treeGrouping offers framework, with a description for each value', () => {
    expect(values).toContain('framework');
    expect(grouping?.enumDescriptions?.length).toBe(values.length);
  });

  test('the Settings webview offers exactly the treeGrouping values', () => {
    const source = readFileSync(join(PKG_DIR, 'src', 'providers', 'SettingsWebviewProvider.ts'), 'utf8');
    const select = source.match(/<select id="treeGrouping">([\s\S]*?)<\/select>/)?.[1];
    if (select === undefined) throw new Error('no <select id="treeGrouping"> in SettingsWebviewProvider.ts');
    const options = Array.from(select.matchAll(/<option value="([^"]+)">/g), (m) => m[1]);
    expect(options).toEqual(values);
  });
});

describe('Rules view menus for framework and control nodes', () => {
  function whenRegexes(command: string): RegExp[] {
    const entries = (pkg.contributes.menus['view/item/context'] ?? []).filter((m) => m.command === command);
    expect(entries.length).toBeGreaterThan(0);
    return entries.map((entry) => {
      const source = entry.when?.match(/viewItem =~ \/(.+)\/$/)?.[1];
      if (!source) throw new Error(`no viewItem regex in: ${entry.when ?? '(none)'}`);
      return new RegExp(source);
    });
  }

  test('enable and disable menus match framework and control nodes', () => {
    const disable = whenRegexes('sentriflow.disableTreeItem');
    const enable = whenRegexes('sentriflow.enableTreeItem');
    const check = (regexes: RegExp[], value: string, matches: boolean): void => {
      for (const re of regexes) expect({ value, matches: re.test(value) }).toEqual({ value, matches });
    };
    for (const value of ['framework-enabled', 'control-partial', 'control-custom-enabled', 'pack-enabled', 'vendor-enabled', 'rule-custom-enabled']) {
      check(disable, value, true);
    }
    for (const value of ['control-disabled', 'unrelated']) check(disable, value, false);
    for (const value of ['framework-disabled', 'control-partial', 'vendor-disabled', 'rule-disabled']) {
      check(enable, value, true);
    }
    for (const value of ['framework-enabled', 'unrelated']) check(enable, value, false);
  });
});

describe('sentriflow.frameworkFilter', () => {
  const setting = pkg.contributes.configuration.properties['sentriflow.frameworkFilter'];
  const options = frameworkFilterOptions(buildFrameworkIndex(bundledFrameworks({ published: true })));

  test('frameworkFilter lists all and the bundled frameworks', () => {
    expect(setting?.type).toBe('string');
    expect(setting?.enum).toEqual(options.map((o) => o.value));
    expect(setting?.enumDescriptions).toEqual(options.map((o) => o.detail));
    expect(setting?.default).toBe('all');
    expect(setting?.enum).not.toContain('cis');
    expect(JSON.stringify(setting)).not.toMatch(/\bCIS\b|cis-/);
    expect(setting?.description).toBe(
      "Rules view: show only the rules related to one framework's controls. Scanning is not affected; it runs every enabled rule. These are related controls, not an assessment.",
    );
  });

  test('Filter by Framework is a command and a Rules view title action', () => {
    const command = pkg.contributes.commands.find((c) => c.command === 'sentriflow.filterByFramework');
    expect(command).toEqual({
      command: 'sentriflow.filterByFramework',
      title: 'Filter by Framework...',
      category: 'SentriFlow',
      icon: '$(filter)',
    });
    const title = (pkg.contributes.menus['view/title'] ?? []).filter((m) => m.command === 'sentriflow.filterByFramework');
    expect(title).toEqual([{ command: 'sentriflow.filterByFramework', when: 'view == sentriflowRules', group: 'navigation@3' }]);
    const hidden = (pkg.contributes.menus['commandPalette'] ?? []).filter((m) => m.command === 'sentriflow.filterByFramework');
    expect(hidden).toEqual([]);
  });

  test('activation registers the command, attaches the Rules view and warns once about an unknown value', () => {
    const source = readFileSync(join(PKG_DIR, 'src', 'extension.ts'), 'utf8');
    expect(source).toContain("registerCommand('sentriflow.filterByFramework'");
    const created = source.indexOf("createTreeView('sentriflowRules'");
    const attached = source.indexOf('rulesTreeProvider.attachView(rulesTreeView)');
    expect(created).toBeGreaterThan(0);
    expect(attached).toBeGreaterThan(created);
    // the exact statements, in order, right after attachView: a disabled condition fails this
    const after = source.slice(attached, attached + 400).replace(/\r\n/g, '\n');
    expect(after).toMatch(
      /^rulesTreeProvider\.attachView\(rulesTreeView\);\n\s*const startFilter = rulesTreeProvider\.currentFilter\(\);\n\s*if \(startFilter\.kind === 'unknown'\) \{\n\s*vscode\.window\.showWarningMessage\(unknownFilterWarning\(startFilter\.value\)\);\n\s*\}/,
    );
  });
});

describe('sentriflow.revealResultsOnScan', () => {
  test('revealResultsOnScan defaults to on', () => {
    const setting = pkg.contributes.configuration.properties['sentriflow.revealResultsOnScan'];
    expect(setting).toEqual({
      type: 'boolean',
      default: true,
      description:
        'Open the Problems view when a scan you start finds issues. Scans that run as you open, edit or save a file never open it.',
    });
  });
});

describe('SentriFlow: Suppress Findings in the Explorer', () => {
  const CONFIG_EXTS = 'resourceExtname =~ /^\\.(conf|config|cfg|ios|junos|txt|eos|nxos|routeros|rsc|vyos|panos|xml|sros|vrp|exos|voss)$/';

  test('Suppress... is in the Explorer menu for config files and folders only', () => {
    const command = pkg.contributes.commands.find((c) => c.command === 'sentriflow.suppressInExplorer');
    expect(command).toEqual({ command: 'sentriflow.suppressInExplorer', category: 'SentriFlow', title: 'Suppress Findings…' });
    const entries = (pkg.contributes.menus['sentriflow.explorer'] ?? []).filter((m) => m.command === 'sentriflow.suppressInExplorer');
    expect(entries).toEqual([
      { command: 'sentriflow.suppressInExplorer', group: '2_manage@3', when: `explorerResourceIsFolder || ${CONFIG_EXTS}` },
    ]);
    const scanWhens = (pkg.contributes.menus['sentriflow.explorer'] ?? [])
      .filter((m) => m.command === 'sentriflow.scanBulk')
      .map((m) => m.when);
    expect(scanWhens).toEqual(['explorerResourceIsFolder || resourceScheme == file || resourceScheme == vscode-remote']);
    const palette = (pkg.contributes.menus['commandPalette'] ?? []).filter((m) => m.command === 'sentriflow.suppressInExplorer');
    expect(palette).toEqual([{ command: 'sentriflow.suppressInExplorer', when: 'false' }]);
  });

  test('the menu shows for folders and config files, not for other files', () => {
    const when = (pkg.contributes.menus['sentriflow.explorer'] ?? []).find((m) => m.command === 'sentriflow.suppressInExplorer')?.when ?? '';
    const regex = new RegExp(when.match(/=~ \/(.+)\/$/)?.[1] ?? '^$');
    for (const ext of ['.cfg', '.conf', '.txt', '.junos', '.rsc', '.xml']) expect({ ext, shown: regex.test(ext) }).toEqual({ ext, shown: true });
    for (const ext of ['.json', '.md', '.cfgx', '']) expect({ ext, shown: regex.test(ext) }).toEqual({ ext, shown: false });
    expect(when.startsWith('explorerResourceIsFolder || ')).toBe(true);
  });

  test('the migrate command is gone', () => {
    expect(pkgText).not.toContain('migrateSuppressions');
    expect(pkgText).not.toContain('Migrate Suppressions');
  });

  test('activation registers the command', () => {
    const source = readFileSync(join(PKG_DIR, 'src', 'extension.ts'), 'utf8');
    expect(source).toMatch(/registerCommand\(\s*'sentriflow\.suppressInExplorer',\s*cmdSuppressInExplorer\s*\)/);
  });
});

describe('pack settings', () => {
  const settings = pkg.contributes.configuration.properties;

  test('the manifest has no blockedPacks setting', () => {
    expect(Object.keys(settings)).not.toContain('sentriflow.blockedPacks');
  });

  test('no setting description mentions other extensions', () => {
    const text = (schema: SettingSchema | undefined): string[] => [
      schema?.description ?? '',
      ...Object.values(schema?.properties ?? {}).flatMap(text),
    ];
    const found = Object.entries(settings).filter(([, schema]) => /other extensions?|another extension/i.test(text(schema).join(' ')));
    expect(found.map(([key]) => key)).toEqual([]);
  });

  test('enableDefaultRules is described as the built-in rules switch', () => {
    expect(settings['sentriflow.enableDefaultRules']?.description).toBe(
      'Enable the built-in rules. Set to false to run only your custom rules.',
    );
  });
});
