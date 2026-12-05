/**
 * The Get Started walkthrough (`contributes.walkthroughs`, id
 * `sentriflow.welcome`): its steps, their markdown pages, the commands their
 * buttons run, the completion events VS Code accepts, and the
 * "SentriFlow: Get Started" command that opens it, once by itself on the
 * first activation (src/services/firstRun.ts).
 */
import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join, normalize, relative } from 'node:path';
import { FRAMEWORK_BANNED } from '../../site/src/lib/text';
import { NOTE_BANNED } from '../../../scripts/site-data/frameworks';
import {
  WALKTHROUGH_ID,
  WALKTHROUGH_SHOWN_KEY,
  shouldOpenWalkthrough,
  walkthroughRef,
} from '../src/services/firstRun';

interface Step {
  id: string;
  title: string;
  description?: string;
  media: { markdown?: string; image?: unknown; svg?: unknown };
  completionEvents?: string[];
}

interface Walkthrough {
  id: string;
  title: string;
  description: string;
  steps: Step[];
}

interface MenuEntry {
  command: string;
  when?: string;
  group?: string;
}

const PKG_DIR = join(import.meta.dir, '..');
const WALKTHROUGH_DIR = join(PKG_DIR, 'walkthrough');
const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8')) as {
  contributes: {
    commands: { command: string; title: string; category?: string; icon?: string }[];
    menus: Record<string, MenuEntry[] | undefined>;
    views: Record<string, { id: string }[] | undefined>;
    walkthroughs?: Walkthrough[];
  };
};

const walkthrough = pkg.contributes.walkthroughs?.find((w) => w.id === WALKTHROUGH_ID);
if (walkthrough === undefined) throw new Error(`no walkthrough ${WALKTHROUGH_ID} in package.json`);
const steps = walkthrough.steps;

/** The text of a step's markdown page. */
function page(step: Step): string {
  const path = step.media.markdown;
  if (path === undefined) throw new Error(`step ${step.id} has no markdown page`);
  return readFileSync(join(PKG_DIR, path), 'utf8');
}

const commandIds = new Set(pkg.contributes.commands.map((c) => c.command));
const viewIds = new Set(Object.values(pkg.contributes.views).flatMap((views) => (views ?? []).map((v) => v.id)));

/** Commands VS Code (or a view it generates a command for) provides. */
const BUILT_IN_COMMANDS = new Set([
  'workbench.action.files.openFile',
  'workbench.action.files.newUntitledFile',
  'workbench.action.openSettings',
  'sentriflowSettings.focus',
  'sentriflow.focusRulesView',
]);

/** Completion event types VS Code registers a listener for (gettingStartedService.ts, 1.80 and later). */
const COMPLETION_EVENT_TYPES = new Set([
  'onLink',
  'onEvent',
  'onView',
  'onSettingChanged',
  'onContext',
  'onStepSelected',
  'stepSelected',
  'onCommand',
  'onExtensionInstalled',
  'extensionInstalled',
]);

describe('Get Started walkthrough', () => {
  test('steps in order', () => {
    expect(walkthrough.title).toBe('Get Started with SentriFlow');
    expect(steps.map((s) => s.id)).toEqual(['openConfig', 'vendor', 'scan', 'readFinding', 'rules', 'customise']);
  });

  test('every step has a markdown page that exists and is packaged', () => {
    for (const step of steps) {
      const path = step.media.markdown;
      expect({ step: step.id, path }).toEqual({ step: step.id, path: expect.stringMatching(/^walkthrough\/[a-z-]+\.md$/) });
      if (path === undefined) continue;
      const full = normalize(join(PKG_DIR, path));
      expect(relative(WALKTHROUGH_DIR, full).startsWith('..')).toBe(false);
      expect({ path, exists: existsSync(full) }).toEqual({ path, exists: true });
      expect(Object.keys(step.media)).toEqual(['markdown']);
      expect(page(step).trim().length).toBeGreaterThan(0);
    }

    // vsce matches .vscodeignore lines against the path relative to the package
    const ignore = readFileSync(join(PKG_DIR, '.vscodeignore'), 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#') && !line.startsWith('!'));
    expect(ignore).toContain('*.ts');
    expect(ignore).toContain('**/*.test.ts');
    for (const step of steps) {
      const path = step.media.markdown ?? '';
      const matching = ignore.filter((pattern) => new Bun.Glob(pattern).match(path));
      expect({ path, matching }).toEqual({ path, matching: [] });
    }
  });

  test('every command link names a real command', () => {
    const texts = [
      walkthrough.description,
      ...steps.flatMap((step) => [step.title, step.description ?? '', page(step)]),
    ];
    const links = texts.flatMap((text) => Array.from(text.matchAll(/\]\(command:([^)?\s]+)/g), (m) => m[1] ?? ''));
    expect(links.length).toBeGreaterThan(10);
    for (const id of links) {
      expect({ id, known: commandIds.has(id) || BUILT_IN_COMMANDS.has(id) }).toEqual({ id, known: true });
    }

    // Every step has a button, on a line of its own (only those render as buttons).
    for (const step of steps) {
      const buttons = (step.description ?? '').split('\n').filter((line) => /^\[[^\]]+\]\(command:[^)]+\)$/.test(line));
      expect({ step: step.id, buttons: buttons.length > 0 }).toEqual({ step: step.id, buttons: true });
    }

    for (const step of steps) {
      expect(step.completionEvents?.length ?? 0).toBeGreaterThan(0);
      for (const event of step.completionEvents ?? []) {
        const type = /^([^:]*)/.exec(event)?.[1] ?? '';
        const argument = event.slice(type.length + 1);
        expect({ event, type: COMPLETION_EVENT_TYPES.has(type) }).toEqual({ event, type: true });
        if (type === 'onCommand') expect({ event, known: commandIds.has(argument) }).toEqual({ event, known: true });
        if (type === 'onView') expect({ event, known: viewIds.has(argument) }).toEqual({ event, known: true });
      }
    }
    const openConfig = steps.find((s) => s.id === 'openConfig');
    expect(openConfig?.completionEvents).toEqual(['onContext:resourceLangId == network-config']);
  });

  test('no images and no banned wording', () => {
    const texts = [
      walkthrough.title,
      walkthrough.description,
      ...steps.flatMap((step) => [step.title, step.description ?? '', page(step)]),
    ];
    for (const step of steps) {
      const text = page(step);
      for (const image of ['![', '.png', '.svg', '.gif', '<img']) {
        expect({ step: step.id, image, found: text.includes(image) }).toEqual({ step: step.id, image, found: false });
      }
      expect(text.split(/\r?\n/).length).toBeLessThanOrEqual(16);
    }
    for (const text of texts) {
      const rest = text
        .replaceAll('does not assess or certify compliance', '')
        .replaceAll('not evidence of compliance', '')
        .replaceAll('non-compliance', '');
      expect({ text, banned: FRAMEWORK_BANNED.exec(rest)?.[0] }).toEqual({ text, banned: undefined });
      expect({ text, banned: NOTE_BANNED.exec(rest)?.[0] }).toEqual({ text, banned: undefined });
      expect(text).not.toMatch(/\bCIS\b/);
    }
  });

  test('markdown pages use CRLF line endings', () => {
    for (const step of steps) {
      const text = page(step);
      expect({ step: step.id, lf: /(^|[^\r])\n/.test(text) }).toEqual({ step: step.id, lf: false });
    }
  });
});

describe('SentriFlow: Get Started', () => {
  test('Get Started is in the palette and the Rules view menu', () => {
    const command = pkg.contributes.commands.find((c) => c.command === 'sentriflow.getStarted');
    expect(command).toEqual({ command: 'sentriflow.getStarted', title: 'Get Started', category: 'SentriFlow', icon: '$(book)' });

    const hidden = (pkg.contributes.menus['commandPalette'] ?? []).filter((m) => m.command === 'sentriflow.getStarted');
    expect(hidden).toEqual([]);

    const title = (pkg.contributes.menus['view/title'] ?? []).filter((m) => m.command === 'sentriflow.getStarted');
    expect(title).toEqual([{ command: 'sentriflow.getStarted', when: 'view == sentriflowRules', group: '9_help@1' }]);
  });

  test('walkthroughRef', () => {
    expect(walkthroughRef('sentriflow.sentriflow-vscode')).toBe('sentriflow.sentriflow-vscode#sentriflow.welcome');
    expect(WALKTHROUGH_ID).toBe('sentriflow.welcome');
    expect(WALKTHROUGH_SHOWN_KEY).toBe('sentriflow.walkthroughShown');

    expect(shouldOpenWalkthrough(undefined)).toBe(true);
    expect(shouldOpenWalkthrough(false)).toBe(true);
    expect(shouldOpenWalkthrough('true')).toBe(true);
    expect(shouldOpenWalkthrough(true)).toBe(false);

    const extension = readFileSync(join(PKG_DIR, 'src', 'extension.ts'), 'utf8');
    expect(extension).toMatch(/globalState\.get(<[^>]+>)?\(\s*WALKTHROUGH_SHOWN_KEY\s*\)/);
    expect(extension).toMatch(/globalState\.update\(\s*WALKTHROUGH_SHOWN_KEY,\s*true\s*\)/);
    expect(extension).toMatch(
      /'workbench\.action\.openWalkthrough',\s*walkthroughRef\(context\.extension\.id\),\s*false\s*\)/,
    );
    expect(extension).toMatch(/registerCommand\(\s*'sentriflow\.getStarted'/);

    // The walkthrough opens before the default rules prompt, once per activation.
    const activate = extension.slice(extension.indexOf('export function activate'));
    const opens = activate.indexOf('openWalkthroughOnce()');
    expect(opens).toBeGreaterThan(-1);
    expect(activate.indexOf('promptDefaultRulesOnce', opens)).toBeGreaterThan(opens);
  });

  test('firstRun.ts does not import vscode', () => {
    const source = readFileSync(join(PKG_DIR, 'src', 'services', 'firstRun.ts'), 'utf8');
    expect(source).not.toMatch(/from 'vscode'|require\('vscode'\)/);
  });
});
