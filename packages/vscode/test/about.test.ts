/**
 * The About section of the Settings view: its rows and links (pure, from
 * src/services/about.ts), where the links come from, where the author's name
 * may appear, and the Settings view's About HTML and message handling on the
 * fake `vscode` module.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { executed, openedExternal, resetFake } from './fake-vscode';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import type { ExtensionState } from '../src/state/context';
import * as esbuild from 'esbuild';
// build.mjs builds only when run, so importing it here gives its options and defines
import { buildOptions, createBuildOptions, versionDefine } from '../build.mjs';
import {
  ABOUT_BUTTONS,
  ABOUT_LINKS,
  AUTHOR,
  SUPPORT_EMAIL,
  aboutRows,
  isAboutLinkId,
} from '../src/services/about';

const PKG_DIR = join(import.meta.dir, '..');
const REPO_ROOT = join(PKG_DIR, '..', '..');
const corePkg = JSON.parse(readFileSync(join(REPO_ROOT, 'packages', 'core', 'package.json'), 'utf8')) as { version: string };
const rulesPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'packages', 'rules-default', 'package.json'), 'utf8')) as {
  version: string;
};
const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8')) as {
  version: string;
  homepage: string;
  repository: { url: string };
  author?: unknown;
};

/**
 * package.json files for the build with three different versions, so a swap,
 * a shared source or a fixed value shows. Any other path is an error.
 */
function readFixture(path: string): { version: string } {
  const packages: Record<string, { version: string }> = {
    './package.json': { version: '7.8.9' },
    '../core/package.json': { version: '1.2.3' },
    '../rules-default/package.json': { version: '4.5.6' },
  };
  const found = packages[path];
  if (found === undefined) throw new Error(`unexpected package ${path}`);
  return found;
}

describe('About', () => {
  test('about rows', () => {
    expect(aboutRows({ extensionVersion: '0.6.1', coreVersion: '0.13.0', rulesVersion: '0.13.0', builtInRules: 608 })).toEqual([
      { label: 'Extension', value: '0.6.1' },
      { label: 'Engine', value: '@sentriflow/core 0.13.0' },
      { label: 'Built-in rules', value: '608 (rule set 0.13.0)' },
      { label: 'Author', value: 'Evgeny Danilchenko' },
      { label: 'Contact', value: 'support@sentriflow.com.au' },
    ]);
  });

  test('links come from the repo', () => {
    expect(pkg.homepage).toBe(ABOUT_LINKS.website);
    expect(pkg.repository.url.replace(/\.git$/, '')).toBe(ABOUT_LINKS.github);
    expect(ABOUT_LINKS.github).toBe('https://github.com/sentriflow/sentriflow');
    expect(readFileSync(join(PKG_DIR, 'README.md'), 'utf8')).toContain(`(${ABOUT_LINKS.docs})`);
    const site = readFileSync(join(REPO_ROOT, 'packages', 'site', 'src', 'lib', 'site.ts'), 'utf8');
    expect(site).toContain(`export const SUPPORT_EMAIL = '${SUPPORT_EMAIL}';`);
    expect(ABOUT_LINKS.email).toBe(`mailto:${SUPPORT_EMAIL}`);
    expect(ABOUT_LINKS.shareConfig).toBe('https://www.sentriflow.com.au/community/share-config/');
    for (const url of Object.values(ABOUT_LINKS)) expect(url).toMatch(/^(https:\/\/|mailto:)/);
  });

  test('isAboutLinkId accepts only the fixed ids', () => {
    for (const id of ['website', 'docs', 'github', 'email', 'shareConfig']) expect(isAboutLinkId(id)).toBe(true);
    for (const value of ['https://evil.example', undefined, null, 1, '__proto__', 'toString', 'constructor', 'hasOwnProperty', '', 'Website', ABOUT_LINKS.website]) {
      expect({ value, ok: isAboutLinkId(value) }).toEqual({ value, ok: false });
    }
  });

  test('the buttons name each link once', () => {
    expect(ABOUT_BUTTONS.map((b) => [b.id, b.label])).toEqual([
      ['website', 'Website'],
      ['docs', 'Documentation'],
      ['github', 'GitHub'],
      ['email', 'Email'],
      ['shareConfig', 'Share a sanitised config'],
    ]);
  });

  test('author in package.json', () => {
    expect(pkg.author).toEqual({ name: AUTHOR, email: SUPPORT_EMAIL });
  });

  // Needs a git checkout: in a source tarball `git grep` fails, and so does this test.
  test('the name appears only in the manifest and the About module', () => {
    const grep = spawnSync('git', ['grep', '-i', '--untracked', '-l', '-e', 'danilchenko', '-e', 'evgeny', '--', '.'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(grep.status).toBe(0);
    expect(grep.stdout.trim().split('\n').sort()).toEqual([
      'packages/vscode/package.json',
      'packages/vscode/src/services/about.ts',
      'packages/vscode/test/about.test.ts',
    ]);
  });

  test('build defines the engine version from core and the rule set version from rules-default', () => {
    expect(versionDefine(readFixture)).toEqual({ __CORE_VERSION__: '"1.2.3"', __RULES_VERSION__: '"4.5.6"' });
    const define = createBuildOptions(readFixture).define ?? {};
    expect([define['__VERSION__'], define['__CORE_VERSION__'], define['__RULES_VERSION__']]).toEqual(['"7.8.9"', '"1.2.3"', '"4.5.6"']);
  });

  test('a bundle built from those packages shows their versions in the About section', async () => {
    const result = await esbuild.build({ ...createBuildOptions(readFixture), write: false, logLevel: 'silent' });
    const text = result.outputFiles?.[0]?.text ?? '';
    expect(text).toContain('extensionVersion:"7.8.9",coreVersion:"1.2.3",rulesVersion:"4.5.6",');
  }, 60_000);

  test('the build uses the versions of this checkout', () => {
    const define = buildOptions.define ?? {};
    expect(define['__CORE_VERSION__']).toBe(JSON.stringify(corePkg.version));
    expect(define['__RULES_VERSION__']).toBe(JSON.stringify(rulesPkg.version));
    expect(define['__VERSION__']).toBe(JSON.stringify(pkg.version));
  });

  test('the bundle carries them into the About section', async () => {
    const result = await esbuild.build({ ...buildOptions, write: false, logLevel: 'silent' });
    const text = result.outputFiles?.[0]?.text ?? '';
    expect(text).toContain(
      `extensionVersion:${JSON.stringify(pkg.version)},coreVersion:${JSON.stringify(corePkg.version)},rulesVersion:${JSON.stringify(rulesPkg.version)},`,
    );
  }, 60_000);
});

// The Settings view, with this build's versions as the bundle defines them
const globals = globalThis as Record<string, unknown>;
const savedGlobals = { core: globals['__CORE_VERSION__'], rules: globals['__RULES_VERSION__'] };
globals['__CORE_VERSION__'] = '9.8.7';
globals['__RULES_VERSION__'] = '1.2<3>&"\'';
const { SettingsWebviewProvider } = await import('../src/providers/SettingsWebviewProvider');
const { builtInRuleIds } = await import('@sentriflow/rules-default');
const { initState, disposeState, getState, isStateInitialized } = await import('../src/state/context');

/** The extension state the Settings view reads: no packs from other extensions, nothing disabled. */
function makeState(): ExtensionState {
  return {
    defaultPack: { name: 'sf-default', version: '0', publisher: '', priority: 0, rules: [] },
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    rulesTreeProvider: { refresh() {}, getPackRules: () => [] },
  } as unknown as ExtensionState;
}

// Another test file may have set the extension state up: put it back afterwards
let previous: ExtensionState | null = null;
beforeAll(() => {
  if (isStateInitialized()) {
    previous = getState();
    disposeState();
  }
  initState(makeState());
});
afterAll(() => {
  disposeState();
  if (previous) initState(previous);
  globals['__CORE_VERSION__'] = savedGlobals.core;
  globals['__RULES_VERSION__'] = savedGlobals.rules;
});

/** Resolve the Settings view; returns its HTML and its message handler. */
function settingsView(): { html: string; send: (message: unknown) => Promise<void> } {
  const view = new SettingsWebviewProvider(undefined as never);
  let handler: (message: unknown) => Promise<void> = async () => undefined;
  const webviewView = {
    webview: {
      options: {},
      html: '',
      onDidReceiveMessage: (h: (message: unknown) => Promise<void>) => {
        handler = h;
        return { dispose() {} };
      },
      postMessage: async () => true,
    },
  };
  view.resolveWebviewView(webviewView as never, {} as never, {} as never);
  return { html: webviewView.webview.html, send: (message) => handler(message) };
}

describe('About section in the Settings view', () => {
  test('is the last section, with the rows escaped', () => {
    resetFake();
    const { html } = settingsView();
    const headings = Array.from(html.matchAll(/<h3>([^<]*)/g), (m) => m[1]);
    expect(headings[headings.length - 1]).toBe('About');
    const about = html.slice(html.indexOf('<h3>About</h3>'), html.indexOf('<script'));
    const rows = Array.from(
      about.matchAll(/<div class="about-label">([^<]*)<\/div>\s*<div class="about-value">([^<]*)<\/div>/g),
      (m) => [m[1], m[2]],
    );
    expect(rows).toEqual([
      ['Extension', '0.0.0-test'],
      ['Engine', '@sentriflow/core 9.8.7'],
      ['Built-in rules', `${builtInRuleIds.size} (rule set 1.2&lt;3&gt;&amp;&quot;&#39;)`],
      ['Author', 'Evgeny Danilchenko'],
      ['Contact', 'support@sentriflow.com.au'],
    ]);
    expect(builtInRuleIds.size).toBeGreaterThan(500);
    expect(about).toContain('Sanitise the configuration locally');
    expect(about).toContain('GitHub issues are public');
    const buttons = Array.from(about.matchAll(/<button ([^>]*)>([^<]*)<\/button>/g), (m) => [m[1], m[2]]);
    expect(buttons).toEqual([
      ['class="about-button" data-link="website" title="https://www.sentriflow.com.au"', 'Website'],
      ['class="about-button" data-link="docs" title="https://docs.sentriflow.com.au"', 'Documentation'],
      ['class="about-button" data-link="github" title="https://github.com/sentriflow/sentriflow"', 'GitHub'],
      ['class="about-button" data-link="email" title="support@sentriflow.com.au"', 'Email'],
      ['class="about-button" data-link="shareConfig" title="https://www.sentriflow.com.au/community/share-config/"', 'Share a sanitised config'],
      ['class="about-button" id="aboutSanitiseConfig"', 'Sanitise Configuration Copy…'],
      ['class="about-button" id="aboutSanitiseFolder"', 'Sanitise Folder Copies…'],
      ['class="about-button" id="aboutGetStarted"', 'Get Started'],
    ]);
  });

  test('keeps the content security policy and sends ids, never URLs', () => {
    resetFake();
    const { html } = settingsView();
    const nonce = html.match(/script-src 'nonce-([^']+)'/)?.[1];
    expect(nonce).toBeDefined();
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">`,
    );
    expect(html.match(/<script/g)?.length).toBe(1);
    expect(html).toContain(`<script nonce="${nonce}">`);
    expect(html).not.toMatch(/\son[a-z]+=/i); // no inline event handlers
    expect(html).not.toMatch(/<a\s/i);
    expect(html).toContain("vscode.postMessage({ command: 'openLink', id: button.getAttribute('data-link') });");
    expect(html).toContain("vscode.postMessage({ command: 'getStarted' });");
    expect(html).not.toContain("command: 'openLink', url");
  });

  test('openLink opens the fixed link for a known id, and nothing else', async () => {
    resetFake();
    const { send } = settingsView();
    for (const id of ['website', 'docs', 'github', 'email', 'shareConfig'] as const) {
      openedExternal.length = 0;
      await send({ command: 'openLink', id });
      expect(openedExternal).toEqual([ABOUT_LINKS[id]]);
    }
    openedExternal.length = 0;
    for (const id of ['https://evil.example', '__proto__', 'toString', undefined, 3, { toString: () => 'website' }]) {
      await send({ command: 'openLink', id });
    }
    await send({ command: 'openLink', url: 'https://evil.example' });
    await send({ command: 'openLink', id: 'website', url: 'https://evil.example' });
    expect(openedExternal).toEqual([ABOUT_LINKS.website]);
  });

  test("shows 'unknown' for a version the build did not define (a run from source)", () => {
    resetFake();
    const names = ['__VERSION__', '__CORE_VERSION__', '__RULES_VERSION__'];
    const before = names.map((name) => globals[name]);
    for (const name of names) delete globals[name];
    try {
      const { html } = settingsView();
      const values = Array.from(html.matchAll(/<div class="about-value">([^<]*)<\/div>/g), (m) => m[1]);
      expect(values.slice(0, 3)).toEqual(['unknown', '@sentriflow/core unknown', `${builtInRuleIds.size} (rule set unknown)`]);
    } finally {
      names.forEach((name, i) => {
        globals[name] = before[i];
      });
    }
  });

  test('About offers the local file and folder commands', async () => {
    resetFake();
    const { html, send } = settingsView();
    expect(html).toContain('Sanitise Configuration Copy…');
    expect(html).toContain('Sanitise Folder Copies…');
    await send({ command: 'sanitiseConfig' });
    await send({ command: 'sanitiseFolder' });
    expect(executed).toEqual(['sentriflow.sanitiseConfig', 'sentriflow.sanitiseFolder']);
  });

  test('Get Started runs the walkthrough command', async () => {
    resetFake();
    const { send } = settingsView();
    await send({ command: 'getStarted' });
    expect(executed).toEqual(['sentriflow.getStarted']);
  });
});
