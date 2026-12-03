// The share-config intake is held until the owner turns it on (gecko#60, final review): while the
// site's SHARE_CONFIG flag is off, nothing public may lead to the issue form, and once it is on,
// every entry point must be there. docs/config-intake.md, "Turning intake on", is the checklist
// that flips them together; this test fails while they disagree.
import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { SHARE_CONFIG } from '../../packages/site/src/lib/flags.mjs';
import { FORM_FILE, FORM_ISSUE_LABEL } from '../../scripts/intake/form';

const ROOT = join(import.meta.dir, '..', '..');
const read = (...path: string[]): string => readFileSync(join(ROOT, ...path), 'utf8');
/** The address of the form, as a link would hold it. */
const FORM_LINK = 'template=share-config.yml';

describe('the share-config intake and the SHARE_CONFIG flag', () => {
  test('the form file is in the issue chooser exactly when the flag is on', () => {
    expect(existsSync(join(ROOT, FORM_FILE.live))).toBe(SHARE_CONFIG);
    expect(existsSync(join(ROOT, FORM_FILE.held))).toBe(!SHARE_CONFIG);
    // no other template is the form under another name
    const templates = readdirSync(join(ROOT, '.github', 'ISSUE_TEMPLATE'));
    for (const file of templates) {
      if (file === 'share-config.yml') continue;
      const text = read('.github', 'ISSUE_TEMPLATE', file);
      expect({ file, labelled: text.includes(FORM_ISSUE_LABEL) }).toEqual({ file, labelled: false });
    }
  });

  test('blank issues stay off, so the chooser is the only way to open an issue', () => {
    expect(read('.github', 'ISSUE_TEMPLATE', 'config.yml')).toMatch(/^blank_issues_enabled: false$/m);
  });

  test('CONTRIBUTING.md and the docs link to the form exactly when the flag is on', () => {
    for (const path of [['CONTRIBUTING.md'], ['packages', 'docs', 'content', 'contributing.mdx']]) {
      const text = read(...path);
      expect({ file: path.join('/'), linked: text.includes(FORM_LINK) }).toEqual({ file: path.join('/'), linked: SHARE_CONFIG });
      // the site page is named either way
      expect(text).toContain('https://www.sentriflow.com.au/community/share-config/');
    }
  });

  test('the workflow runs only for an issue that carries the form\'s label', () => {
    const workflow = read('.github', 'workflows', 'share-config-intake.yml');
    expect(workflow).toContain(`if: contains(github.event.issue.labels.*.name, '${FORM_ISSUE_LABEL}')`);
    expect(workflow).not.toMatch(/pull_request_target|workflow_dispatch/);
  });

  test('docs/config-intake.md opens with the checklist that turns the intake on', () => {
    const doc = read('docs', 'config-intake.md');
    const headings = [...doc.matchAll(/^## (.+)$/gm)].map((m) => m[1]);
    expect(headings[0]).toBe('Turning intake on');
    const checklist = doc.slice(doc.indexOf('## Turning intake on'), doc.indexOf('## How the intake works'));
    for (const label of ['share-config', 'scan-clean', 'needs-sanitising', 'manual-scan']) expect(checklist).toContain(`gh label create ${label} `);
    expect(checklist).toContain(`git mv ${FORM_FILE.held} ${FORM_FILE.live}`);
    expect(checklist).toContain('SHARE_CONFIG = true');
    expect(checklist).toContain('packages/site/src/lib/flags.mjs');
    expect(checklist).toContain('CONTRIBUTING.md');
    expect(checklist).toContain('packages/docs/content/contributing.mdx');
    expect(checklist).toContain(FORM_LINK);
    expect(checklist).toContain('bun test tests/intake/check-file-real.test.ts');
    // the form tells people to run a command that only a release carries
    expect(checklist).toContain('after a release whose CLI has `sentriflow sanitize` is published');
    // the steps are in the order they must be done: labels before the form is reachable
    const order = ['gh label create share-config', 'check-file-real.test.ts', 'git mv ', 'SHARE_CONFIG = true', 'Restore the form links'].map((s) => checklist.indexOf(s));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });
});
