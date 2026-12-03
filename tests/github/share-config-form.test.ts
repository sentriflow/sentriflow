// The share-config issue form (decision 0024). The labels in scripts/intake/form.ts are the single
// source the intake scripts parse issue bodies by: a GitHub issue-form body has "### <label>"
// headings, not field ids.
import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SHARE_CONFIG } from '../../packages/site/src/lib/flags.mjs';
import { CONFIRM_BOXES, CONFIRM_TICKED, FORM_FIELDS, FORM_FILE, FORM_LABEL, formHeading } from '../../scripts/intake/form';

const ROOT = join(import.meta.dir, '..', '..');
// The form is held outside the issue chooser until the owner turns the intake on (docs/config-intake.md).
const HELD = join(ROOT, FORM_FILE.held);
const LIVE = join(ROOT, FORM_FILE.live);
const FORM = SHARE_CONFIG ? LIVE : HELD;

interface Field {
  type: string;
  id?: string;
  attributes: { label?: string; render?: string; options?: Array<string | { label: string; required?: boolean }>; placeholder?: string; description?: string };
  validations?: { required?: boolean };
}
interface Form {
  name: string;
  description: string;
  labels: string[];
  title: string;
  body: Field[];
}

const raw = readFileSync(FORM, 'utf8');
const form = Bun.YAML.parse(raw) as Form;
const inputs = form.body.filter((f) => f.type !== 'markdown');

describe('share-config issue form', () => {
  test('the form is in the issue chooser exactly when SHARE_CONFIG is on', () => {
    expect(FORM_FILE).toEqual({ held: 'scripts/intake/share-config.form.yml', live: '.github/ISSUE_TEMPLATE/share-config.yml' });
    expect({ live: existsSync(LIVE), held: existsSync(HELD) }).toEqual({ live: SHARE_CONFIG, held: !SHARE_CONFIG });
  });

  test('the config field takes a pasted config only: no attachment route, and it says what GitHub\'s limit means', () => {
    const description = inputs.find((f) => f.id === 'config')?.attributes.description ?? '';
    expect(description).toBe("Paste the whole sanitised config. A config longer than GitHub allows (65,536 characters for the whole issue) cannot be shared this way yet. An attached file is not read.");
    expect(raw).not.toContain("write 'attached'");
    expect(inputs.find((f) => f.id === 'notes')?.attributes.description).not.toMatch(/attach/i);
  });

  test('header', () => {
    expect(form.name).toBe('Share a device config');
    expect(form.description).toBe('Contribute a sanitised config as test data for the parser and rules. Public, under CC0 1.0.');
    expect(form.labels).toEqual(['share-config']);
    expect(form.title).toBe('Config: ');
  });

  test('opens with a markdown block that says issues are public', () => {
    const first = form.body[0];
    expect(first?.type).toBe('markdown');
    const text = JSON.stringify(first);
    expect(text).toContain('public');
    expect(text).toContain('Sanitise to share');
    expect(text).toContain('sentriflow sanitize');
    // a copy that keeps free text is always labelled needs-sanitising
    expect(text).toContain('Leave \\"Keep descriptions and comments\\" unticked, and do not pass `--keep-text`');
  });

  test('the five fields, in order, by id and type', () => {
    expect(inputs.map((f) => [f.id, f.type])).toEqual([
      ['platform', 'dropdown'],
      ['version', 'input'],
      ['config', 'textarea'],
      ['notes', 'textarea'],
      ['confirm', 'checkboxes'],
    ]);
  });

  test('the YAML labels are exactly the labels form.ts exports', () => {
    expect(inputs.map((f) => f.attributes.label)).toEqual(['Platform', 'Software version', 'Sanitised config', 'Notes', 'Confirm']);
    expect(FORM_FIELDS.map((f) => [f.id, f.label])).toEqual(inputs.map((f) => [f.id ?? '', f.attributes.label ?? '']));
    expect(FORM_LABEL.config).toBe('Sanitised config');
    expect(formHeading('Platform')).toBe('### Platform');
  });

  test('required flags', () => {
    expect(inputs.map((f) => f.validations?.required === true)).toEqual([true, true, true, false, false]);
  });

  test('config is plain text', () => {
    expect(inputs.find((f) => f.id === 'config')?.attributes.render).toBe('text');
  });

  test('platform options are the vendors.yaml names plus "Other or not sure"', () => {
    const vendors = readFileSync(join(ROOT, 'packages', 'rules-default', 'content', 'vendors.yaml'), 'utf8');
    const names = [...vendors.matchAll(/^ {2}name: (.+)$/gm)].map((m) => (m[1] ?? '').trim());
    expect(names.length).toBe(16);
    expect(inputs.find((f) => f.id === 'platform')?.attributes.options).toEqual([...names, 'Other or not sure']);
  });

  test('both confirmations are required; the second names CC0 1.0', () => {
    const options = inputs.find((f) => f.id === 'confirm')?.attributes.options as Array<{ label: string; required?: boolean }>;
    expect(options.length).toBe(2);
    // accept.ts requires this many ticked lines under the Confirm heading
    expect(options.length).toBe(CONFIRM_BOXES);
    for (const o of options) expect(o.required).toBe(true);
    expect(options[0]?.label).toContain('no passwords, keys, SNMP communities, PPPoE or dynamic-DNS credentials');
    expect(options[1]?.label).toContain('CC0 1.0');
  });

  test('the form file uses LF endings', () => {
    expect(raw.includes('\r')).toBe(false);
  });
});

describe('ticked-checkbox matcher', () => {
  test('accepts - [x] and - [X], refuses - [ ]', () => {
    expect(CONFIRM_TICKED.test('- [X] The config is sanitised')).toBe(true);
    expect(CONFIRM_TICKED.test('- [x] The config is sanitised')).toBe(true);
    expect(CONFIRM_TICKED.test('- [ ] The config is sanitised')).toBe(false);
  });
});
