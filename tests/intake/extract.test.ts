// The share-config issue-form extractor (gecko#60 Task 10, review focus 5): it returns the whole
// pasted config or says why it cannot, and never a truncated config.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { extractSubmission } from '../../scripts/intake/extract';

const FIXTURES = join(import.meta.dir, '..', 'fixtures', 'intake');
const fixtureBody = (name: string): string => {
  const event = JSON.parse(readFileSync(join(FIXTURES, `${name}.json`), 'utf8')) as { issue: { body: string | null } };
  return event.issue.body ?? '';
};

const CONFIRM = '- [X] The config is sanitised.\n- [X] I have the right to share this config.';

/** An issue-form body as GitHub writes it for the share-config form. */
const formBody = (config: string, { platform = 'Cisco IOS / IOS-XE', version = '17.9.4', notes = '_No response_' } = {}): string =>
  [
    '### Platform',
    '',
    platform,
    '',
    '### Software version',
    '',
    version,
    '',
    '### Sanitised config',
    '',
    '```text',
    config,
    '```',
    '',
    '### Notes',
    '',
    notes,
    '',
    '### Confirm',
    '',
    CONFIRM,
  ].join('\n');

const CONFIG = ['hostname sfhost-1', '!', 'interface GigabitEthernet0/0', ' ip address 192.0.2.1 255.255.255.0', '!', 'end'].join('\n');

describe('extractSubmission', () => {
  test('a normal form body gives the platform, the version and the config', () => {
    expect(extractSubmission(formBody(CONFIG))).toEqual({ ok: true, platform: 'Cisco IOS / IOS-XE', version: '17.9.4', config: CONFIG, notes: '' });
  });

  test('a config holding a fence line and form-like headings is returned whole', () => {
    const config = ['banner motd ^C', '```', '### Banner', '### Notes', '### Sanitised config', '```text', 'text', '^C', 'enable password sfsecret-1', 'end'].join('\n');
    const got = extractSubmission(formBody(config));
    expect(got).toEqual({ ok: true, platform: 'Cisco IOS / IOS-XE', version: '17.9.4', config, notes: '' });
  });

  test('a config whose last line is a fence is returned whole', () => {
    const config = ['hostname sfhost-1', '```'].join('\n');
    expect(extractSubmission(formBody(config))).toEqual({ ok: true, platform: 'Cisco IOS / IOS-XE', version: '17.9.4', config, notes: '' });
  });

  test('notes that hold a "### Notes" line never make the config shorter', () => {
    // the block then ends at the notes' own heading, with the notes' text after the closing fence: the form reads as changed
    expect(extractSubmission(formBody(CONFIG, { notes: 'see below\n\n### Notes\n\nmore' }))).toEqual({ ok: false, reason: 'no-form' });
    // with a fence in the notes, the extract runs on into them: longer, never shorter
    const got = extractSubmission(formBody(CONFIG, { notes: '```\nlog output\n```\n\n### Notes\n\nmore' }));
    expect(got.ok).toBe(true);
    if (got.ok) {
      expect(got.config.startsWith(`${CONFIG}\n`)).toBe(true);
      expect(got.config).toContain('log output');
    }
  });

  test('the word attached in place of the config', () => {
    expect(extractSubmission(formBody('attached'))).toEqual({ ok: false, reason: 'not-pasted' });
    expect(extractSubmission(formBody("'Attached'"))).toEqual({ ok: false, reason: 'not-pasted' });
    expect(extractSubmission(formBody('See the attached file.'))).toEqual({ ok: false, reason: 'not-pasted' });
  });

  test('a file attached anywhere in the body, even with a config pasted', () => {
    const notes = '[router.txt](https://github.com/user-attachments/files/12345678/router.txt)';
    expect(extractSubmission(formBody(CONFIG, { notes }))).toEqual({ ok: false, reason: 'not-pasted' });
    const legacy = '[router.txt](https://github.com/example-org/example-repo/files/12345678/router.txt)';
    expect(extractSubmission(formBody(CONFIG, { notes: legacy }))).toEqual({ ok: false, reason: 'not-pasted' });
  });

  test('the notes answer is read up to the Confirm heading', () => {
    const got = extractSubmission(formBody(CONFIG, { notes: 'Model RB4011.\nExported with `export`.' }));
    expect(got).toEqual({ ok: true, platform: 'Cisco IOS / IOS-XE', version: '17.9.4', config: CONFIG, notes: 'Model RB4011.\nExported with `export`.' });
    const noConfirm = ['### Sanitised config', '', '```text', CONFIG, '```', '', '### Notes', '', 'last words'].join('\n');
    expect(extractSubmission(noConfirm)).toEqual({ ok: true, platform: '', version: '', config: CONFIG, notes: 'last words' });
  });

  test('an image in the notes is not an attached config', () => {
    const notes = '![topology](https://github.com/user-attachments/assets/0a1b2c3d-0000-4000-8000-000000000000)';
    expect(extractSubmission(formBody(CONFIG, { notes })).ok).toBe(true);
  });

  test('an empty block or "_No response_" is no-config', () => {
    expect(extractSubmission(formBody(''))).toEqual({ ok: false, reason: 'no-config' });
    expect(extractSubmission(formBody('   \n\n  '))).toEqual({ ok: false, reason: 'no-config' });
    const noResponse = formBody(CONFIG).replace('```text\n' + CONFIG + '\n```', '_No response_');
    expect(extractSubmission(noResponse)).toEqual({ ok: false, reason: 'no-config' });
  });

  test('a body that is not the form is no-form', () => {
    expect(extractSubmission('')).toEqual({ ok: false, reason: 'no-form' });
    expect(extractSubmission('Here is my config:\n\nhostname example\n')).toEqual({ ok: false, reason: 'no-form' });
    expect(extractSubmission('### Sanitised config\n\nhostname example\n')).toEqual({ ok: false, reason: 'no-form' });
  });

  test('an unclosed block, or text after the closing fence, is no-form', () => {
    expect(extractSubmission('### Sanitised config\n\n```text\nhostname sfhost-1\n')).toEqual({ ok: false, reason: 'no-form' });
    const after = formBody(CONFIG).replace(CONFIG + '\n```\n', CONFIG + '\n```\nenable password unscanned\n');
    expect(extractSubmission(after)).toEqual({ ok: false, reason: 'no-form' });
  });

  test('CRLF bodies read like LF bodies', () => {
    const crlf = formBody(CONFIG).replace(/\n/g, '\r\n');
    expect(extractSubmission(crlf)).toEqual({ ok: true, platform: 'Cisco IOS / IOS-XE', version: '17.9.4', config: CONFIG, notes: '' });
    const fence = ['banner motd ^C', '```', '### Notes', '^C', 'end'].join('\n');
    expect(extractSubmission(formBody(fence).replace(/\n/g, '\r\n'))).toEqual({
      ok: true,
      platform: 'Cisco IOS / IOS-XE',
      version: '17.9.4',
      config: fence,
      notes: '',
    });
  });

  test('a missing platform or version heading reads as empty', () => {
    const body = ['### Sanitised config', '', '```text', CONFIG, '```', '', '### Notes', '', '_No response_'].join('\n');
    expect(extractSubmission(body)).toEqual({ ok: true, platform: '', version: '', config: CONFIG, notes: '' });
  });

  test('fixture payloads', () => {
    const fence = extractSubmission(fixtureBody('fence-and-headings-crlf'));
    expect(fence.ok).toBe(true);
    if (fence.ok) {
      const lines = fence.config.split('\n');
      expect(lines.length).toBe(15);
      expect(lines[3]).toBe('```');
      expect(lines[5]).toBe('### Notes');
      expect(lines[14]).toBe('end');
      expect(fence.platform).toBe('Other or not sure');
    }
    expect(extractSubmission(fixtureBody('attached'))).toEqual({ ok: false, reason: 'not-pasted' });
    expect(extractSubmission(fixtureBody('not-form'))).toEqual({ ok: false, reason: 'no-form' });
    expect(extractSubmission(fixtureBody('empty-config'))).toEqual({ ok: false, reason: 'no-config' });
    expect(extractSubmission(fixtureBody('no-body'))).toEqual({ ok: false, reason: 'no-form' });
  });
});
