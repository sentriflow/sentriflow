// The share-config intake comment and labels (gecko#60 Task 10): fixed sentences, category names,
// rule ids and integers; never a value from the config or from the gitleaks report.
import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CommentInputError, FAILED_TEXT, MARKER, labelsFor, parseResult, renderComment } from '../../scripts/intake/comment';
import { RULE_ID } from '../../scripts/intake/rule-id';
import { scanSubmission } from '../../scripts/intake/scan-issue';
import type { ScanResult } from '../../scripts/intake/scan-issue';
import { ROOT, fileReport, fixtureBody } from './helpers';

const SCRIPT = join(ROOT, 'scripts', 'intake', 'comment.ts');

const CLEAN =
  'Automated scan: nothing found. The sanitiser would replace nothing more, and gitleaks reported nothing. A maintainer still reads every submission before accepting it.';
const NEEDS = 'Automated scan: this config does not look fully sanitised.';
const NEEDS_END =
  'If any of these is a real credential, change it on the device now: this issue is public. Then run the config through the sanitiser again and edit the issue. Editing re-runs this scan.';
const MANUAL =
  'Automated scan: the config could not be read from the form. Paste the whole sanitised config into the "Sanitised config" field and leave the other fields as they are: an attached file is not read, and a config longer than GitHub allows in an issue cannot be shared this way yet. Editing the issue re-runs this scan.';
const FAILED = 'Automated scan: the scan could not finish. A maintainer will scan it by hand.';
const FIELDS_HINT =
  'The title and the answers are read as config text, so a word after `password`, `key` or `hostname` counts as a value. Reword them without names, addresses or values.';

/** A gitleaks report whose Match and Secret fields hold planted values, as an unredacted report would. */
const PLANTED_SECRET = 'Qx7vR2mT9pL4wZ8nB3kF6hJ1cD5sG0yA';
const PLANTED_MATCH = `api_token=${PLANTED_SECRET}`;
const planted = [{ RuleID: 'generic-api-key', StartLine: 8, Match: PLANTED_MATCH, Secret: PLANTED_SECRET, Line: PLANTED_MATCH }];

describe('renderComment', () => {
  test('clean', () => {
    expect(renderComment({ status: 'clean', residual: {}, gitleaks: [] })).toBe(`${MARKER}\n${CLEAN}\n`);
  });

  test('needs-sanitising: one line per category and per gitleaks rule, in category order', () => {
    const result: ScanResult = {
      status: 'needs-sanitising',
      residual: { ipv4: { count: 3, lines: [14, 20, 33] }, secret: { count: 1, lines: [7] }, name: { count: 2, lines: [2, 9] } },
      gitleaks: [
        { rule: 'private-key', line: 40 },
        { rule: 'generic-api-key', line: 12 },
        { rule: 'generic-api-key', line: 5 },
      ],
    };
    expect(renderComment(result)).toBe(
      [
        MARKER,
        NEEDS,
        '',
        '- secrets: 1, on line 7 of the pasted config',
        '- public IPv4 addresses: 3, on lines 14, 20 and 33 of the pasted config',
        '- host or domain names: 2, on lines 2 and 9 of the pasted config',
        '- gitleaks rule `generic-api-key`: 2, on lines 5 and 12 of the pasted config',
        '- gitleaks rule `private-key`: 1, on line 40 of the pasted config',
        '',
        NEEDS_END,
        '',
      ].join('\n'),
    );
  });

  test('needs-sanitising: the title, the version and the notes are named, in that order, after the config lines', () => {
    const result: ScanResult = { status: 'needs-sanitising', residual: { secret: { count: 1, lines: [7] } }, gitleaks: [], fields: ['notes', 'title', 'version'] };
    expect(renderComment(result)).toBe(
      [
        MARKER,
        NEEDS,
        '',
        '- secrets: 1, on line 7 of the pasted config',
        '- the issue title holds something the sanitiser would replace',
        '- the "Software version" answer holds something the sanitiser would replace',
        '- the "Notes" answer holds something the sanitiser would replace',
        '',
        FIELDS_HINT,
        '',
        NEEDS_END,
        '',
      ].join('\n'),
    );
    // a field alone is enough
    const only = renderComment({ status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['title'] });
    expect(only).toBe([MARKER, NEEDS, '', '- the issue title holds something the sanitiser would replace', '', FIELDS_HINT, '', NEEDS_END, ''].join('\n'));
    expect(labelsFor({ status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['title'] }).add).toEqual(['needs-sanitising']);
  });

  test('a result with unknown, repeated or misplaced fields is rejected', () => {
    const bad: unknown[] = [
      { status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['body'] },
      { status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['title', 'title'] },
      { status: 'needs-sanitising', residual: {}, gitleaks: [], fields: 'title' },
      { status: 'needs-sanitising', residual: {}, gitleaks: [], fields: [] },
      { status: 'clean', residual: {}, gitleaks: [], fields: ['title'] },
      { status: 'manual', residual: {}, gitleaks: [], fields: ['notes'] },
    ];
    for (const b of bad) expect(() => renderComment(b as ScanResult)).toThrow(CommentInputError);
  });

  test('a long list of lines is cut after ten', () => {
    const lines = Array.from({ length: 25 }, (_, i) => i + 1);
    const text = renderComment({ status: 'needs-sanitising', residual: { text: { count: 30, lines } }, gitleaks: [] });
    expect(text).toContain('- descriptions or comments: 30, on lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 15 other lines of the pasted config');
  });

  test('many gitleaks rules are cut after twenty', () => {
    const gitleaks = Array.from({ length: 25 }, (_, i) => ({ rule: `rule-${String(i).padStart(2, '0')}`, line: i + 1 }));
    const text = renderComment({ status: 'needs-sanitising', residual: {}, gitleaks });
    expect(text.split('\n').filter((l) => l.startsWith('- gitleaks rule')).length).toBe(20);
    expect(text).toContain('- 5 more gitleaks rules');
  });

  test('manual, for a form that cannot be read and for a scan that did not finish', () => {
    expect(renderComment({ status: 'manual', reason: 'not-pasted', residual: {}, gitleaks: [] })).toBe(`${MARKER}\n${MANUAL}\n`);
    expect(renderComment({ status: 'manual', reason: 'no-form', residual: {}, gitleaks: [] })).toBe(`${MARKER}\n${MANUAL}\n`);
    expect(renderComment({ status: 'manual', reason: 'no-config', residual: {}, gitleaks: [] })).toBe(`${MARKER}\n${MANUAL}\n`);
    expect(renderComment({ status: 'manual', residual: {}, gitleaks: [] })).toBe(`${MARKER}\n${FAILED}\n`);
    expect(renderComment({ status: 'manual', reason: 'scan-incomplete', residual: {}, gitleaks: [] })).toBe(`${MARKER}\n${FAILED}\n`);
    expect(FAILED_TEXT).toBe(FAILED);
  });

  test('RULE_ID is plain lower-case words and hyphens', () => {
    expect(RULE_ID.test('generic-api-key')).toBe(true);
    expect(RULE_ID.test('aws-access-token')).toBe(true);
    expect(RULE_ID.test('a`b')).toBe(false);
  });

  test('a gitleaks rule id with markdown or a newline in it is rejected', () => {
    for (const rule of ['a`b', 'x](https://example.com)', 'a\nb', 'A-Rule', '', 'x'.repeat(65), '<img>', '**bold**']) {
      expect(() => renderComment({ status: 'needs-sanitising', residual: {}, gitleaks: [{ rule, line: 1 }] })).toThrow(CommentInputError);
    }
  });

  test('other malformed results are rejected', () => {
    const bad: unknown[] = [
      { status: 'nope', residual: {}, gitleaks: [] },
      { status: 'needs-sanitising', residual: { password: { count: 1, lines: [1] } }, gitleaks: [] },
      { status: 'needs-sanitising', residual: { secret: { count: 0, lines: [1] } }, gitleaks: [] },
      { status: 'needs-sanitising', residual: { secret: { count: 1, lines: ['1'] } }, gitleaks: [] },
      { status: 'needs-sanitising', residual: {}, gitleaks: [{ rule: 'a', line: -1 }] },
      { status: 'needs-sanitising', residual: {}, gitleaks: [] },
      { status: 'clean', residual: { secret: { count: 1, lines: [1] } }, gitleaks: [] },
      { status: 'manual', reason: 'because', residual: {}, gitleaks: [] },
    ];
    for (const b of bad) expect(() => renderComment(b as ScanResult)).toThrow(CommentInputError);
  });

  test('no comment holds a line of the fixture config, a planted secret, or a gitleaks Match or Secret', () => {
    for (const name of ['clean-cisco-ios', 'clean-fortios-pem', 'needs-sanitising', 'fence-and-headings-crlf', 'attached', 'not-form', 'empty-config']) {
      const body = fixtureBody(name);
      const text = renderComment(scanSubmission(body, fileReport(body, planted)));
      for (const line of body.split(/\r?\n/).map((l) => l.trim())) {
        if (line.length >= 6) expect(text).not.toContain(line);
      }
      for (const planted of [PLANTED_SECRET, PLANTED_MATCH, 'Hunter2xyz', '5.6.7.8', 'sfhost-1', 'Authorised access only']) expect(text).not.toContain(planted);
    }
  });
});

describe('labelsFor', () => {
  test('one of the three labels, the other two removed', () => {
    expect(labelsFor({ status: 'clean', residual: {}, gitleaks: [] })).toEqual({ add: ['scan-clean'], remove: ['needs-sanitising', 'manual-scan'] });
    expect(labelsFor({ status: 'needs-sanitising', residual: {}, gitleaks: [{ rule: 'x', line: 1 }] })).toEqual({
      add: ['needs-sanitising'],
      remove: ['scan-clean', 'manual-scan'],
    });
    expect(labelsFor({ status: 'manual', residual: {}, gitleaks: [] })).toEqual({ add: ['manual-scan'], remove: ['scan-clean', 'needs-sanitising'] });
  });
});

describe('parseResult (ruling B14)', () => {
  test('a missing or invalid result.json reads as manual', () => {
    const manual: ScanResult = { status: 'manual', residual: {}, gitleaks: [] };
    expect(parseResult(undefined)).toEqual(manual);
    expect(parseResult('')).toEqual(manual);
    expect(parseResult('{')).toEqual(manual);
    expect(parseResult('{"status":"clean"}')).toEqual(manual);
    expect(parseResult(JSON.stringify({ status: 'needs-sanitising', residual: {}, gitleaks: [{ rule: 'a`b', line: 1 }] }))).toEqual(manual);
  });

  test('a valid result.json is read as it is', () => {
    const result: ScanResult = { status: 'needs-sanitising', residual: { mac: { count: 2, lines: [3, 4] } }, gitleaks: [{ rule: 'private-key', line: 9 }] };
    expect(parseResult(JSON.stringify(result))).toEqual(result);
    expect(parseResult(JSON.stringify({ status: 'manual', reason: 'not-pasted', residual: {}, gitleaks: [] }))).toEqual({
      status: 'manual',
      reason: 'not-pasted',
      residual: {},
      gitleaks: [],
    });
  });
});

describe('comment.ts as the workflow runs it', () => {
  const run = (dir: string): { code: number; out: string } => {
    const p = Bun.spawnSync(['bun', SCRIPT], { env: { ...process.env, RUNNER_TEMP: dir }, stdout: 'pipe', stderr: 'pipe' });
    return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
  };
  const read = (dir: string, file: string): string => readFileSync(join(dir, file), 'utf8');

  test('without result.json it writes the manual comment and the manual-scan label', () => {
    const dir = mkdtempSync(join(tmpdir(), 'intake-'));
    try {
      const r = run(dir);
      expect(r.code).toBe(0);
      expect(read(dir, 'comment.md')).toBe(`${MARKER}\n${FAILED}\n`);
      expect(read(dir, 'labels-add.txt')).toBe('manual-scan');
      expect(read(dir, 'labels-remove.txt')).toBe('scan-clean,needs-sanitising');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('with a result.json it writes the comment and labels of that result', () => {
    const dir = mkdtempSync(join(tmpdir(), 'intake-'));
    try {
      writeFileSync(join(dir, 'result.json'), JSON.stringify({ status: 'clean', residual: {}, gitleaks: [] }));
      const r = run(dir);
      expect(r.code).toBe(0);
      expect(read(dir, 'comment.md')).toBe(`${MARKER}\n${CLEAN}\n`);
      expect(read(dir, 'labels-add.txt')).toBe('scan-clean');
      expect(read(dir, 'labels-remove.txt')).toBe('needs-sanitising,manual-scan');
      expect(existsSync(join(dir, 'result.json'))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
