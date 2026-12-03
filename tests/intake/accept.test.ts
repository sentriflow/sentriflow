// The maintainer's accept step (gecko#60 Task 11): scripts/intake/accept.ts writes an accepted
// share-config submission as tests/fixtures/community/<vendor>/<issue>.cfg and its index entry, or
// refuses and writes nothing. Every test runs in a temporary root.

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AcceptError, COMMUNITY_DIR, acceptSubmission, parseIndex } from '../../scripts/intake/accept';
import { extractSubmission } from '../../scripts/intake/extract';
import { ROOT, fixtureBody } from './helpers';

const TODAY = '2026-12-10';
const clean = fixtureBody('clean-cisco-ios');
const cleanConfig = ((): string => {
  const e = extractSubmission(clean);
  if (!e.ok) throw new Error('the clean fixture does not extract');
  return e.config;
})();

let root = '';
const dir = (): string => join(root, COMMUNITY_DIR);
const EMPTY_INDEX = '{\n  "configs": []\n}\n';

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'sf-accept-'));
  mkdirSync(dir(), { recursive: true });
  writeFileSync(join(dir(), 'index.json'), EMPTY_INDEX);
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

/** Every file under the community folder with its text: what "writes nothing" compares. */
const snapshot = (): Record<string, string> => {
  const out: Record<string, string> = {};
  const walk = (d: string, rel: string): void => {
    for (const name of readdirSync(d).sort()) {
      const full = join(d, name);
      if (statSync(full).isDirectory()) walk(full, `${rel}${name}/`);
      else out[`${rel}${name}`] = readFileSync(full, 'utf8');
    }
  };
  walk(dir(), '');
  return out;
};

/** Runs acceptSubmission, expects an AcceptError, and returns its message. Nothing must have been written. */
const refused = (body: string, issue: number, vendor: string, today = TODAY): string => {
  const before = snapshot();
  let message = '';
  try {
    acceptSubmission(body, issue, vendor, today, root);
  } catch (error) {
    expect(error).toBeInstanceOf(AcceptError);
    message = (error as Error).message;
  }
  expect(message).not.toBe('');
  expect(snapshot()).toEqual(before);
  return message;
};

describe('acceptSubmission', () => {
  test('a clean submission writes <vendor>/<issue>.cfg and its index entry', () => {
    expect(acceptSubmission(clean, 123, 'cisco-ios', TODAY, root)).toEqual({ file: 'cisco-ios/123.cfg' });
    expect(readFileSync(join(dir(), 'cisco-ios', '123.cfg'), 'utf8')).toBe(`${cleanConfig}\n`);
    const index = parseIndex(JSON.parse(readFileSync(join(dir(), 'index.json'), 'utf8')));
    expect(index.configs).toEqual([{ file: 'cisco-ios/123.cfg', issue: 123, vendor: 'cisco-ios', version: '17.9.4', license: 'CC0-1.0', accepted: TODAY }]);
    expect(readFileSync(join(dir(), 'index.json'), 'utf8').endsWith('}\n')).toBe(true);
  });

  test('CRLF becomes LF, and the file ends in exactly one newline', () => {
    const crlf = clean.replace(/\n/g, '\r\n').replace('end\r\n```', 'end\r\n\r\n\r\n```');
    acceptSubmission(crlf, 7, 'cisco-ios', TODAY, root);
    const text = readFileSync(join(dir(), 'cisco-ios', '7.cfg'), 'utf8');
    expect(text.includes('\r')).toBe(false);
    expect(text).toBe(`${cleanConfig}\n`);
  });

  test('the index stays sorted by file', () => {
    acceptSubmission(clean, 20, 'cisco-ios', TODAY, root);
    acceptSubmission(clean, 123, 'cisco-ios', '2026-12-11', root);
    const index = parseIndex(JSON.parse(readFileSync(join(dir(), 'index.json'), 'utf8')));
    expect(index.configs.map((c) => c.file)).toEqual(['cisco-ios/123.cfg', 'cisco-ios/20.cfg']);
  });

  test('a lower-case [x] counts as ticked', () => {
    acceptSubmission(clean.replaceAll('- [X] ', '- [x] '), 9, 'cisco-ios', TODAY, root);
    expect(existsSync(join(dir(), 'cisco-ios', '9.cfg'))).toBe(true);
  });

  test('an unticked or missing confirmation is refused', () => {
    const unticked = clean.replace('- [X] I have the right', '- [ ] I have the right');
    expect(refused(unticked, 1, 'cisco-ios')).toMatch(/confirm/i);
    const oneLine = clean.split('\n').filter((l) => !l.startsWith('- [X] I have the right')).join('\n');
    expect(refused(oneLine, 1, 'cisco-ios')).toMatch(/confirm/i);
    const noSection = clean.slice(0, clean.indexOf('### Confirm'));
    expect(refused(noSection, 1, 'cisco-ios')).toMatch(/confirm/i);
    // ticked boxes written into the notes do not stand in for the form's own section
    const inNotes = unticked.replace('_No response_', ['### Confirm', '', '- [X] a', '- [X] b'].join('\n'));
    expect(refused(inNotes, 1, 'cisco-ios')).toMatch(/confirm/i);
  });

  test('a residual secret is refused, and the message holds no config text', () => {
    const secret = clean.replace(/^enable secret 9 .*$/m, 'enable password Hunter2xyz');
    const message = refused(secret, 2, 'cisco-ios');
    expect(message).toMatch(/sanitiser/);
    expect(message).toContain('secret');
    expect(message).not.toContain('Hunter2xyz');
    const address = clean.replace('192.0.2.142', '5.6.7.8');
    expect(refused(address, 2, 'cisco-ios')).not.toContain('5.6.7.8');
  });

  test('a version answer the sanitiser would change is refused (it goes into index.json)', () => {
    const address = clean.replace('\n17.9.4\n', '\n17.9.4 on 5.6.7.8\n');
    const message = refused(address, 14, 'cisco-ios');
    expect(message).toMatch(/version/);
    expect(message).not.toContain('5.6.7.8');
    const email = clean.replace('\n17.9.4\n', '\n17.9.4 admin@corp.example.org\n');
    expect(refused(email, 14, 'cisco-ios')).not.toContain('admin@');
    // ordinary version strings pass
    for (const version of ['EdgeOS v2.0.9', '15.2(4)M', '22.4R3', 'IOS XE 17.06.05 (Bengaluru)']) {
      const issue = 100 + version.length;
      acceptSubmission(clean.replace('\n17.9.4\n', `\n${version}\n`), issue, 'cisco-ios', TODAY, root);
    }
  });

  test('a stale index.json.tmp from an earlier crash does not block the accept', () => {
    writeFileSync(join(dir(), 'index.json.tmp'), '{ "configs": [');
    expect(acceptSubmission(clean, 15, 'cisco-ios', TODAY, root)).toEqual({ file: 'cisco-ios/15.cfg' });
    expect(existsSync(join(dir(), 'index.json.tmp'))).toBe(false);
    expect(parseIndex(JSON.parse(readFileSync(join(dir(), 'index.json'), 'utf8'))).configs.map((c) => c.issue)).toEqual([15]);
  });

  test('an unknown vendor id is refused', () => {
    for (const vendor of ['cisco-ioz', 'auto', 'Cisco IOS / IOS-XE', '', '../cisco-ios']) {
      expect(refused(clean, 3, vendor)).toMatch(/vendor/i);
    }
  });

  test('an existing file is refused and left as it was', () => {
    mkdirSync(join(dir(), 'cisco-ios'));
    writeFileSync(join(dir(), 'cisco-ios', '4.cfg'), 'earlier\n');
    expect(refused(clean, 4, 'cisco-ios')).toMatch(/exists/);
    expect(readFileSync(join(dir(), 'cisco-ios', '4.cfg'), 'utf8')).toBe('earlier\n');
  });

  test('an issue already in the index is refused under another vendor too', () => {
    acceptSubmission(clean, 5, 'cisco-ios', TODAY, root);
    expect(refused(clean, 5, 'cisco-nxos')).toMatch(/already/);
  });

  test('a body that does not extract is refused', () => {
    for (const name of ['attached', 'not-form', 'empty-config', 'no-body']) {
      expect(refused(fixtureBody(name), 6, 'cisco-ios')).toMatch(/form|config/i);
    }
  });

  test('a bad issue number or date is refused', () => {
    for (const issue of [0, -1, 1.5, Number.NaN]) refused(clean, issue, 'cisco-ios');
    refused(clean, 8, 'cisco-ios', '10/12/2026');
  });

  test('a missing or malformed index is refused', () => {
    rmSync(join(dir(), 'index.json'));
    expect(refused(clean, 10, 'cisco-ios')).toMatch(/index/);
    writeFileSync(join(dir(), 'index.json'), '{ "configs": [{ "file": "x" }] }\n');
    expect(refused(clean, 10, 'cisco-ios')).toMatch(/index/);
  });
});

describe('parseIndex', () => {
  test('accepts the empty index and refuses a malformed entry', () => {
    expect(parseIndex({ configs: [] })).toEqual({ configs: [] });
    const entry = { file: 'vyos/1.cfg', issue: 1, vendor: 'vyos', version: '1.4', license: 'CC0-1.0' as const, accepted: TODAY };
    expect(parseIndex({ configs: [entry] }).configs).toEqual([entry]);
    expect(() => parseIndex({ configs: [{ ...entry, license: 'MIT' }] })).toThrow(AcceptError);
    expect(() => parseIndex({ configs: [{ ...entry, issue: '1' }] })).toThrow(AcceptError);
    expect(() => parseIndex({ configs: [{ ...entry, accepted: 'today' }] })).toThrow(AcceptError);
    expect(() => parseIndex([])).toThrow(AcceptError);
  });
});

describe('the accept command', () => {
  const run = (args: string[], stdin: string): { code: number; out: string } => {
    const proc = Bun.spawnSync(['bun', join(ROOT, 'scripts', 'intake', 'accept.ts'), ...args, '--root', root], { stdin: Buffer.from(stdin), stdout: 'pipe', stderr: 'pipe' });
    return { code: proc.exitCode ?? -1, out: `${proc.stdout.toString()}${proc.stderr.toString()}` };
  };
  const configLines = cleanConfig.split('\n').filter((l) => l.trim().length >= 6);

  test('accepts from standard input and prints the file, never the config', () => {
    const { code, out } = run(['--issue', '11', '--vendor', 'cisco-ios'], clean);
    expect({ code, out: out.trim() }).toEqual({ code: 0, out: `Accepted: ${COMMUNITY_DIR}/cisco-ios/11.cfg, and its entry in index.json.` });
    for (const line of configLines) expect(out).not.toContain(line.trim());
  });

  test('a refusal exits 1 with the reason, never the config', () => {
    const secret = clean.replace(/^enable secret 9 .*$/m, 'enable password Hunter2xyz');
    const { code, out } = run(['--issue', '12', '--vendor', 'cisco-ios'], secret);
    expect(code).toBe(1);
    expect(out).toMatch(/^Not accepted: /);
    expect(out).not.toContain('Hunter2xyz');
    for (const line of configLines) expect(out).not.toContain(line.trim());
    expect(existsSync(join(dir(), 'cisco-ios'))).toBe(false);
  });

  test('bad arguments exit 1', () => {
    expect(run(['--issue', 'x', '--vendor', 'cisco-ios'], clean).code).toBe(1);
    expect(run(['--vendor', 'cisco-ios'], clean).code).toBe(1);
    expect(run(['--issue', '13'], clean).code).toBe(1);
  });
});
