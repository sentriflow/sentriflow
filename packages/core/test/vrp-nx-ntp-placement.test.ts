import { expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
import { coreOutputs, expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const nx = 'cisco-nxos';
const acl = 'ip access-list TIME';
const marker = 'example-q92rm';
const key = 'ntp authentication-key 42 md5 ' + marker;
const trust = 'ntp trusted-key 42';

test('numeric NTP values are credentials even next to a storage type', () => {
  for (const value of ['0', '6', '7']) {
    for (const suffix of ['', ' 0', ' 7']) {
      const text = [acl, 'ntp authentication-key 42 md5 ' + value + suffix, trust].join('\n');
      for (const output of Object.values(coreOutputs(nx, text))) expect(output).not.toContain('md5 ' + value);
    }
  }
});

test.each(['encrypted', 'password', 'cipher', 'Secret', 'sha1', 'key'])('masks a keyword-shaped NTP value %s', value => {
  for (const suffix of ['', ' 0', ' 7']) {
    const text = [acl, 'ntp authentication-key 42 md5 ' + value + suffix, trust].join('\n');
    expectHiddenEverywhere(nx, text, [value === 'key' ? 'md5 key' : value]);
  }
});

test.each(['\n', '\r\n'])('NX-OS validates every NTP peer and setting after an ACL (%j)', (eol) => {
  const commands = [
    'ntp access-group match-all', 'ntp authenticate', key, 'ntp authentication-key 65535 md5 example-p9q2m 7',
    trust, 'ntp commit', 'ntp distribute', 'ntp peer 192.0.2.1', 'ntp server 192.0.2.2 prefer',
    'ntp server 192.0.2.3 use-vrf management key 42 minpoll 4 maxpoll 17', 'ntp source-interface mgmt0',
  ];
  const text = [acl, ...commands].join(eol);
  const doc = parsedDocument(nx, text);
  expect(doc.topLevel().map((node) => node.id)).toEqual([acl, ...commands]);
  expect(doc.byFirstWord('ntp').every((node) => doc.uncertainTopLevel(node))).toBe(true);
  expectHiddenEverywhere(nx, text, [marker, 'example-p9q2m']);
  const index = SecretIndex.of(doc);
  expect(index.maskedLine(3)).toBe('ntp authentication-key 42 md5 ****');
  expect(index.maskedLine(4)).toBe('ntp authentication-key 65535 md5 **** 7');
  expect(index.maskedId(doc.byFirstWord('ntp')[3]!)).toBe('ntp authentication-key 65535 md5 ****');
  expect(doc.byFirstWord('ntp').every((node) => doc.hasGlobalBoundary(node))).toBe(true);
});

test.each(['', ' 0', ' 7'])('limits NTP key length with suffix %s', suffix => {
  for (const length of [32, 33]) {
    const value = 'Example9' + 'x'.repeat(length - 8);
    const text = [acl, 'ntp authenticate', 'ntp authentication-key 42 md5 ' + value + suffix, trust].join('\n');
    const doc = parsedDocument(nx, text);
    expect(doc.byFirstWord('ntp').map(n => doc.hasGlobalBoundary(n))).toEqual([true, length === 32, length === 32]);
    expectHiddenEverywhere(nx, text, [value]);
  }
});

test.each([
  'ntp authentication-key 0 md5 value', 'ntp authentication-key 65536 md5 value',
  'ntp authentication-key 1 md5', key + ' 8', key + ' 7 extra', 'ntp trusted-key 0',
  'ntp server 192.0.2.256', 'ntp server 192.0.2.1 key 65536', 'ntp server 192.0.2.1 key',
  'ntp server 192.0.2.1 minpoll 10 maxpoll 9', 'ntp server 192.0.2.1 maxpoll 18',
  'ntp peer 192.0.2.1 extra', 'ntp broadcast', 'ntp source-interface',
])('stops at incomplete or ambiguous input %s', (invalid) => {
  const doc = parsedDocument(nx, [acl, 'ntp authenticate', invalid, trust].join('\n'));
  expect(doc.byFirstWord('ntp').map((node) => doc.hasGlobalBoundary(node))).toEqual([true, false, false]);
});

test('a missing ACL or intervening command breaks evidence without exposing the retained key', () => {
  const text = [acl, 'ntp authenticate', key, trust].join('\n');
  const doc = parsedDocument(nx, text);
  for (const remove of [0, 1]) {
    const roots = structuredClone(doc.roots).filter((node) => node.type === 'virtual_root' || node.loc.startLine !== remove);
    for (const root of roots) root.children = root.children.filter((node) => node.loc.startLine !== remove);
    const copy = ConfigDocument.from({ roots, vendor: doc.vendor, text });
    const retained = copy.byFirstWord('ntp').find((node) => node.id === key)!;
    expect(copy.hasGlobalBoundary(retained)).toBe(false);
    expect(SecretIndex.of(copy).maskedId(retained)).not.toContain(marker);
    expect(SecretIndex.of(copy).maskedLine(2)).not.toContain(marker);
  }
});
