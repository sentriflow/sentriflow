// packages/core/test/secret-type-words.test.ts
//
// Keys written after a type, key-id or marker word (IS-IS `lsp-password text clear <v>`, VRP `key-id 1
// plain <v>`, `rip authentication-mode md5 usual plain <v>`, `key config-key password-encrypt <v>`, IOS XR
// `snmp-server community encrypted <v>`), a number written after a type number (NX-OS `password 3
// <digits> cipher <v>`), and the policy words `strength-check` and `new-format` with a word after them.

import { describe, expect, test } from 'bun:test';
import { secretSpans } from '../src/engine/secrets/spans';
import { type CorePath, D1, K1, K2, coreOutputs, expectHiddenEverywhere, revealsIn } from './helpers/every-path';

const lastLine = (text: string): string => text.split('\n').pop() ?? '';

describe('type, key-id and marker words', () => {
  test('a key after a type, key-id or marker word is masked on every path', () => {
    const cases: Array<[string, string]> = [
      ['cisco-ios', `router isis 1\n lsp-password hmac-md5 clear ${K1}`],
      ['cisco-ios', `router isis 1\n lsp-password text encrypted ${K1}`],
      ['cisco-ios', `router isis 1\n interface Gi0/0/0/0\n  hello-password text clear ${K1}`],
      ['cisco-ios', `key config-key password-encrypt ${K1}`],
      ['cisco-ios', `snmp-server community encrypted ${K1} RO`],
      ['huawei-vrp', `isis 1\n area-authentication-mode hmac-sha256 key-id 1 plain ${K1}`],
      ['huawei-vrp', `isis 1\n domain-authentication-mode hmac-sha256 key-id 7 cipher ${K1}`],
      ['huawei-vrp', `interface GigabitEthernet0/0/1\n isis authentication-mode hmac-sha256 key-id 2 plain ${K1}`],
    ];
    for (const format of ['usual', 'nonstandard', 'rfc2453', 'rfc2082']) {
      for (const storage of ['plain', 'cipher']) cases.push(['huawei-vrp', `rip authentication-mode md5 ${format} ${storage} ${K1}`]);
    }
    for (const [vendor, text] of cases) expectHiddenEverywhere(vendor, text, [K1]);
  });

  test('a keyword after key-id keeps its value, and the keyword stays shown', () => {
    expectHiddenEverywhere('vyos', `set protocols ospf interface eth1 authentication md5 key-id 1 md5-key ${K1}`, [K1], ['md5-key']);
  });

  test('a number after a type number is the value', () => {
    expectHiddenEverywhere('cisco-nxos', 'feature bgp\nrouter bgp 64500\n  neighbor 192.0.2.2\n    password 3 ' + D1 + ' cipher ' + K2, [D1, K2]);
  });

  test('a policy word with a value after it is no value', () => {
    for (const line of ['password strength-check ' + K2, 'ip bgp-community new-format ' + K2]) {
      expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual([K2]);
    }
    // alone at the end of its line, as 0.19.1 reads it
    expect(secretSpans('ip bgp-community new-format')).toEqual([{ start: 17, end: 27, kind: 'community' }]);
  });

  test('a key spelled like a syntax word is still the key', () => {
    const cases: Array<[string, string, string]> = [
      ['cisco-ios', 'router isis 1\n lsp-password text clear clear', 'clear clear'],
      ['huawei-vrp', 'isis 1\n area-authentication-mode hmac-sha256 key-id 1 plain plain', 'plain plain'],
    ];
    for (const [vendor, text, pair] of cases) {
      const outputs = coreOutputs(vendor, text);
      for (const path of ['W', 'L', 'Z0'] as const) expect([path, lastLine(outputs[path]).includes(pair)]).toEqual([path, false]);
    }
    expect(revealsIn(coreOutputs('cisco-ios', 'router isis 1\n lsp-password text clear example-auth-key'), ['example-auth-key'])).toEqual([]);
  });

  test('a key spelled like password-encrypt is a key outside key config-key', () => {
    const word = 'password-encrypt';
    const cases: Array<[string, string]> = [
      ['cisco-ios', `snmp-server user u g v3 auth sha ${word} priv aes 128 ${K2}`],
      ['cisco-ios', `line vty 0 4\n password ${word} ${K2}`],
      ['cisco-ios', `enable secret ${word}`],
      ['cisco-ios', `router isis 1\n lsp-password ${word}`],
      ['cisco-ios', `username admin password 0 ${word}`],
      ['cisco-ios', `key chain k\n key 1\n  key-string ${word}`],
    ];
    for (const [vendor, text] of cases) expectHiddenEverywhere(vendor, text, [word, K2]);
  });

  test('a key spelled like a word this reading passes over is still a key', () => {
    // `encrypted` is left out: a storage word after every keyword, read as 0.19.1 reads it
    for (const word of ['password-encrypt', 'key-id', 'usual', 'nonstandard', 'rfc2453', 'rfc2082', 'text', 'clear']) {
      expectHiddenEverywhere('cisco-ios', `enable secret ${word}`, [word]);
      expectHiddenEverywhere('cisco-ios', `snmp-server user u g v3 auth sha ${word} priv aes 128 ${K2}`, [word, K2]);
    }
  });

  test('a key-id with no number after it is read as 0.19.1 reads it', () => {
    const outputs = coreOutputs('huawei-vrp', `isis 1\n area-authentication-mode hmac-sha256 key-id key-id plain ${K1}`);
    for (const path of ['W', 'Z0', 'Z1'] as const) expect([path, lastLine(outputs[path]).includes('key-id')]).toEqual([path, false]);
  });

  test('a line password that starts with a policy word is all secret', () => {
    // the sanitiser's reading of the policy statement is its own (Z0, Z1)
    for (const key of [K1, K2]) {
      const shown = revealsIn(coreOutputs('cisco-ios', `line vty 0 4\n password strength-check ${key}`), ['strength-check', key]);
      expect(shown.filter((r) => !r.startsWith('Z'))).toEqual([]);
    }
  });

  test('a policy word with more than one plain word after it reads as 0.19.1 reads it', () => {
    // each line's reveals, per path, as 0.19.1 gives them; Z0 and Z1 follow the sanitiser's own policy statements
    const Z = (secret: string): string[] => [`Z0:${secret}`, `Z1:${secret}`];
    const cases: Array<[string, string, string, string[]]> = [
      ['cisco-ios', `ip bgp-community new-format secret ${K1}`, K1, Z(K1)],
      ['cisco-ios', `ip bgp-community new-format auth md5 ${K1}`, K1, Z(K1)],
      ['cisco-nxos', `password strength-check auth md5 ${K1}`, K1, Z(K1)],
      ['cisco-nxos', '  password strength-check 9 trap-community example-aaaaqq1 example-aaaaqq1 strength-check', 'example-aaaaqq1', ['S:example-aaaaqq1', ...Z('example-aaaaqq1')]],
      ['cisco-ios', 'ip bgp-community new-format snmp-community user-name sha', 'user-name', Z('user-name')],
      ['cisco-ios', 'ip bgp-community new-format authentication-key md5-key', 'md5-key', Z('md5-key')],
      ['cisco-ios', 'ip bgp-community new-format encryption-key 8', '8', ['W:8', 'L:8', 'M:8', ...Z('8')]],
      ['cisco-nxos', 'password strength-check manager', 'strength-check manager', Z('strength-check manager')],
    ];
    for (const [vendor, text, secret, shown] of cases) expect([text, revealsIn(coreOutputs(vendor, text), [secret])]).toEqual([text, shown]);
  });

  test('a keyword after the encrypted marker is read as a keyword', () => {
    for (const keyword of ['secret', 'authentication-key']) {
      expectHiddenEverywhere('cisco-ios', `snmp-server community encrypted ${keyword} snmp-community Public`, ['Public']);
    }
  });

  test('a default community after a policy word shows where 0.19.1 shows it', () => {
    const shownIn = (text: string, word: string): Record<string, boolean> =>
      Object.fromEntries(Object.entries(coreOutputs('cisco-ios', text)).map(([path, out]) => [path, out.includes(word)]));
    const masked = { T: false, W: false, S: false, O: false, L: false, M: false, N: false, Z0: true, Z1: true };
    expect(shownIn('ip bgp-community new-format Public', 'Public')).toEqual(masked);
    expect(shownIn('ip bgp-community new-format Private', 'Private')).toEqual(masked);
    expect(shownIn('ip bgp-community new-format public', 'public')).toEqual({ ...masked, W: true, S: true, L: true, M: true });
  });

  test('a default community after a marker shows where 0.19.1 shows it', () => {
    const outputs = coreOutputs('cisco-ios', 'snmp-server community clear public RO');
    const shown = Object.fromEntries(Object.entries(outputs).map(([path, text]) => [path, text.includes('public')])) as Record<CorePath, boolean>;
    expect(shown).toEqual({ T: false, W: false, S: false, O: false, L: false, M: false, N: false, Z0: true, Z1: true });
  });
});
