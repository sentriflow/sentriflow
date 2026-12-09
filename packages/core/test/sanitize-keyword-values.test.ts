// packages/core/test/sanitize-keyword-values.test.ts
//
// The config sanitiser replaces a value spelled like a keyword, and a key after an algorithm spelled as the
// lists do not name it, in both modes; a keyword that stands there as syntax stays.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src';

/** The sanitised text in both modes, which agree on every statement here. */
const both = (vendorId: string, text: string): string[] => [false, true].map((keepText) => sanitizeConfig(text, { vendorId, keepText }).text);

describe('sanitizeConfig: values spelled like a keyword', () => {
  test('SNMPv3 users with `auth md5 <key>` spelled like a keyword', () => {
    const input = [
      'hostname r1',
      'snmp-server user u1 g1 v3 auth md5 example-auth-key priv example-priv-key',
      'snmp-server user u1 g1 v3 auth md5 example-auth-key priv des example-priv-key',
      'snmp-server user u1 g1 v3 auth md5 example-auth-key priv aes 128 example-priv-key',
      '',
    ].join('\n');
    // the word read as the value before (`priv`) is still replaced
    const expected = [
      'hostname sfhost-1',
      'snmp-server user u1 g1 v3 auth md5 sfsecret-1 sfsecret-2 sfsecret-3',
      'snmp-server user u1 g1 v3 auth md5 sfsecret-1 sfsecret-2 des sfsecret-3',
      'snmp-server user u1 g1 v3 auth md5 sfsecret-1 sfsecret-2 aes 128 sfsecret-3',
      '',
    ].join('\n');
    expect(both('cisco-ios', input)).toEqual([expected, expected]);
    const r = sanitizeConfig(input, { vendorId: 'cisco-ios' });
    expect(r.text).not.toContain('example-');
    // a second run changes nothing
    expect(sanitizeConfig(r.text, { vendorId: 'cisco-ios' }).text).toBe(r.text);
  });

  test('other statements and platforms', () => {
    expect(both('cisco-nxos', 'username admin password 0 Example-Secret role network-admin\n')).toEqual(
      Array(2).fill('username admin password 0 sfsecret-1 sfsecret-2 network-admin\n')
    );
    expect(
      both('juniper-junos', 'protocols {\n    bgp {\n        group G {\n            authentication-key "example-auth-key"; ## SECRET-DATA\n        }\n    }\n}\n')
    ).toEqual(Array(2).fill('protocols {\n    bgp {\n        group G {\n            authentication-key "sfsecret-1"; ## SECRET-DATA\n        }\n    }\n}\n'));
    for (const [vendorId, text] of [
      ['cisco-nxos', 'radius-server host 192.0.2.1 key 0 Example-Secret authentication accounting\n'],
      ['aruba-aoscx', 'radius-server host 192.0.2.1 key plaintext example-secret vrf mgmt\n'],
      ['huawei-vrp', 'snmp-agent usm-user v3 u1 authentication-mode sha cipher example-auth-key privacy-mode aes128 cipher example-priv-key\n'],
      ['extreme-exos', 'configure snmpv3 add user u1 authentication md5 example-auth-key privacy example-priv-key\n'],
      ['nokia-sros', 'configure router ospf area 0 interface "i" authentication-key example-auth-key hash2\n'],
    ] as const) {
      for (const out of both(vendorId, text)) expect({ text, shows: /example-/i.test(out) }).toEqual({ text, shows: false });
    }
  });

  test('a keyword that stands where a value starts as syntax stays', () => {
    expect(both('arista-eos', 'management security\n   password encryption-key Example-Key-1\n')).toEqual(
      Array(2).fill('management security\n   password encryption-key sfsecret-1\n')
    );
  });
});

describe('sanitizeConfig: algorithms spelled as the lists do not name them', () => {
  test('the key after the algorithm is replaced', () => {
    expect(both('cisco-nxos', 'snmp-server user u1 network-admin auth sha-384 SxQ7m2Lk9Pw priv aes-128 SxR4t8Vb1Nc localizedkey\n')).toEqual(
      Array(2).fill('snmp-server user u1 network-admin auth sha-384 sfsecret-1 priv aes-128 sfsecret-2 localizedkey\n')
    );
    // a value in one case after the algorithm the value was read as: both are replaced
    expect(both('huawei-vrp', 'snmp-agent usm-user v3 u1 authentication-mode sha2-224 sxk3j8h2g5d privacy-mode 3des168 sxp6w1q7z4r\n')).toEqual(
      Array(2).fill('snmp-agent usm-user v3 sfuser-1 authentication-mode sfsecret-1 sfsecret-2 privacy-mode sfsecret-3 sfsecret-4\n')
    );
    expect(both('cisco-ios', 'ntp authentication-key 1 md5 clear sxk3j8h2g5d\n')).toEqual(Array(2).fill('ntp authentication-key 1 md5 sfsecret-1 sfsecret-2\n'));
  });

  test('a key after the key number that was read as the value; the number stays replaced', () => {
    expect(both('extreme-exos', 'configure ospf vlan v1 authentication encrypted md5 1 sxk3j8h2g5d\n')).toEqual(
      Array(2).fill('configure ospf vlan v1 authentication encrypted md5 sfsecret-1 sfsecret-2\n')
    );
  });

  test('Net-SNMP `createUser`: the keys after its algorithms', () => {
    const input = 'createUser u1 SHA-512 SxQ7m2Lk9Pw AES-256 sxp6w1q7z4r\ncreateUser u2 MD5 Example-Key-1 DES Example-Key-2\nrouser u1 priv\n';
    for (const out of both('cumulus-linux', input)) {
      expect(out).toContain('SHA-512 sfsecret-');
      for (const value of ['SxQ7m2Lk9Pw', 'sxp6w1q7z4r', 'Example-Key-1', 'Example-Key-2']) expect({ value, shown: out.includes(value) }).toEqual({ value, shown: false });
    }
  });
});
