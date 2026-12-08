// packages/core/test/secret-keyword-values.test.ts
//
// Values spelled like a keyword (`example-auth-key`, `Sx...-Secret`) and algorithms spelled as the lists do
// not name them (`sha-384`, `sha2-224`, `3des168`): the value is masked on every masking path of a line, in
// node ids and in messages, and the words around it that were masked before stay masked.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, RuleEngine, SchemaAwareParser, SecretIndex, getVendor, sanitizeConfig } from '../src';
import type { ConfigNode, IRule, RuleResult } from '../src';
import { SECRET_MASK, maskSecretText, maskSecretWords, secretValueOffset } from '../src/engine/secrets/project';
import { secretSpans } from '../src/engine/secrets/spans';
import { AUTH_ALGORITHMS } from '../src/engine/secrets/keywords';
import { SecretLines } from '../src/engine/secrets/secretIndex';

const M = SECRET_MASK;
const S1 = 'SxQ7m2Lk9Pw';
const S2 = 'SxR4t8Vb1Nc';
/** Values in one case, which read as option words where nothing says they are values. */
const L1 = 'sxk3j8h2g5d';
const L2 = 'sxp6w1q7z4r';

const docOf = (vendor: string, text: string): ConfigDocument => {
  const parser = new SchemaAwareParser({ vendor: getVendor(vendor) });
  return ConfigDocument.from({ roots: parser.parse(text), text, vendor: getVendor(vendor), inputFormat: parser.getInputFormat() });
};

/** A rule that reports every node with its id, its words and its last word in the message. */
const ECHO: IRule = {
  id: 'ECHO-WORDS',
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node: ConfigNode) => ({
    passed: false,
    message: `${node.id} [${node.params.join('|')}] ${node.params[node.params.length - 1] ?? ''}`,
    ruleId: 'ECHO-WORDS',
    nodeId: node.id,
    level: 'warning',
    loc: node.loc,
  }),
};

const spansMasked = (line: string): string => {
  let out = line;
  for (const span of [...secretSpans(line)].reverse()) out = `${out.slice(0, span.start)}${M}${out.slice(span.end)}`;
  return out;
};

/** Every output of a configuration that may show a secret: the line projections, node ids, messages, the index and the sanitiser. */
const outputs = (vendor: string, text: string): Record<string, string> => {
  const doc = docOf(vendor, text);
  const index = SecretIndex.of(doc);
  const lines = text.split('\n');
  const out: Record<string, string> = { T: '', W: '', S: '', O: '', index: '' };
  lines.forEach((line, at) => {
    const context = index.lineContext(at);
    const offset = secretValueOffset(line, context);
    out.T += `${maskSecretText(line, context)}\n`;
    out.W += `${maskSecretWords(line, context)}\n`;
    out.S += `${spansMasked(line)}\n`;
    out.O += `${offset < 0 ? line : line.slice(0, offset) + M}\n`;
    out.index += `${index.maskedLine(at)}\n`;
  });
  const results: RuleResult[] = new RuleEngine().run(doc, [ECHO]);
  out.messages = results.map((r) => r.message).join('\n');
  out.ids = results.map((r) => r.nodeId).join('\n');
  out.sanitised = sanitizeConfig(text, { vendorId: vendor }).text;
  out.kept = sanitizeConfig(text, { vendorId: vendor, keepText: true }).text;
  return out;
};

/** The outputs that show one of `secrets` (any case: a value in one case reads as an option word). */
const showing = (vendor: string, text: string, secrets: readonly string[]): string[] =>
  Object.entries(outputs(vendor, text))
    .filter(([, out]) => secrets.some((s) => out.toLowerCase().includes(s.toLowerCase())))
    .map(([path]) => path);

describe('a value spelled like a keyword', () => {
  const reported = [
    'snmp-server user u1 g1 v3 auth md5 example-auth-key priv example-priv-key',
    'snmp-server user u1 g1 v3 auth md5 example-auth-key priv des example-priv-key',
    'snmp-server user u1 g1 v3 auth md5 example-auth-key priv aes 128 example-priv-key',
  ];

  test('an SNMPv3 key after `auth md5` is masked from where it starts, and the privacy key after it', () => {
    for (const line of reported) {
      expect(maskSecretText(line)).toBe(`snmp-server user u1 g1 v3 auth md5 ${M}`);
      expect(secretValueOffset(line)).toBe(line.indexOf('example-auth-key'));
      // the word read as the value before (`priv`) stays a span
      expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual(['example-auth-key', 'priv', 'example-priv-key']);
      expect(maskSecretWords(line)).not.toContain('example-');
    }
    expect(maskSecretWords(reported[2] ?? '')).toBe(`snmp-server user u1 g1 v3 auth md5 ${M} priv aes 128 ${M}`);
    const text = `hostname r1\n${reported.join('\n')}\n`;
    expect(showing('cisco-ios', text, ['example-auth-key', 'example-priv-key'])).toEqual([]);
  });

  test('every algorithm word, and the forms of other platforms', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      // every listed spelling, and some the lists do not name
      ...[...AUTH_ALGORITHMS, 'sha-224', 'sha-384', 'sha2-224'].map(
        (alg) => ['cisco-ios', `snmp-server user u1 g1 v3 auth ${alg} ${S1}-auth-key priv aes 256 ${S2}-priv-key access 99`] as const
      ),
      ...[...AUTH_ALGORITHMS].map((alg) => ['aruba-aosswitch', `snmpv3 user u1 auth ${alg} ${S1}-Secret priv aes ${S2}-Secret`] as const),
      ['cisco-ios', `snmp-server user u1 g1 v3 auth md5 clear ${S1}-auth-key priv des56 clear ${S2}-priv-key`],
      ['cisco-ios', `snmp-server user u1 g1 v3 encrypted auth md5 ${S1}-Secret priv encrypted des ${S2}-Secret`],
      ['cisco-nxos', `snmp-server user u1 network-admin auth md5 ${S1}-auth-key priv ${S2}-priv-key localizedkey`],
      ['cisco-nxos', `snmp-server user u1 network-admin auth sha ${S1}-password priv aes-128 ${S2}-password`],
      ['arista-eos', `snmp-server user u1 g1 v3 auth sha512 ${S1}-auth-key priv aes256 ${S2}-priv-key`],
      ['extreme-exos', `configure snmpv3 add user u1 authentication md5 ${S1}-auth-key privacy ${S2}-priv-key`],
      ['extreme-exos', `configure snmpv3 add user u1 authentication sha ${S1}-auth-key privacy aes 128 ${S2}-priv-key volatile`],
      ['extreme-voss', `snmp-server user u1 md5 ${S1}-auth-key des ${S2}-priv-key`],
      ['huawei-vrp', `snmp-agent usm-user v3 u1 authentication-mode md5 ${S1}-auth-key privacy-mode des56 ${S2}-priv-key`],
      ['huawei-vrp', `snmp-agent usm-user v3 u1 authentication-mode sha cipher ${S1}-auth-key privacy-mode aes128 cipher ${S2}-priv-key`],
      ['aruba-aosswitch', `snmpv3 user u1 auth md5 ${S1}-auth-key priv des ${S2}-priv-key`],
      ['aruba-aoscx', `snmpv3 user u1 auth sha auth-pass plaintext ${S1}-auth-key priv aes priv-pass plaintext ${S2}-priv-key`],
      ['nokia-sros', `configure system security user "u1" snmp authentication hash md5 ${S1}-auth-key privacy des-key ${S2}-priv-key`],
      ['cumulus-linux', `nv set service snmp-server username u1 auth-md5 ${S1}-auth-key encrypt-des ${S2}-priv-key`],
      ['paloalto-panos', `set deviceconfig system snmp-setting access-setting version v3 users u1 authpwd ${S1}-auth-key privpwd ${S2}-priv-key`],
      ['juniper-junos', `set snmp v3 usm local-engine user u1 authentication-md5 authentication-password ${S1}-auth-key`],
      ['mikrotik-routeros', `/snmp community add name=c1 authentication-password=${S1}-auth-key encryption-password=${S2}-priv-key`],
    ];
    for (const [vendor, line] of cases) expect({ line, showing: showing(vendor, `${line}\n`, [S1, S2]) }).toEqual({ line, showing: [] });
  });

  test('where `md5` and other keywords stand before a key, and in other statements', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['cisco-ios', `ntp authentication-key 1 md5 ${S1}-md5-key 7`],
      ['cisco-ios', `interface Gi1\n ip ospf message-digest-key 1 md5 ${S1}-md5-key`],
      ['cisco-ios', `router bgp 65000\n neighbor 192.0.2.1 password ${S1}-Secret`],
      ['cisco-ios', `key chain K1\n key 1\n  key-string ${S1}-Secret`],
      ['cisco-ios', `crypto isakmp key ${S1}-secret address 192.0.2.1`],
      ['cisco-ios', `interface Gi1\n isis password ${S1}-password level-1`],
      ['cisco-ios', `router isis\n domain-password ${S1}-password authenticate snp validate`],
      ['cisco-ios', `username admin privilege 15 password 0 ${S1}-Secret`],
      ['cisco-nxos', `username admin password 0 ${S1}-Secret role network-admin`],
      ['cisco-nxos', `radius-server host 192.0.2.1 key 0 ${S1}-secret authentication accounting`],
      ['cisco-nxos', `tacacs-server host 192.0.2.1 key 0 ${S1}-secret port 49`],
      ['aruba-aoscx', `radius-server host 192.0.2.1 key plaintext ${S1}-secret vrf mgmt`],
      ['juniper-junos', `set protocols isis level 2 authentication-key ${S1}-secret authentication-type md5`],
      ['juniper-junos', `protocols {\n    bgp {\n        group G {\n            authentication-key "${S1}-auth-key"; ## SECRET-DATA\n        }\n    }\n}`],
      ['nokia-sros', `configure router ospf area 0 interface "i" authentication-key ${S1}-auth-key hash2`],
      ['huawei-vrp', `aaa\n local-user admin password irreversible-cipher ${S1}-Secret`],
      ['huawei-vrp', `snmp-agent community read ${S1}-secret acl 2000`],
      ['vyos', `set interfaces ethernet eth0 vif 2 pppoe 0 password ${S1}-secret`],
    ];
    for (const [vendor, text] of cases) expect({ text, showing: showing(vendor, `${text}\n`, [S1]) }).toEqual({ text, showing: [] });
  });

  test('a keyword that stands there as syntax is passed over as before', () => {
    expect(maskSecretText('password encryption-key Zeta-Key-4471', { nested: true })).toBe(`password encryption-key ${M}`);
    expect(maskSecretText(`snmp user "u1" snmp authentication hash md5 ${S1} privacy des-key ${S2}`)).toBe(`snmp user "u1" snmp authentication hash md5 ${M}`);
    expect(maskSecretWords(`snmp user "u1" snmp authentication hash md5 ${S1} privacy aes-128-cfb-key ${S2}`)).toBe(
      `snmp user "u1" snmp authentication hash md5 ${M} privacy aes-128-cfb-key ${M}`
    );
    expect(maskSecretText(`snmpv3 user u1 auth sha auth-pass plaintext ${S1} priv aes priv-pass plaintext ${S2}`)).toBe(`snmpv3 user u1 auth sha auth-pass plaintext ${M}`);
    expect(maskSecretText(`standby 1 authentication md5 key-string 7 ${S1}`)).toBe(`standby 1 authentication md5 key-string 7 ${M}`);
  });

  test('a word that only looks like a keyword is a secret piece where a value starts, not elsewhere', () => {
    // the value's own piece is masked wherever a message prints it
    const doc = docOf('cisco-ios', `key chain K1\n key 1\n  key-string Example-Eigrp-Secret\n`);
    const messages = new RuleEngine().run(doc, [ECHO]).map((r) => r.message);
    expect(messages.join('\n')).not.toContain('Example-Eigrp-Secret');
    // a listed keyword after a value stays a word of the line (`priv`), and an option after a value stays shown
    expect(maskSecretWords(`snmp-server user u1 g1 v3 auth sha ${S1} priv aes 128 ${S2} access authentication-key`)).toBe(
      `snmp-server user u1 g1 v3 auth sha ${M} priv aes 128 ${M} access authentication-key`
    );
  });

  test('a statement whose words read a short line password still hides more than the line words', () => {
    // a set line whose last statement reads its value as a line password: a value too short to be a piece
    const text = 'set interfaces ethernet eth0 vif 2 pppoe 0 password ab\n';
    const doc = docOf('vyos', text);
    const index = SecretIndex.of(doc);
    const words = maskSecretWords(text.trimEnd(), index.lineContext(0));
    expect(words).toContain('password ab');
    expect(index.maskedLine(0)).not.toBe(words);
    expect(index.maskedLine(0)).not.toContain(' ab');
    expect(SecretLines.of(doc).nodesOn(0).length).toBeGreaterThan(0);
  });
});

describe('an algorithm spelled as the lists do not name it', () => {
  test('the key after it is found, in either case', () => {
    const cases: ReadonlyArray<readonly [string, string, readonly string[]]> = [
      ['cisco-nxos', `snmp-server user u1 network-admin auth sha-384 ${S1} priv aes-128 ${S2}`, [S1, S2]],
      ['cisco-nxos', `snmp-server user u1 network-admin auth sha-224 ${L1} priv ${L2} localizedkey`, [L1, L2]],
      ['aruba-aosswitch', `snmpv3 user u1 auth sha-224 ${L1} priv aes ${L2}`, [L1, L2]],
      ['huawei-vrp', `snmp-agent usm-user v3 u1 authentication-mode sha2-224 ${L1} privacy-mode 3des168 ${L2}`, [L1, L2]],
      ['huawei-vrp', `snmp-agent usm-user v3 u1 authentication-mode sha2-224 cipher ${L1}`, [L1]],
      ['huawei-vrp', `snmp-agent usm-user v3 u1 authentication-mode sha2-224 ${S1}-auth-key privacy-mode 3des168 ${L2}`, [S1, L2]],
      ['extreme-voss', `snmp-server user u1 sha256 ${S1} aes256 ${S2}`, [S1, S2]],
    ];
    for (const [vendor, line, secrets] of cases) expect({ line, showing: showing(vendor, `${line}\n`, secrets) }).toEqual({ line, showing: [] });
  });

  test('a key after a `clear` or `hex` marker, after any keyword', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['cisco-ios', `ntp authentication-key 1 md5 clear ${L1}`],
      ['cisco-ios', `key chain K1\n key 1\n  key-string clear ${L1}`],
      ['extreme-exos', `configure snmpv3 add user u1 authentication md5 hex ${L1} privacy hex ${L1}`],
    ];
    for (const [vendor, text] of cases) expect({ text, showing: showing(vendor, `${text}\n`, [L1]) }).toEqual({ text, showing: [] });
  });

  test('the algorithm word read as the value before stays masked', () => {
    const line = `snmp-agent usm-user v3 u1 authentication-mode sha2-224 ${L1}`;
    expect(maskSecretText(line)).toBe(`snmp-agent usm-user v3 u1 authentication-mode ${M}`);
    expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual(['sha2-224', L1]);
    // a mode word with only a listed algorithm still has no value
    expect(maskSecretText('snmp-agent usm-user v3 u1 authentication-mode sha')).toBe('snmp-agent usm-user v3 u1 authentication-mode sha');
  });

  test('a key after a key number that was read as the value (EXOS `authentication encrypted md5 <id> <v>`)', () => {
    for (const key of [L1, S1, `${S1}-auth-key`]) {
      const line = `configure ospf vlan v1 authentication encrypted md5 1 ${key}`;
      expect({ key, showing: showing('extreme-exos', `${line}\n`, [key]) }).toEqual({ key, showing: [] });
      expect(maskSecretText(line)).toBe(`configure ospf vlan v1 authentication encrypted md5 ${M}`);
      // the key number read as the value before stays a value
      expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual(['1', key]);
    }
    // a number after an algorithm with more words behind it is a key, as before
    expect(maskSecretWords(`ntp authentication-key 1 md5 ${L1} 7`)).toBe(`ntp authentication-key 1 md5 ${M} 7`);
  });
});

describe('Net-SNMP `createUser`', () => {
  test('the authentication and privacy keys after each algorithm Net-SNMP accepts', () => {
    const algorithms: ReadonlyArray<readonly [string, string]> = [
      ['MD5', 'DES'],
      ['SHA', 'AES'],
      ['SHA-224', 'AES-128'],
      ['SHA-256', 'AES-192'],
      ['SHA-384', 'AES-256'],
      ['SHA-512', 'AES'],
    ];
    for (const [auth, priv] of algorithms) {
      for (const [k, p] of [[S1, S2], [L1, L2], [`${S1}-auth-key`, `${S2}-priv-key`]] as const) {
        for (const line of [`createUser u1 ${auth} ${k} ${priv} ${p}`, `createUser -e 0x8000000001020304 u1 ${auth} ${k} ${priv} ${p}`, `createuser u1 ${auth} ${k}`]) {
          expect({ line, showing: showing('cumulus-linux', `${line}\n`, [k, p]) }).toEqual({ line, showing: [] });
        }
      }
    }
    expect(maskSecretText(`createUser u1 SHA-256 ${S1} AES ${S2}`)).toBe(`createUser u1 SHA-256 ${M}`);
    expect(maskSecretWords(`createUser u1 SHA-256 ${S1} AES ${S2}`)).toBe(`createUser u1 SHA-256 ${M} AES ${M}`);
    // a quoted passphrase is one value
    expect(maskSecretWords(`createUser u1 SHA "${S1} two" AES "${S2} two"`)).toBe(`createUser u1 SHA "${M} ${M}" AES "${M} ${M}"`);
    // a localized or master key after `-l` or `-m`, also too short to be a blob
    for (const flag of ['-l', '-m']) {
      const line = `createUser u1 SHA ${flag} 0xabcd1234 AES ${flag} 0x1234abcd`;
      expect(maskSecretText(line)).toBe(`createUser u1 SHA ${flag} ${M}`);
      expect({ line, showing: showing('cumulus-linux', `${line}\n`, ['abcd1234', '1234abcd']) }).toEqual({ line, showing: [] });
    }
  });

  test('a user named like an algorithm is a name, and the user statements hold no secret', () => {
    expect(maskSecretText(`createUser sha SHA ${S1} AES ${S2}`)).toBe(`createUser sha SHA ${M}`);
    expect(maskSecretText('rouser u1 priv')).toBe('rouser u1 priv');
    expect(maskSecretText('createUser u1')).toBe('createUser u1');
  });
});
