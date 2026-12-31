// packages/core/test/secret-index.test.ts
//
// The secret index of a document: one walk of the tree gives each statement's and each line's secret
// context, and the engine masks every result through it. Masking is security behaviour: a secret must not
// show in a result's message or node id, and a default community name stays shown where it is no secret.

import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'fs';
import { join, relative } from 'path';
import { ConfigDocument, RuleEngine, SchemaAwareParser, SecretIndex, getVendor, lexLine, secretsOf } from '../src';
import type { ConfigNode, Context, IRule, RuleResult, SecretSpan } from '../src';
import { countBuiltinWork, countingTree, expectLinearWork } from './helpers/work-counter';

const SRC = join(import.meta.dir, '..', 'src');

/** A parsed document with its text, vendor and input format, its first line numbered `startLine`. */
const parse = (vendor: string, text: string, startLine?: number): ConfigDocument => {
  const parser = new SchemaAwareParser({ vendor: getVendor(vendor), ...(startLine === undefined ? {} : { startLine }) });
  const roots = parser.parse(text);
  return ConfigDocument.from({ roots, text, vendor: getVendor(vendor), inputFormat: parser.getInputFormat(), ...(startLine === undefined ? {} : { startLine }) });
};

/** A rule that runs on every node and reports what `say` prints about it (nothing for null). */
const echo = (id: string, say: (node: ConfigNode, context: Context) => string | null): IRule => ({
  id,
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node, context) => {
    const message = say(node, context);
    return message === null ? [] : { passed: false, message, ruleId: id, nodeId: node.id, level: 'warning', loc: node.loc };
  },
});

/** Echo rules: a node's id and words, its last word, its children's ids. */
const ECHOES: readonly IRule[] = [
  echo('ECHO-ID', (node) => `${node.id} [${node.params.join('|')}]`),
  echo('ECHO-LAST', (node) => node.params[node.params.length - 1] ?? null),
  echo('ECHO-CHILDREN', (node) => (node.children.length > 0 ? node.children.map((c) => c.id).join('; ') : null)),
];

/** A rule that quotes the source line a node starts on, its markup removed. */
const ECHO_SOURCE = echo('ECHO-SOURCE', (node, context) => {
  const doc = context.doc;
  if (!doc || node.type === 'virtual_root') return null;
  const line = doc.lines()[node.loc.startLine - doc.startLine];
  return line === undefined ? null : `line: ${line.replace(/<[^>]*>/g, ' ')}`;
});

const run = (doc: ConfigDocument | ConfigNode[], rules: readonly IRule[] = ECHOES): RuleResult[] => new RuleEngine().run(doc, [...rules]);

test('inline banner wording stays out of finding identifiers while multiline headers keep their delimiter', () => {
  for (const vendor of ['cisco-ios', 'cisco-nxos']) {
    const doc = parse(vendor, 'banner motd #Sensitive wording#\nbanner motd ^C\nSensitive wording\n^C\n');
    const results = run(doc, [echo('HEADER', node => node.id.startsWith('banner') ? 'Banner present' : null)]);
    expect(results.map(({ nodeId }) => nodeId)).toEqual(['banner motd ****', 'banner motd ^C']);
    expect(results.map(result => result.loc?.startLine)).toEqual([0, 1]);
  }
});

test('masks trailing content after an empty parsed banner and RouterOS note assignments in either order', () => {
  const labels = (vendor: string, source: string) => run(parse(vendor, source), [
    echo('LOCATION', node => node.type === 'virtual_root' ? null : 'Location'),
  ]).map(result => result.nodeId);
  expect(labels('cisco-nxos', 'banner motd ##Private wording#')).toEqual(['banner motd ****']);
  expect(labels('cisco-nxos', 'no banner motd #Private wording#')).toEqual(['no banner motd ****']);
  expect(labels('cisco-ios', 'default banner login #Private wording#')).toEqual(['default banner login ****']);
  expect(labels('cisco-ios', 'no banner login')).toEqual(['no banner login']);
  for (const prefix of ['/system note set', '/system/note/set', '/system note\nset']) {
    for (const args of ['note="Private wording" show-at-login=yes', 'show-at-login=no note="Private wording"']) {
      const ids = labels('mikrotik-routeros', prefix + ' ' + args);
      expect(ids.at(-1)).toBe(prefix.split('\n').at(-1)! + ' note=****');
    }
  }
  expect(labels('mikrotik-routeros', '/system note set show-at-login=yes')).toEqual(['/system note set show-at-login=yes']);
  expect(labels('mikrotik-routeros', '/system identity set name=branch')).toEqual(['/system identity set name=branch']);
});

/** The results whose message, node id or remediation holds `value`, as `<rule id> <start line>`. */
const showing = (results: readonly RuleResult[], value: string): string[] =>
  results
    .filter((r) => r.message.includes(value) || r.nodeId.includes(value) || (r.remediation ?? '').includes(value))
    .map((r) => `${r.ruleId} ${r.loc?.startLine ?? '-'}`);

/** A node built by hand, as a rule pack's test builds it. */
const node = (id: string, line: number, type: 'section' | 'command' = 'command', children: ConfigNode[] = []): ConfigNode => ({
  id,
  type,
  rawText: id,
  params: lexLine(id).words.map((w) => w.text),
  words: lexLine(id).words,
  children,
  source: 'base',
  loc: { startLine: line, endLine: line },
  indent: 0,
});

const filesUnder = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? filesUnder(path) : path.endsWith('.ts') ? [path] : [];
  });

describe('the secret index of a document', () => {
  test('the index is computed once per document', () => {
    const text = ['hostname r1', 'username admin password 0 Sx4Kd9Lq2Wz', 'line vty 0 4', ' password Sx7Hq2Lm9Pw', ' login', 'snmp-server community Sx3Bn8Vc1Xy RO', 'interface Gi1', ' description uplink', ' ip ospf authentication-key 7 Zq'].join('\n');
    const doc = parse('cisco-ios', `${text}\n`);
    const results = run(doc);
    expect(results.length).toBeGreaterThan(15);
    expect(new Set(results.map((r) => r.loc?.startLine)).size).toBeGreaterThan(8);
    run(doc);
    expect(doc.computedFacts().get('core/secrets')).toBe(1);
    expect(SecretIndex.of(doc)).toBe(SecretIndex.of(doc));
    expect(secretsOf({ doc } as unknown as Context)).toBe(SecretIndex.of(doc));
    expect(secretsOf({ getAst: () => doc.roots } as unknown as Context)).toBe(SecretIndex.of(doc));
    expect(secretsOf(undefined)).toBeUndefined();
  });

  test('the engine masks through the index', () => {
    const read = (path: string): string => readFileSync(join(SRC, path), 'utf8');
    for (const path of ['engine/Runner.ts', 'engine/RuleExecutor.ts', 'engine/secrets/results.ts', 'index.ts']) expect({ path, masker: read(path).includes('ResultMasker') }).toEqual({ path, masker: false });
    expect(read('engine/Runner.ts')).toContain('SecretIndex.of(doc)');
    // the walk of the secret scopes runs in the index only (its module keeps the sanitiser's views of it)
    const callers = filesUnder(SRC)
      .filter((path) => readFileSync(path, 'utf8').includes('walkSecretScopes('))
      .map((path) => relative(SRC, path).replaceAll('\\', '/'))
      .filter((path) => path !== 'engine/secrets/contexts.ts');
    expect(callers).toEqual(['engine/secrets/secretIndex.ts']);
  });

  test('a line and a statement: context, spans, masked line and secret words', () => {
    const text = 'snmp {\n    community Sx3Bn8Vc1Xy {\n        authorization read-only;\n    }\n}\nsystem {\n    login {\n        user u {\n            authentication {\n                encrypted-password "$6$abcdefgh$ijklmnopqrstuvwx";\n            }\n        }\n    }\n}\n';
    const doc = parse('juniper-junos', text);
    const index = SecretIndex.of(doc);
    expect(index.lineContext(1)).toEqual({ snmp: true, nested: true });
    expect(index.lineContext(5)).toEqual({ nested: false });
    expect(index.lineContext(99)).toEqual({});
    expect(index.lineSpans(1).map((s) => text.split('\n')[1]?.slice(s.start, s.end))).toEqual(['Sx3Bn8Vc1Xy']);
    expect(index.lineSpans(5)).toEqual([]);
    expect(index.maskedLine(1)).toBe('    community **** {');
    expect(index.maskedLine(2)).toBe('        authorization read-only;');
    const community = doc.byFirstWord('community')[0]!;
    expect(index.contextOf(community)).toEqual({ snmp: true, nested: true });
    expect(index.secretWords(community)).toEqual([1]);
    expect(index.pieces(community)).toEqual(new Set(['sx3bn8vc1xy']));
    expect(index.maskedId(community)).toBe('community ****');

    const ios = parse('cisco-ios', 'username admin privilege 15 password 0 Sx4Kd9Lq2Wz\n');
    const user = ios.byFirstWord('username')[0]!;
    expect(SecretIndex.of(ios).secretWords(user)).toEqual([6]);
    expect(SecretIndex.of(ios).maskForNode(user, user.id)).toBe('username admin privilege 15 password 0 ****');
    expect(SecretIndex.of(ios).maskForNode(user, 'failed on Sx4Kd9Lq2Wz')).toBe('failed on ****');
  });
});

describe('nested passwords', () => {
  test('a password inside a line section is masked, indented or flat', () => {
    expect(showing(run(parse('cisco-ios', 'line vty 0 4\n password Sx7Hq2Lm9Pw\n login\n')), 'Sx7Hq2Lm9Pw')).toEqual([]);
    expect(showing(run(parse('cisco-ios', 'line vty 0 4\n password all\n login\n')), 'all')).toEqual([]);
    expect(showing(run(parse('cisco-nxos', 'line vty\npassword Sx7Hq2Lm9Pw\n')), 'Sx7Hq2Lm9Pw')).toEqual([]);
    expect(showing(run(parse('cisco-nxos', 'line vty\npassword all\n')), 'all')).toEqual([]);
  });

  test('a top-level statement that may belong to the section before it is read as nested', () => {
    // flat text, no vendor: `password all` may be the body of the interface
    const roots = [node('interface Ethernet1/1', 0, 'section'), node('password all', 1)];
    expect(SecretIndex.of(ConfigDocument.of(roots)).contextOf(roots[1]!)).toEqual({ nested: true });
    expect(showing(run(roots), 'all')).toEqual([]);
    // NX-OS: a vlan block does not take `password`, so the parser leaves it at the top level, as a guess
    const doc = parse('cisco-nxos', 'vlan 10\npassword all\n');
    const password = doc.byFirstWord('password')[0]!;
    expect(doc.isTopLevel(password) && doc.uncertainTopLevel(password)).toBe(true);
    expect(showing(run(doc), 'all')).toEqual([]);
  });

  test('a top-level password policy whose level is certain stays shown, indented or not', () => {
    const doc = parse('cisco-nxos', ' password complexity\nhostname r1\n');
    const results = run(doc);
    expect(results.find((r) => r.ruleId === 'ECHO-LAST' && r.nodeId === 'password complexity')?.message).toBe('complexity');
    expect(results.find((r) => r.ruleId === 'ECHO-ID' && r.nodeId === 'password complexity')?.message).toBe('password complexity [password|complexity]');
    expect(SecretIndex.of(doc).lineContext(0)).toEqual({ nested: false });
    // a banner's end is known: what follows it is top level for certain
    const banner = parse('cisco-nxos', 'banner motd #\nhello\n#\nlogging level aaa 4\nno password strength-check\n');
    const policy = banner.byFirstWord('no')[0]!;
    expect(banner.isTopLevel(policy) && !banner.uncertainTopLevel(policy)).toBe(true);
    expect(run(banner).find((r) => r.ruleId === 'ECHO-ID' && r.loc?.startLine === 4)?.nodeId).toBe('no password strength-check');
  });

  test('NX-OS password strength-check keeps its words where its level is a guess', () => {
    // without the vendor, `feature bgp` may take the statements after it: their level is a guess
    const roots = new SchemaAwareParser({ vendor: getVendor('cisco-nxos') }).parse(
      'hostname r1\nfeature bgp\n\nno password strength-check\npassword strength-check\npassword secure-mode\n'
    );
    const doc = ConfigDocument.of(roots);
    const policies = doc.byFirstWord('no').concat(doc.byFirstWord('password'));
    expect(policies.map((p) => doc.uncertainTopLevel(p))).toEqual([true, true, true]);
    // the statements themselves, not the group of top-level commands that holds them
    const results = run(roots).filter((r) => !r.nodeId.startsWith('virtual_root'));
    for (const [line, id] of [
      [3, 'no password strength-check'],
      [4, 'password strength-check'],
    ] as const) {
      expect(results.filter((r) => r.loc?.startLine === line && r.ruleId !== 'ECHO-CHILDREN').map((r) => [r.ruleId, r.nodeId, r.message])).toEqual([
        ['ECHO-ID', id, `${id} [${id.split(' ').join('|')}]`],
        ['ECHO-LAST', id, 'strength-check'],
      ]);
    }
    // the rule is for that command alone: another policy word at a guessed level is still read as a password
    expect(showing(results, 'secure-mode')).toEqual([]);
    // with the vendor, after a block that may hold statements
    const withVendor = run(parse('cisco-nxos', 'vlan 10\nno password strength-check\n'));
    expect(withVendor.find((r) => r.ruleId === 'ECHO-ID' && r.nodeId.startsWith('no '))?.nodeId).toBe('no password strength-check');
  });

  test('NX-OS passwords and password hashes where the level is a guess stay masked', () => {
    const text = 'hostname r1\nfeature bgp\n\npassword Sx5Tg7Yh2Uj\nusername u password 5 $5$Sx3Kd9Lq2Wz$Hd8Fk2Lm9Qp role network-admin\n';
    const vendorless = new SchemaAwareParser({ vendor: getVendor('cisco-nxos') }).parse(text);
    for (const results of [run(vendorless), run(parse('cisco-nxos', text))]) {
      for (const secret of ['Sx5Tg7Yh2Uj', 'Sx3Kd9Lq2Wz', 'Hd8Fk2Lm9Qp']) expect(showing(results, secret)).toEqual([]);
      const ids = results.filter((r) => r.ruleId === 'ECHO-ID' && !r.nodeId.startsWith('virtual_root')).map((r) => r.nodeId);
      expect(ids).toContain('password ****');
      expect(ids).toContain('username u password 5 ****');
    }
  });
});

describe('echoed values and sections that list their children', () => {
  test('a lone value after a storage word is masked when a rule echoes it alone', () => {
    const cases: Array<[string, string, string]> = [
      ['cisco-ios', 'key chain K\n key 1\n  key-string 7 Zq\n', 'Zq'],
      ['cisco-ios', 'interface Gi1\n ip ospf authentication-key 7 ab\n', 'ab'],
      ['cisco-ios', 'username u password 7 x1\n', 'x1'],
      ['cisco-ios', 'username u password 7 Zq privilege 15\n', 'Zq'],
      ['cisco-ios', 'enable password 7 007\n', '007'],
      ['fortinet-fortigate', 'config system admin\n    edit "admin"\n        set password ENC ab1\n    next\nend\n', 'ab1'],
      ['cisco-ios', 'key chain K\n key 1\n  key-string 7 Sx5Tg7Yh2Uj\n', 'Sx5Tg7Yh2Uj'],
      ['fortinet-fortigate', 'config user local\n    edit "u"\n        set passwd ENC Sx5Tg7Yh2Uj\n    next\nend\n', 'Sx5Tg7Yh2Uj'],
    ];
    for (const [vendor, text, value] of cases) {
      // the value as a word of a message that echoes the node's words or its last word
      const word = new RegExp(`(?:^|[^A-Za-z0-9])${value}(?:[^A-Za-z0-9]|$)`);
      const echoed = run(parse(vendor, text)).filter((r) => (r.ruleId === 'ECHO-LAST' || r.ruleId === 'ECHO-ID') && word.test(r.message));
      expect({ text, shown: echoed.map((r) => r.message) }).toEqual({ text, shown: [] });
    }
    // a placeholder a sanitiser left, or a keyword, is no piece, also as a lone value: the rule's own words stay
    const kept = run(parse('cisco-ios', 'username xxxxxxx password 7 xxxxxxx\n')).find((r) => r.ruleId === 'ECHO-ID' && r.nodeId.startsWith('username'));
    expect(kept?.nodeId).toBe('username xxxxxxx password 7 ****');
    const wording = echo('WORDING', (n) => (n.id.startsWith('username') ? 'Username uses "secret", not "password".' : null));
    expect(run(parse('cisco-ios', 'username root secret 5 password\n'), [wording])[0]?.message).toBe('Username uses "secret", not "password".');
    // a number after an algorithm is a key number, not a lone value
    const rip = 'interfaces {\n    ethernet eth0 {\n        ip {\n            rip {\n                authentication {\n                    md5 1 {\n                        password Sx5Tg7Yh2Uj\n                    }\n                }\n            }\n        }\n    }\n}\n';
    const keyNumber = run(parse('vyos', rip)).find((r) => r.ruleId === 'ECHO-LAST' && r.loc?.startLine === 5);
    expect(keyNumber?.message).toBe('1');
    // a storage word with no value after it is no value, and an option after a value stays shown
    const results = run(parse('cisco-ios', 'snmp-server user u g v3 auth md5 Sx5Tg7Yh2Uj priv des Sx9Lp3Mn6Bv\nservice password-encryption\n'));
    expect(showing(results, 'Sx5Tg7Yh2Uj')).toEqual([]);
    expect(showing(results, 'Sx9Lp3Mn6Bv')).toEqual([]);
    expect(results.some((r) => r.message === 'password-encryption')).toBe(true);
  });

  test('a section that lists its children masks the secrets of every line below it', () => {
    const cases: Array<[string, string]> = [
      ['cisco-ios', 'line vty 0 4\n password Sx5Tg7Yh2Uj\n transport input ssh\n'],
      ['cisco-ios', 'router bgp 65000\n neighbor 192.0.2.1 password Sx5Tg7Yh2Uj\n'],
      ['juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 secret Sx5Tg7Yh2Uj;\n    }\n}\n'],
      ['huawei-vrp', 'aaa\n local-user admin password simple Sx5Tg7Yh2Uj\n'],
      ['arista-eos', 'router bgp 65000\n   neighbor 192.0.2.1 password 0 Sx5Tg7Yh2Uj\n'],
      // the top-level commands after a section, as one group
      ['cisco-ios', 'line vty 0 4\n login\nusername u password 0 Sx5Tg7Yh2Uj\nhostname r1\n'],
      // a line's id inside a sibling's id
      ['cisco-ios', 'line vty 0 4\n password Ab\n password AbSx5Tg7Yh2Uj\n'],
      ['juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 secret Ab;\n        192.0.2.1 secret AbSx5Tg7Yh2Uj;\n    }\n}\n'],
      ['cisco-ios', 'enable secret 0 Ab1\nenable secret 0 Ab1Sx5Tg7Yh2Uj\n'],
    ];
    for (const [vendor, text] of cases) {
      const results = run(parse(vendor, text));
      expect({ text, shown: showing(results, 'Sx5Tg7Yh2Uj') }).toEqual({ text, shown: [] });
      expect(results.some((r) => r.ruleId === 'ECHO-CHILDREN')).toBe(true);
    }
    // the rest of the listed ids stays shown
    const listed = run(parse('cisco-ios', 'line vty 0 4\n password Sx5Tg7Yh2Uj\n transport input ssh\n')).find((r) => r.ruleId === 'ECHO-CHILDREN');
    expect(listed?.message).toBe('password ****; transport input ssh');
    expect(listed?.nodeId).toBe('line vty 0 4');
    const nested = run(parse('cisco-ios', 'line vty 0 4\n password Ab\n password AbSx5Tg7Yh2Uj\n')).find((r) => r.ruleId === 'ECHO-CHILDREN');
    expect(nested?.message).toBe('password ****; password ****');
  });

  /**
   * A `line vty` section of `count` lines below it: a password, the same password again, a password whose
   * id holds another's, one that shares a prefix with it, and plain lines; with the listing the echo rule
   * should give (each password line masked, every other line as it is).
   */
  const longSection = (count: number): { text: string; listed: string } => {
    const secrets = ['password Sx5Tg7Yh2Uj', 'password Ab', 'password AbSx5Tg7Yh2Uj', 'password Sx5Tg7Yh2Uj', 'password Sx5Tg7Yh2UjQ'];
    const lines = Array.from({ length: count }, (_, i) => secrets[i % 4 === 1 ? (i >> 2) % secrets.length : -1] ?? `exec-timeout ${i} 0`);
    return {
      text: `line vty 0 4\n${lines.map((l) => ` ${l}`).join('\n')}\n`,
      listed: lines.map((l) => (l.startsWith('password ') ? 'password ****' : l)).join('; '),
    };
  };

  test('a section of more than 16 lines lists its children masked (the trigram filter), and one of 16 or fewer too', () => {
    for (const count of [5, 16, 17, 20, 40]) {
      const { text, listed } = longSection(count);
      const results = run(parse('cisco-ios', text));
      expect({ count, shown: showing(results, 'Sx5Tg7Yh2Uj') }).toEqual({ count, shown: [] });
      expect({ count, message: results.find((r) => r.ruleId === 'ECHO-CHILDREN' && r.nodeId === 'line vty 0 4')?.message }).toEqual({ count, message: listed });
    }
  });

  const listingResult = (section: ConfigNode, message: string): RuleResult => ({
    passed: false, message, ruleId: 'ECHO-CHILDREN', nodeId: section.id, level: 'warning', loc: section.loc,
  });

  const countedListing = (count: number, inside: boolean) => {
    const other = Array.from({ length: count }, (_, i) => node(`description other${i}`, i + 3));
    const children = [node('password example-listing-key', 1), node('transport input ssh', 2)];
    const root = node('line vty 0 4', 0, 'section', inside ? [...children, ...other] : children);
    const { nodes, reads } = countingTree(inside ? [root] : [root, ...other]);
    const section = nodes[0]!;
    const index = SecretIndex.of(ConfigDocument.of(nodes));
    index.lineContext(0);
    const result = listingResult(section, '');
    const mask = (message: string) => index.maskResult({ ...result, message }, section).message;
    return { mask, reads };
  };

  for (const count of [128, 512]) {
    test(`a short listing avoids hashing ${count} unrelated lines`, () => {
      const { mask, reads } = countedListing(count, false);
      const before = reads();
      expect(mask('password example-listing-key; transport input ssh')).toBe('password ****; transport input ssh');
      expect(reads() - before).toBeLessThanOrEqual(64);
    });

    test(`an apostrophe alone avoids collecting pieces from ${count} other children`, () => {
      const { mask, reads } = countedListing(count, true);
      mask('no match'); // warm the long listing's hash table
      const before = reads();
      expect(mask("can't use transport")).toBe("can't use transport");
      expect(reads() - before).toBeLessThanOrEqual(64);
      const after = reads();
      expect(mask(`empty "" and ''`)).toBe(`empty "" and ''`);
      expect(reads() - after).toBeLessThanOrEqual(64);
      expect(mask('use "example-listing-key"')).toBe('use "****"');
    });
  }

  test('nonempty quotes in a message or its separate remediation mask descendant pieces', () => {
    const section = node('line vty 0 4', 0, 'section', [node('password example-listing-key', 1)]);
    const index = SecretIndex.of(ConfigDocument.of([section]));
    const cases = [
      ['use "example-listing-key"', 'use "****"'],
      ["use 'example-listing-key'", "use '****'"],
      [`empty "" and ''`, `empty "" and ''`],
      [`can't use "example-listing-key"`, `can't use "****"`],
      [`use '' then 'example-listing-key'`, `use '' then '****'`],
      ['use "before\\" example-listing-key after"', 'use "before\\" **** after"'],
      ['use "before\nexample-listing-key\nafter"', 'use "before\n****\nafter"'],
    ] as const;
    for (const [message, expected] of cases) {
      const result = { ...listingResult(section, message), remediation: "replace 'example-listing-key'" };
      expect(index.maskResult(result, section)).toEqual({ ...result, message: expected, remediation: "replace '****'" });
    }
  });

  test('a listed duplicate id prefers the masked line in either order, in short and long sections', () => {
    for (const count of [0, 18]) {
      for (const ordinaryFirst of [true, false]) {
        const plain = node('example-listing-key', 1);
        const value = node(plain.id, 3);
        const secret = node('secret', 2, 'section', [value]);
        const children = ordinaryFirst ? [plain, secret] : [secret, plain];
        for (let i = 0; i < count; i++) children.push(node(`description other${i}`, i + 4));
        const section = node('system', 0, 'section', children);
        const index = SecretIndex.of(ConfigDocument.of([section]));
        expect(index.maskedId(plain)).toBe(plain.id);
        expect(index.maskedId(value)).toBe('****');
        expect(index.maskResult(listingResult(section, plain.id), section).message).toBe('****');
      }
    }
  });

  test('a long section that shares a line with another section, or holds one line twice, lists it masked in each', () => {
    const plain = (n: number, from: number): ConfigNode[] => Array.from({ length: n }, (_, i) => node(`exec-timeout ${from + i} 0`, from + i));
    const shared = node('password Sx5Tg7Yh2Uj', 100);
    const first = node('line vty 0 4', 0, 'section', [...plain(20, 1), shared, shared]);
    const second = node('line vty 5 15', 50, 'section', [shared, ...plain(20, 51)]);
    const roots = [first, second];
    const results = run(roots);
    expect(showing(results, 'Sx5Tg7Yh2Uj')).toEqual([]);
    for (const section of roots) {
      const listed = results.find((r) => r.ruleId === 'ECHO-CHILDREN' && r.nodeId === section.id)?.message ?? '';
      expect(listed.split('; ').filter((id) => id.startsWith('password'))).toEqual(section === first ? ['password ****', 'password ****'] : ['password ****']);
    }
  });

  test('ids that overlap in a message leave no part of a secret shown', () => {
    // `secret Sx5Tg7Yh2Uj` and the value below a bare `secret` keyword, `Uj Sx6kq8Rr3Tz`, share `Uj`
    const value = node('Uj Sx6kq8Rr3Tz', 3);
    const section = node('system', 0, 'section', [node('secret Sx5Tg7Yh2Uj', 1), node('secret', 2, 'section', [value])]);
    const doc = ConfigDocument.of([section]);
    const index = SecretIndex.of(doc);
    expect(index.maskedId(value)).toBe('Uj ****');
    for (const message of ['secret Sx5Tg7Yh2Uj Sx6kq8Rr3Tz', 'x secret Sx5Tg7Yh2Uj Sx6kq8Rr3Tz y']) {
      const result: RuleResult = { passed: false, message, ruleId: 'ECHO-MERGED', nodeId: section.id, level: 'warning', loc: section.loc };
      const masked = index.maskResult(result, section).message;
      expect({ message, shown: ['Sx5Tg7Yh2Uj', 'Sx6kq8Rr3Tz'].filter((s) => masked.includes(s)) }).toEqual({ message, shown: [] });
    }
  });

  test('a listed id that stands inside a word masks that word whole', () => {
    // SR OS cuts `password } 5` into statements: `5` is a value of its own, and it stands inside the community
    const text = 'configure {\n    system {\n        security {\n            snmp {\n                community "Sx5Tg7Yh2Uj" {\n                    access-permissions r\n                password\t}\t5\n            }\n        }\n    }\n}\n';
    const params = echo('ECHO-CHILD-PARAMS', (n) => (n.children.length > 0 ? n.children.map((c) => `"${c.params.join(' ')}"`).join(', ') : null));
    const results = run(parse('nokia-sros', text), [params]);
    expect(results.length).toBeGreaterThan(0);
    for (const r of results) expect({ message: r.message, shown: ['Sx5', 'Tg7Yh2Uj'].some((part) => r.message.includes(part)) }).toEqual({ message: r.message, shown: false });
  });

  test('masking a listing of the lines below a section is linear in the listing', () => {
    // ids of a few lengths: the listing is read once per length of id
    const listing = (n: number) => {
      const lines = Array.from({ length: n }, (_, i) => node(i % 2 === 0 ? `password Sx${String(i).padStart(9, '0')}` : `exec-timeout ${String(i).padStart(6, '0')} 0`, i + 1));
      const section = node('line vty 0 4', 0, 'section', lines);
      const index = SecretIndex.of(ConfigDocument.of([section]));
      const result: RuleResult = { passed: false, message: lines.map((l) => l.id).join('; '), ruleId: 'ECHO-CHILDREN', nodeId: section.id, level: 'warning', loc: section.loc };
      return { index, section, lines, result };
    };
    const { index, section, lines, result } = listing(2000);
    expect(index.maskResult(result, section).message).toBe(lines.map((l) => (l.id.startsWith('password') ? 'password ****' : l.id)).join('; '));
    expectLinearWork((n) => {
      const one = listing(n);
      return countBuiltinWork(() => one.index.maskResult(one.result, one.section)).work;
    }, 400);
  });

  test('a section that is not in the tree lists its children masked', () => {
    const doc = ConfigDocument.of([node('hostname r1', 0)]);
    for (const count of [2, 20]) {
      const lines = [node('password Sx5Tg7Yh2Uj', 2), ...Array.from({ length: count - 1 }, (_, i) => node(`exec-timeout ${i} 0`, 3 + i))];
      const outside = node('line vty 0 4', 1, 'section', lines);
      const message = lines.map((l) => l.id).join('; ');
      const result: RuleResult = { passed: false, message, ruleId: 'ECHO-CHILDREN', nodeId: outside.id, level: 'warning', loc: outside.loc };
      expect(SecretIndex.of(doc).maskResult(result, outside).message).toBe(message.replace('password Sx5Tg7Yh2Uj', 'password ****'));
    }
  });

  test('a node that is both a guessed top-level statement and a line inside a section is nested there for certain', () => {
    // one node object under the roots, where its level is a guess, and inside a section
    const policy: ConfigNode = { ...node('password strength-check', 0), placedBy: 'schema' };
    const roots = [policy, node('interface Ethernet1/1', 1, 'section', [policy])];
    expect(ConfigDocument.of(roots).uncertainTopLevel(policy)).toBe(true);
    const results = run(roots);
    expect(showing(results, 'strength-check')).toEqual([]);
    expect(results.filter((r) => r.ruleId === 'ECHO-ID').map((r) => r.nodeId)).toEqual(['password ****', 'interface Ethernet1/1', 'password ****']);
  });
});

describe('documents not parsed from a whole file', () => {
  test('a document made from its nodes alone masks from the node ids and raw text', () => {
    const roots = new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse('line vty 0 4\n password Sx7Hq2Lm9Pw\nusername admin secret 0 Sx4Kd9Lq2Wz\n');
    const doc = ConfigDocument.of(roots);
    expect(doc.text).toBeUndefined();
    const index = SecretIndex.of(doc);
    expect(index.lineSpans(0)).toEqual([]);
    expect(index.lineSpans(1)).toEqual([]);
    expect(index.maskedLine(1)).toBe('');
    const password = doc.byFirstWord('password')[0]!;
    expect(index.maskedId(password)).toBe('password ****');
    const masked = index.maskResult({ passed: false, message: 'weak: Sx7Hq2Lm9Pw', ruleId: 'X', nodeId: password.id, level: 'warning', loc: password.loc }, password);
    expect([masked.message, masked.nodeId]).toEqual(['weak: ****', 'password ****']);
    expect(showing(run(roots), 'Sx7Hq2Lm9Pw')).toEqual([]);
    expect(showing(run(roots), 'Sx4Kd9Lq2Wz')).toEqual([]);
  });

  test('a snippet numbered from line 40 reads each line as the whole file does', () => {
    const before = ['system {', ...Array.from({ length: 38 }, () => '    host-name r1;'), '}'];
    const snippet = ['snmp {', '    community Sx3Bn8Vc1Xy {', '        authorization read-only;', '    }', '    community public {', '    }', '}'];
    const whole = parse('juniper-junos', `${[...before, ...snippet].join('\n')}\n`);
    const part = parse('juniper-junos', `${snippet.join('\n')}\n`, 40);
    for (let line = 40; line < 40 + snippet.length; line++) {
      expect({ line, context: SecretIndex.of(part).lineContext(line) }).toEqual({ line, context: SecretIndex.of(whole).lineContext(line) });
      expect({ line, spans: SecretIndex.of(part).lineSpans(line) }).toEqual({ line, spans: SecretIndex.of(whole).lineSpans(line) });
      expect({ line, masked: SecretIndex.of(part).maskedLine(line) }).toEqual({ line, masked: SecretIndex.of(whole).maskedLine(line) });
    }
    expect(SecretIndex.of(part).maskedLine(41)).toBe('    community **** {');
    expect(showing(run(part, [...ECHOES, ECHO_SOURCE]), 'Sx3Bn8Vc1Xy')).toEqual([]);
  });
});

describe('a secret on a line the index reads differently from the node', () => {
  const masksEveryNode = (vendor: string, text: string, secret: string): void => {
    const results = run(parse(vendor, text), [...ECHOES, ECHO_SOURCE]);
    expect(results.filter((r) => r.ruleId === 'ECHO-SOURCE').length).toBeGreaterThan(0);
    expect({ text: text.slice(0, 80), shown: showing(results, secret) }).toEqual({ text: text.slice(0, 80), shown: [] });
  };

  test('a Junos set statement and a PAN-OS XML statement rebuilt from their lines', () => {
    masksEveryNode('juniper-junos', 'set system login user u authentication plain-text-password-value Sx5Tg7Yh2Uj\n', 'Sx5Tg7Yh2Uj');
    masksEveryNode('paloalto-panos', '<config><mgt-config><users><entry name="admin"><phash>Sx5Tg7Yh2Uj</phash></entry></users></mgt-config></config>\n', 'Sx5Tg7Yh2Uj');
    masksEveryNode('paloalto-panos', '<config>\n  <devices><entry name="d"><key>Sx5Tg7Yh2Uj</key></entry></devices>\n</config>\n', 'Sx5Tg7Yh2Uj');
  });

  test('a line shortened by the line length limit', () => {
    const doc = parse('cisco-ios', `username ${'u'.repeat(16360)} password 0 Sx5Tg7Yh2UjKk8Ll9\nhostname r1\n`);
    // the node holds the line up to the limit: a piece of the secret
    const user = doc.byFirstWord('username')[0]!;
    expect(user.id.endsWith(' password 0 Sx5')).toBe(true);
    const results = run(doc, [...ECHOES, ECHO_SOURCE]);
    expect(showing(results, 'Sx5Tg7Yh2Uj')).toEqual([]);
  });

  test('an SR OS line cut into several nodes, and a password written inside a banner', () => {
    masksEveryNode('nokia-sros', 'configure {\n    system {\n        security {\n            secret "a" { Sx5Tg7Yh2Uj"\n        }\n    }\n}\n', 'Sx5Tg7Yh2Uj');
    masksEveryNode('cisco-ios', 'banner motd ^C\n enable password Sx5Tg7Yh2Uj\n^C\nhostname r1\n', 'Sx5Tg7Yh2Uj');
    masksEveryNode('cisco-ios', 'banner login ^C\nusername admin password 0 Sx5Tg7Yh2Uj\n^C\n', 'Sx5Tg7Yh2Uj');
  });
});

describe('default communities in messages and node ids', () => {
  test('public and PRIVATE are shown; look-alikes and a default below a bare secret keyword are masked', () => {
    const results = run(parse('cisco-ios', 'snmp-server community public RO\nsnmp-server community PRIVATE RW\nsnmp-server community public1 RO\nsnmp-server community private-ro RW\n'));
    const ids = results.filter((r) => r.ruleId === 'ECHO-ID' && r.nodeId.startsWith('snmp-server'));
    // a node id is masked fail closed from the community's place, the default name kept
    expect(ids.map((r) => r.nodeId)).toEqual(['snmp-server community public ****', 'snmp-server community PRIVATE ****', 'snmp-server community ****', 'snmp-server community ****']);
    expect(ids[0]?.message).toContain('[snmp-server|community|public|RO]');
    expect(ids[1]?.message).toContain('[snmp-server|community|PRIVATE|RW]');
    expect(showing(results, 'public1')).toEqual([]);
    expect(showing(results, 'private-ro')).toEqual([]);
    const below = run(parse('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                public Sx5Tg7Yh2Uj;\n            }\n        }\n    }\n}\n'));
    expect(showing(below, 'public')).toEqual([]);
    expect(showing(below, 'Sx5Tg7Yh2Uj')).toEqual([]);
  });
});

describe('what the index hands out and how it reads a statement', () => {
  test('the spans of a line are frozen, each span too', () => {
    const doc = parse('cisco-ios', 'username admin password 0 Sx5Tg7Yh2Uj\n');
    const index = SecretIndex.of(doc);
    const spans = index.lineSpans(0);
    expect(spans.length).toBe(1);
    expect(Object.isFrozen(spans)).toBe(true);
    expect(spans.every((span) => Object.isFrozen(span))).toBe(true);
    expect(() => (spans as SecretSpan[]).pop()).toThrow();
    expect(index.lineSpans(0)).toBe(spans);
    expect(index.maskedLine(0)).toBe('username admin password 0 ****');
  });

  test('a remediation that alone quotes a secret is masked', () => {
    // the rule masks its own node id and message, and quotes the line in its remediation only
    const quoting: IRule = {
      id: 'T-REMEDIATION',
      selector: 'username',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (n) => ({ passed: false, message: 'Store the password as a secret.', remediation: `Replace "${n.id}" with a secret.`, ruleId: 'T-REMEDIATION', nodeId: 'username admin password 0 ****', level: 'warning', loc: n.loc }),
    };
    const [result] = run(parse('cisco-ios', 'username admin password 0 Sx5Tg7Yh2Uj\n'), [quoting]);
    expect(result?.remediation).toBe('Replace "username admin password 0 ****" with a secret.');
    expect(result?.nodeId).toBe('username admin password 0 ****');
  });

  test('the secret words of a node whose word offsets fit neither its line nor its id are read in both', () => {
    // the id and the raw line hold their secrets at different offsets, and no word stands where the text says
    const id = 'username a password Sx5Tg7Yh2Uj';
    const raw = 'snmp-server community Sx6kq8Rr3Tz RO';
    const words = [
      { text: 'zz', start: 0, end: 2, quoted: false },
      { text: 'zz', start: 20, end: 21, quoted: false },
      { text: 'zz', start: 32, end: 33, quoted: false },
    ];
    const both: ConfigNode = { ...node(id, 0), rawText: raw, words };
    const index = SecretIndex.of(ConfigDocument.of([both]));
    // the second word holds the id's secret only, the third the line's only
    expect(index.secretWords(both)).toEqual([1, 2]);
  });

  test("a statement whose source line is its id reads it in its own context only", () => {
    // two statements start on line 0: the SNMP section's context reads `community` as taking a value, the
    // statement's own does not, and the line is its id
    const own = node('community Sx5Tg7Yh2Uj', 0);
    const section = node('snmp', 0, 'section', [node('contact noc', 1)]);
    const doc = ConfigDocument.from({ roots: [own, section], text: 'community Sx5Tg7Yh2Uj\ncontact noc\n' });
    const index = SecretIndex.of(doc);
    expect(index.lineContext(0)).toMatchObject({ snmp: true });
    expect([...index.pieces(own)]).toEqual([]);
  });
});
