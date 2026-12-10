// packages/core/test/secret-keyword-values.test.ts
//
// Values spelled like a keyword (`example-auth-key`, `Sx...-Secret`) and algorithms spelled as the lists do
// not name them (`sha-384`, `sha2-224`, `3des168`): the value is masked on every masking path of a line, in
// node ids and in messages, and the words around it that were masked before stay masked.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, RuleEngine, SchemaAwareParser, SecretIndex, getVendor, sanitizeConfig } from '../src';
import type { ConfigNode, IRule, RuleResult, SecretSpan } from '../src';
import { SECRET_MASK, maskSecretText, maskSecretWords, secretValueOffset } from '../src/engine/secrets/project';
import { secretSpans } from '../src/engine/secrets/spans';
import { AUTH_ALGORITHMS } from '../src/engine/secrets/keywords';
import { SecretLines } from '../src/engine/secrets/secretIndex';
import { lexLine } from '../src/parser/lexLine';
import { coreOutputs, revealsIn } from './helpers/every-path';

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

describe('Arista EOS custom password encryption keys', () => {
  const vendorId = 'arista-eos';
  const key = 'example-0123456789abcdefghijklmn';

  test('masks the custom key in pasted fragments on every core path', () => {
    for (const command of [
      `password encryption-key common custom ${key}`,
      `PaSsWoRd  EnCryption-Key\tcommon  CustOm "${key}"`,
      `password encryption-key common custom '${key}'`,
      'password encryption-key common custom encryption-key',
    ]) {
      const out = coreOutputs(vendorId, command);
      expect(revealsIn(out, [key])).toEqual([]);
      for (const path of ['W', 'S', 'L'] as const) {
        expect(out[path]).toMatch(/\s["']?\*{4}["']?$/);
      }
      for (const path of ['Z0', 'Z1'] as const) expect(out[path]).toMatch(/\s["']?sfsecret-\d+["']?$/);
    }
  });

  test('keeps the first value offset and still reads a secret after the custom key', () => {
    const line = `password encryption-key common custom ${key} secret ${S2}`;
    const out = coreOutputs(vendorId, line);
    expect(secretValueOffset(line)).toBe('password encryption-key '.length);
    expect(out.T).toBe('password encryption-key ****');
    expect(out.O).toBe('password encryption-key ****');
    expect(revealsIn(out, [key, S2])).toEqual([]);
    for (const path of ['W', 'S', 'L'] as const) {
      expect(out[path]).toBe('password encryption-key **** custom **** secret ****');
    }
    for (const path of ['Z0', 'Z1'] as const) {
      expect(out[path]).toBe('password encryption-key sfsecret-1 custom sfsecret-2 secret sfsecret-3');
    }
  });

  test('keeps a repeated value redacted with the same alias', () => {
    const out = coreOutputs(vendorId, `password encryption-key common custom ${key} secret ${key}`);
    expect(revealsIn(out, [key])).toEqual([]);
    for (const path of ['Z0', 'Z1'] as const) {
      expect(out[path]).toBe('password encryption-key sfsecret-1 custom sfsecret-2 secret sfsecret-2');
    }
  });

  test('masks nested and flat management security input with explicit and automatic vendor selection', () => {
    for (const indent of ['', '   ']) {
      const text = [
        '! device: leaf (DCS-7050SX3-48YC8, EOS-4.31.2F)',
        'management security',
        `${indent}password encryption-key common custom ${key}`,
        '!',
      ].join('\r\n');
      expect(revealsIn(coreOutputs(vendorId, text), [key])).toEqual([]);
      for (const selection of [undefined, vendorId]) {
        for (const keepText of [false, true]) {
          const options = { vendorId: selection, keepText };
          const output = sanitizeConfig(text, options).text;
          expect(output).not.toContain(key);
          expect(output.split('\r\n')).toHaveLength(4);
          expect(sanitizeConfig(output, options).text).toBe(output);
        }
      }
    }
  });

  test('masks a short numeric custom key when followed by another secret', () => {
    const line = 'password encryption-key common custom 123 secret example-next-key';
    const out = coreOutputs(vendorId, line);
    expect(revealsIn(out, ['123', 'example-next-key'])).toEqual([]);
    for (const path of ['Z0', 'Z1'] as const) {
      expect(out[path]).toBe('password encryption-key sfsecret-1 custom sfsecret-2 secret sfsecret-3');
    }
  });

  test('keeps a short legacy secret after a custom key spelled like a keyword', () => {
    const out = coreOutputs(vendorId, 'password encryption-key common custom secret 123');
    for (const path of ['Z0', 'Z1'] as const) {
      expect(out[path]).toBe('password encryption-key sfsecret-1 custom sfsecret-2 sfsecret-3');
    }
  });

  test('keeps an existing alias when a configuration repeats the key in nested and flat statements', () => {
    const text = [
      'management security',
      `   password encryption-key common custom "${key}"`,
      '!',
      `password encryption-key common custom ${key}`,
    ].join('\r\n');
    const out = coreOutputs(vendorId, text);
    expect(revealsIn(out, [key])).toEqual([]);
    for (const path of ['Z0', 'Z1'] as const) {
      expect(out[path].split('\n').at(-1)).toBe('password encryption-key sfsecret-1 sfsecret-2 sfsecret-3');
    }
  });

  test('masks a custom key with the same spelling as the custom option', () => {
    const out = coreOutputs(vendorId, 'password encryption-key common custom custom');
    for (const path of ['W', 'S', 'L'] as const) expect(out[path]).toMatch(/\s\*{4}$/);
    for (const path of ['Z0', 'Z1'] as const) {
      expect(out[path]).toMatch(/\ssfsecret-2$/);
    }
  });

  test('keeps the shared default and the existing handling of a missing or direct key', () => {
    for (const [line, masked, sanitized] of [
      ['password encryption-key common', 'password encryption-key ****', 'password encryption-key common'],
      ['password encryption-key common custom', 'password encryption-key **** custom', 'password encryption-key sfsecret-1 custom'],
      [`password encryption-key ${key}`, 'password encryption-key ****', 'password encryption-key sfsecret-1'],
    ] as const) {
      const out = coreOutputs(vendorId, line);
      for (const path of ['W', 'S', 'L'] as const) expect(out[path]).toBe(masked);
      for (const path of ['Z0', 'Z1'] as const) expect(out[path]).toBe(sanitized);
    }
  });
});

describe('confirmed SNMPv3 key slots', () => {
  test('an authentication value spelled encrypted stays separate from the storage flag', () => {
    const line = `snmp-server user u1 g1 v3 encrypted auth sha encrypted priv aes 128 ${S2}`;
    const outputs = coreOutputs('cisco-ios', line);
    const exact = 'snmp-server user u1 g1 v3 encrypted auth sha **** priv aes 128 ****';
    for (const path of ['W', 'S', 'L'] as const) expect([path, outputs[path]]).toEqual([path, exact]);
    expect(revealsIn(outputs, [S2])).toEqual([]);
    expect(secretValueOffset(line)).toBe(line.lastIndexOf('encrypted'));
    const literal = coreOutputs('cisco-ios', `snmp-server user u1 g1 v3 auth sha encrypted priv aes 128 ${S2}`);
    expect(revealsIn(literal, ['encrypted', S2])).toEqual([]);
    for (const path of ['Z0', 'Z1'] as const) expect(outputs[path]).toMatch(/ auth sha sfsecret-\d+ priv aes 128 sfsecret-\d+$/);
  });

  test('a privacy value spelled priv masks only its raw credential position', () => {
    const line = `snmp-server user u1 g1 v3 auth sha ${S1} priv des priv`;
    const outputs = coreOutputs('cisco-ios', line);
    const exact = 'snmp-server user u1 g1 v3 auth sha **** priv des ****';
    for (const path of ['W', 'S', 'L'] as const) expect([path, outputs[path]]).toEqual([path, exact]);
    expect(secretSpans(line).map(({ start }) => start)).toEqual([line.indexOf(S1), line.lastIndexOf('priv')]);
    for (const path of ['Z0', 'Z1'] as const) expect(outputs[path]).toBe('snmp-server user u1 g1 v3 auth sha sfsecret-1 priv des sfsecret-2');
    expect(outputs.M).not.toMatch(/\bdes(?: |\|)priv\b/);
  });

  test('reviewed SNMP public spans preserve the frozen serialized contract', () => {
    const line = `snmp-server user u1 g1 v3 auth sha ${S1} priv des priv`;
    const index = SecretIndex.of(docOf('cisco-ios', line));
    const spans: readonly SecretSpan[] = index.lineSpans(0);
    const auth = line.indexOf(S1);
    const privacy = line.lastIndexOf('priv');
    const expected: SecretSpan[] = [
      { start: auth, end: auth + S1.length, kind: 'value' },
      { start: privacy, end: privacy + 4, kind: 'value', word: true },
    ];
    expect(spans).toBe(index.lineSpans(0));
    expect(Object.isFrozen(spans)).toBeTrue();
    expect(JSON.parse(JSON.stringify(spans))).toEqual(expected);
    for (const [i, span] of spans.entries()) {
      expect(Object.isFrozen(span)).toBeTrue();
      expect(Reflect.ownKeys(span)).toEqual(Reflect.ownKeys(expected[i] ?? {}));
      expect(Reflect.set(span, 'start', -1)).toBeFalse();
    }
  });

  test('the exact syntax offset does not exempt another copy or a rule message', () => {
    const line = `snmp-server user u1 g1 v3 auth sha ${S1} priv des "priv" access priv`;
    const outputs = coreOutputs('cisco-ios', line);
    const expected = 'snmp-server user u1 g1 v3 auth sha **** priv des "****" access ****';
    for (const path of ['W', 'L'] as const) expect([path, outputs[path]]).toEqual([path, expected]);
    const offset = line.indexOf('"priv"') + 1;
    expect(secretSpans(line).some((span) => span.start === offset && span.end === offset + 4)).toBeTrue();
    const doc = docOf('cisco-ios', line);
    const findings = new RuleEngine().run(doc, [{
      ...ECHO,
      check: (node, context) => ({ ...ECHO.check(node, context), message: 'Check priv.', remediation: 'Replace priv.' }),
    }]);
    expect(findings.some((finding) => finding.message === 'Check ****.' && finding.remediation === 'Replace ****.')).toBeTrue();
  });

  test('a shared source line retains the syntax offset and the other node’s secret', () => {
    const line = `snmp-server user u1 g1 v3 auth sha ${S1} priv des priv access nd42`;
    const roots = [line, 'password nd42'].map((id): ConfigNode => {
      const { words } = lexLine(id);
      return { id, type: 'command', rawText: id, params: words.map((word) => word.text), words, children: [], source: 'base', loc: { startLine: 0, endLine: 0 }, indent: 0 };
    });
    const doc = ConfigDocument.from({ roots, text: line, vendor: getVendor('cisco-ios') });
    expect(SecretLines.of(doc).nodesOn(0)).toHaveLength(2);
    expect(maskSecretWords(line)).toBe('snmp-server user u1 g1 v3 auth sha **** priv des **** access nd42');
    expect(SecretIndex.of(doc).maskedLine(0)).toBe('snmp-server user u1 g1 v3 auth sha **** priv des **** access ****');
  });

  test('EXOS long authentication keeps the privacy keyword and masks its independent key', () => {
    for (const [auth, privacy] of [['password', 'aes 128 '], ['secret', 'des '], ['key-string', ''], ['"password"', 'des ']] as const) {
      const head = 'configure snmpv3 add user u1 authentication md5';
      const text = `${head} ${auth} privacy ${privacy}${S2} volatile`;
      const outputs = coreOutputs('extreme-exos', text);
      const quoted = auth.startsWith('"');
      const mask = quoted ? '"****"' : '****';
      for (const path of ['W', 'S', 'L'] as const) expect([auth, path, outputs[path]]).toEqual([auth, path, `${head} ${mask} privacy ${privacy}**** volatile`]);
      const visible = Object.entries(outputs).filter(([, result]) => new RegExp(`\\b${auth.replaceAll('"', '')}\\b`).test(result));
      expect(visible).toEqual([]);
      expect(revealsIn(outputs, [S2])).toEqual([]);
      expect(outputs.Z1).toBe(`${head} ${quoted ? '"sfsecret-1"' : 'sfsecret-1'} privacy ${privacy}sfsecret-2 volatile`);
    }
  });

  test('SR OS long-form masks both a keyword-shaped auth value and the following privacy key', () => {
    const full = `configure system security user "u1" snmp authentication hash md5 secret privacy des-key ${S2}`;
    const outputs = coreOutputs('nokia-sros', full);
    const exact = 'configure system security user "u1" snmp authentication hash md5 **** privacy des-key ****';
    for (const path of ['W', 'S', 'L'] as const) expect([path, outputs[path]]).toEqual([path, exact]);
    expect(Object.values(outputs).some((result) => /\bsecret\b/.test(result))).toBeFalse();
    expect(revealsIn(outputs, [S2])).toEqual([]);
  });

  test('classic SR OS masks the auth slot of the proved SNMP user child without dropping the prior masks', () => {
    const privacy = 'Example-Privacy-Q9m2';
    const raw = `     authentication hash md5 secret privacy des-key ${privacy}`;
    const text = `configure\n system\n  security\n   user "u1"\n    snmp\n${raw}`;
    const doc = docOf('nokia-sros', text);
    const nodes = doc.statements();
    const child = nodes[5];
    if (!child) throw new Error('missing parsed SNMP child');
    expect(doc.inputFormat).toBe('indent');
    expect(nodes.map(({ id }) => id)).toEqual(['configure', 'system', 'security', 'user "u1"', 'snmp', raw.trimStart()]);
    for (let at = 1; at < nodes.length; at++) {
      const node = nodes[at];
      if (!node) throw new Error('missing lexical node');
      expect(doc.parentOf(node)).toBe(nodes[at - 1]);
      expect(node.placedBy).toBeUndefined();
    }
    expect(child.words[3]).toEqual({ text: 'secret', start: 29, end: 35, quoted: false });
    expect(child.words[6]).toEqual({ text: privacy, start: 52, end: 72, quoted: false });
    const index = SecretIndex.of(doc);
    const context = index.lineContext(5);
    expect(context).toEqual({ snmp: true, nested: true });
    expect(Reflect.ownKeys(context)).toEqual(['snmp', 'nested']);
    expect(Object.isFrozen(context)).toBe(true);
    expect(index.lineSpans(5)).toEqual([
      { start: 29, end: 35, kind: 'value', word: true },
      { start: 36, end: 43, kind: 'value' },
      { start: 52, end: 72, kind: 'value' },
    ]);
    expect(Object.isFrozen(index.lineSpans(5))).toBe(true);
    expect(index.lineSpans(5).every(Object.isFrozen)).toBe(true);
    expect(secretValueOffset(raw, context)).toBe(29);
    expect(maskSecretWords(raw, { ...context })).toBe('     authentication hash md5 secret **** des-key ****');
    expect(index.maskedLine(5)).toBe('     authentication hash md5 **** **** des-key ****');
    expect(index.secretWords(child)).toEqual([3, 4, 6]);
    const nodeContext = index.contextOf(child);
    expect(Reflect.ownKeys(nodeContext)).toEqual(['snmp', 'nested']);
    expect(maskSecretWords(child.id, nodeContext)).toBe('authentication hash md5 **** **** des-key ****');
    expect(index.maskedId(child)).not.toMatch(/\bsecret\b/);
    expect(index.pieces(child).has('secret')).toBe(true);
    const crlf = docOf('nokia-sros', text.replaceAll('\n', '\r\n'));
    expect(SecretIndex.of(crlf).lineSpans(5)).toEqual(index.lineSpans(5));
    const outputs = coreOutputs('nokia-sros', text);
    for (const path of ['T', 'W', 'S', 'O', 'L', 'M', 'N'] as const) {
      expect(outputs[path]).not.toMatch(/\bsecret\b/);
      expect(outputs[path]).not.toContain(privacy);
    }
    for (const path of ['Z0', 'Z1'] as const) {
      expect(outputs[path].split('\n')[5]).toBe('     authentication hash md5 sfsecret-1 sfsecret-2 des-key sfsecret-3');
    }
  });

  test('the archived malformed SR OS child retains the generic reader in the same ancestry', () => {
    const raw = '     authentication md5 secret privacy des Example-Privacy-Q9m2';
    const doc = docOf('nokia-sros', `configure\n system\n  security\n   user "u1"\n    snmp\n${raw}`);
    const index = SecretIndex.of(doc);
    expect(index.lineSpans(5)).toEqual(secretSpans(raw, { ...index.lineContext(5) }));
    expect(index.maskedLine(5)).toBe('     authentication md5 secret **** des ****');
  });

  test('classic SR OS preserves the real algorithm when the auth operand has the same spelling', () => {
    const raw = '     authentication hash md5 md5 privacy des-key Example-Privacy-Q9m2';
    const doc = docOf('nokia-sros', `configure\n system\n  security\n   user "u1"\n    snmp\n${raw}`);
    const [parent, child] = doc.statements().slice(4);
    if (!parent || !child) throw new Error('missing parsed SNMP child');
    const index = SecretIndex.of(doc);
    const context = index.lineContext(5);
    const expected = '     authentication hash md5 **** **** des-key ****';
    const id = 'authentication hash md5 **** ****';
    const result: RuleResult = {
      passed: false, message: 'reported md5 only', remediation: 'replace md5',
      ruleId: 'ECHO-WORDS', nodeId: child.id, level: 'warning', loc: child.loc,
    };
    expect(maskSecretWords(raw, { ...context })).toBe('     authentication hash md5 md5 **** des-key ****');
    expect(index.lineSpans(5)).toEqual([
      { start: 29, end: 32, kind: 'value', word: true },
      { start: 33, end: 40, kind: 'value' },
      { start: 49, end: 69, kind: 'value' },
    ]);
    expect(Object.isFrozen(context)).toBe(true);
    expect(Object.isFrozen(index.lineSpans(5))).toBe(true);
    expect(index.lineSpans(5).every(Object.isFrozen)).toBe(true);
    expect(maskSecretText(raw, context)).toBe(`     ${id}`);
    expect([
      maskSecretWords(raw, context), index.maskedLine(5), index.maskedId(child),
      index.maskResult(result, child).nodeId, index.maskResult(result, parent).nodeId,
    ]).toEqual([expected, expected, id, id, id]);
    expect(index.secretWords(child)).toEqual([3, 4, 6]);
    expect(index.pieces(child).has('md5')).toBe(true);
    for (const owner of [parent, child]) {
      expect(index.maskResult(result, owner)).toMatchObject({ message: 'reported **** only', remediation: 'replace ****' });
    }
    expect(index.maskResult({ ...result, nodeId: parent.id, loc: parent.loc, message: child.id }, parent).message).toBe(id);
  });

  test('classic SR OS keeps independent inherited masking of the algorithm spelling', () => {
    const raw = '     authentication hash md5 md5 privacy des-key Example-Privacy-Q9m2';
    const inherited = '     authentication hash md5 md5 privacy des-key md5';
    const doc = docOf('nokia-sros', `configure\n system\n  security\n   user "u1"\n    snmp\n${raw}\n${inherited}\n${raw}`);
    const [child, other, repeated] = doc.statements().slice(5);
    if (!child || !other || !repeated) throw new Error('missing parsed SNMP children');
    const index = SecretIndex.of(doc);
    const context = index.lineContext(6);
    const expected = '     authentication hash **** **** **** des-key ****';
    const id = 'authentication hash **** **** ****';
    expect(maskSecretWords(inherited, { ...context })).toBe(expected);
    expect(maskSecretWords(inherited, context)).toBe(expected);
    expect(index.maskedLine(6)).toBe(expected);
    expect(index.maskedId(other)).toBe(id);
    const result: RuleResult = {
      passed: false, message: 'reported md5 only', ruleId: 'ECHO-WORDS', nodeId: child.id, level: 'warning', loc: child.loc,
    };
    expect(index.maskResult(result, other).nodeId).toBe(id);
    expect(index.maskResult(result, repeated).nodeId).toBe('authentication hash md5 **** ****');
  });

  test('reviewed SNMP full SR OS auth-only syntax still masks a keyword-shaped key', () => {
    const head = 'configure system security user "u1" snmp authentication md5';
    const outputs = coreOutputs('nokia-sros', `${head} secret privacy none`);
    expect(outputs.W).toBe(`${head} **** privacy ****`);
    expect(outputs.S).toBe(`${head} **** privacy ****`);
    expect(Object.values(outputs).some((result) => /\bsecret\b/.test(result))).toBeFalse();
  });

  test('reviewed SNMP short syntax requires unquoted command, auth and algorithm words', () => {
    for (const [lead, auth, sha] of [
      ['snmp-server user', '"auth"', 'sha'],
      ['snmp-server user', 'auth', '"sha"'],
      ['"snmp-server" user', 'auth', 'sha'],
      ['snmp-server "user"', 'auth', 'sha'],
    ] as const) {
      const head = `${lead} example-user example-group v3 encrypted`;
      const text = `${head} ${auth} ${sha} encrypted priv aes 128 ${S2}`;
      const outputs = coreOutputs('cisco-ios', text);
      const maskedAuth = auth === '"auth"' ? '"****"' : '****';
      const replacedAuth = auth === '"auth"' ? '"sfsecret-1"' : 'sfsecret-1';
      expect(outputs.S).toBe(`${head} ${maskedAuth} ${sha} encrypted **** aes 128 ****`);
      for (const path of ['T', 'O'] as const) expect([path, outputs[path]]).toEqual([path, `${head} ****`]);
      for (const path of ['W', 'L'] as const) expect([path, outputs[path]]).toEqual([path, `${head} ${auth} ${sha} encrypted priv aes 128 ****`]);
      for (const path of ['Z0', 'Z1'] as const) expect([path, outputs[path]]).toEqual([path, `${head} ${replacedAuth} ${sha} encrypted sfsecret-2 aes 128 sfsecret-3`]);
    }
  });

  test('reviewed SNMP embedded and privacy quotes retain the earlier spans', () => {
    const head = 'snmp-server user u1 g1 v3 encrypted';
    for (const [clause, strict, sanitised] of [
      ['a"u"th sha encrypted priv aes', '**** sha encrypted **** aes', 'sfsecret-1 sha encrypted sfsecret-2 aes'],
      ['auth sha encrypted "priv" aes', '**** sha encrypted "****" aes', 'sfsecret-1 sha encrypted "sfsecret-2" aes'],
      ['auth sha encrypted priv "aes"', '**** sha encrypted **** "aes"', 'sfsecret-1 sha encrypted sfsecret-2 "aes"'],
    ] as const) {
      const outputs = coreOutputs('cisco-ios', `${head} ${clause} 128 ${S2}`);
      expect(outputs.S).toBe(`${head} ${strict} 128 ****`);
      for (const path of ['Z0', 'Z1'] as const) expect([path, outputs[path]]).toEqual([path, `${head} ${sanitised} 128 sfsecret-3`]);
    }
  });

  test('reviewed SNMP long near-misses retain the inherited mask at the ambiguous word', () => {
    const header = 'configure\n system\n  security\n   user "u1"\n    snmp\n';
    const cases = [
      ['cisco-ios', 'authentication md5 secret privacy shutdown foo', 'authentication md5 secret', 'shutdown foo', 'shutdown foo'],
      ['cisco-ios', `authentication md5 secret privacy aes ${S2}`, 'authentication md5 secret', 'aes ****', 'aes sfsecret-2'],
      ['nokia-sros', `authentication "md5" secret privacy aes ${S2}`, 'authentication "md5" secret', 'aes ****', 'aes sfsecret-2'],
      ['cisco-ios', `"configure" snmpv3 add user u1 authentication md5 secret privacy sha ${S2}`, '"configure" snmpv3 add user u1 authentication md5 secret', 'sha ****', 'sha sfsecret-2'],
      ['extreme-exos', 'configure snmpv3 add user u1 authentication md5 secret privacy shutdown foo', 'configure snmpv3 add user u1 authentication md5 secret', 'shutdown foo', 'shutdown foo'],
      ['extreme-exos', `configure snmpv3 add user u1 authentication md5 secret privacy "des" ${S2}`, 'configure snmpv3 add user u1 authentication md5 secret', '"des" ****', '"des" sfsecret-2'],
      ['nokia-sros', `configure system security user "u1" snmp authentication "hash" md5 secret privacy des-key ${S2}`, 'configure system security user "u1" snmp authentication "hash" md5 secret', 'des-key ****', 'des-key sfsecret-2'],
      ['nokia-sros', `${header}     authentication md5 secret privacy des ${S2}`, `${header}     authentication md5 secret`, 'des ****', 'des sfsecret-2'],
    ] as const;
    for (const [vendor, text, head, words, replaced] of cases) {
      const outputs = coreOutputs(vendor, text);
      for (const path of ['W', 'S', 'L'] as const) expect([vendor, path, outputs[path]]).toEqual([vendor, path, `${head} **** ${words}`]);
      const sanitisedHead = head.replace('user "u1"\n', 'user "sfuser-1"\n');
      for (const path of ['Z0', 'Z1'] as const) expect([vendor, path, outputs[path]]).toEqual([vendor, path, `${sanitisedHead} sfsecret-1 ${replaced}`]);
    }
  });

  test('positional Net-SNMP and VOSS authentication values are numbers, with the privacy value independent', () => {
    const digits = '314159265358';
    for (const [vendor, head, value, privacy] of [
      ['cumulus-linux', 'createUser u1 SHA', digits, 'AES'],
      ['cumulus-linux', 'createUser -e 0x8000000001020304 u1 SHA-256', `"${digits}"`, 'AES-256'],
      ['cumulus-linux', 'createUser -e 0x8000000001020304 u1 SHA -m', digits, 'AES -l'],
      ['cumulus-linux', 'createUser u1 SHA', digits, 'AES-256-C'],
      ['extreme-voss', 'snmp-server user sample group example-group sha', digits, 'aes'],
      ['extreme-voss', 'snmp-server user sample group example-group sha', `"${digits}"`, 'aes'],
    ] as const) {
      const text = `${head} ${value} ${privacy} ${S2}`;
      const outputs = coreOutputs(vendor, text);
      expect(revealsIn(outputs, [digits, S2])).toEqual([]);
      const mask = value.startsWith('"') ? '"****"' : '****';
      const prefix = head.replace('0x8000000001020304', '****');
      for (const path of ['W', 'L'] as const) expect([path, outputs[path]]).toEqual([path, `${prefix} ${mask} ${privacy} ****`]);
      expect(outputs.S).toBe(`${prefix} ${mask} ${privacy.replace(' -l', ' ****')} ****`);
    }
  });

  test('SNMPv3 neighbouring commands keep noauth, group labels, and explicit formats visible', () => {
    const controls = [
      ['cisco-ios', 'snmp-server user u1 g1 v3 noauth'],
      ['extreme-voss', 'snmp-server user sample group 314159265358'],
      ['extreme-exos', 'configure snmpv3 add user u1 volatile'],
    ] as const;
    for (const [vendor, line] of controls) {
      const outputs = coreOutputs(vendor, line);
      for (const path of ['T', 'W', 'S', 'L', 'Z0', 'Z1'] as const) expect([path, outputs[path]]).toEqual([path, line]);
    }
    const terminal = coreOutputs('cisco-ios', 'enable secret encrypted');
    expect(terminal.W).toBe('enable secret ****');
    expect(revealsIn(terminal, ['encrypted'])).toEqual([]);
    const cli = `configure snmpv3 add user hex 70:71 engine-id 0801 authentication sha hex ${S1} privacy aes 128 localized-key ${S2}`;
    const slots = coreOutputs('extreme-exos', cli);
    expect(slots.S).toContain('add user hex 70:71 engine-id 0801');
    expect(revealsIn(slots, [S1, S2])).toEqual([]);
  });

  test('a localized Cisco digest and privacy cipher retain the storage flag and redactions', () => {
    const head = 'snmp-server user u1 g1 v3 encrypted';
    const digest = '01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF';
    const cipher = 'FE:DC:BA:98:76:54:32:10:FE:DC:BA:98:76:54:32:10';
    const cases = [[`auth md5 ${digest}`, '', ''], [`auth md5 ${digest} priv aes 128 ${cipher}`, ' priv aes 128 ****', ' priv aes 128 sfsecret-3']] as const;
    for (const [configuration, wordsSuffix, sanitisedSuffix] of cases) {
      const outputs = coreOutputs('cisco-ios', `${head} ${configuration}`);
      for (const path of ['W', 'L'] as const) expect([path, outputs[path]]).toEqual([path, `${head} auth md5 ****${wordsSuffix}`]);
      for (const path of ['Z0', 'Z1'] as const) expect([path, outputs[path]]).toEqual([path, `${head} sfsecret-1 md5 sfsecret-2${sanitisedSuffix}`]);
      expect(revealsIn(outputs, [digest, cipher])).toEqual([]);
    }
  });

  test('EXOS retains the older mask on a value beside an unsupported short privacy spelling', () => {
    const line = 'configure snmpv3 add user u1 authentication md5 secret priv access example-acl';
    expect(coreOutputs('extreme-exos', line).S).toBe('configure snmpv3 add user u1 authentication md5 secret **** access example-acl');
  });

  test('unrelated suffixes leave the earlier mask on an incomplete short privacy clause', () => {
    const head = 'snmp-server user u1 g1 v3 auth sha encrypted';
    for (const suffix of ['access example-acl', 'volatile']) {
      expect(coreOutputs('cisco-ios', `${head} priv ${suffix}`).S).toBe(`${head} **** ${suffix}`);
    }
  });
});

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
      // the word `priv` before the privacy key is syntax, no span
      expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual(['example-auth-key', 'example-priv-key']);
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
