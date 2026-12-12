// packages/core/test/secret-walk-forms.test.ts
//
// Statements the secret walk reads by what stands around them. Masking is security behaviour: a Junos
// `community` section written outside `snmp` is an SNMP community when a secret or an access statement
// stands below it, a bare secret keyword keeps its value below it when an annotation (`replace:`,
// `protect:`) stands before it, and a statement inside a deactivated block (`inactive:`) is masked like an
// active one, on every path a configuration line can leave by. The tree and the rules never hold a
// deactivated statement.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, RuleSet, SchemaAwareParser, SecretIndex, getVendor, maskSecretText, maskSecretWords, scan, secretValueOffset, type ConfigNode, type IRule, type RuleResult } from '../src';
import { maskSecretWordsIn } from '../src/engine/secrets/project';
import { isDetachedSnmpAccess } from '../src/engine/secrets/contexts';
import { SecretLines } from '../src/engine/secrets/secretIndex';
import { inactiveSectionOf } from '../src/parser/SchemaAwareParser';
import { K1, K2, coreOutputs, expectHiddenEverywhere, lineContextsOf, parsedDocument, revealsIn, type CorePath } from './helpers/every-path';

const junos = getVendor('juniper-junos');

/** A RADIUS server whose secret stands on a line of its own below `keyword`. */
const radius = (keyword: string): string =>
  `system {\n    radius-server {\n        192.0.2.1 {\n            ${keyword} {\n                ${K1};\n            }\n        }\n    }\n}`;

const COMMUNITY = `community ${K2} {\n    authentication-key ${K1};\n}`;
const POLICY_COMMUNITY = `policy-options {\n    community ${K2} {\n        authentication-key ${K1};\n    }\n}`;
const ROUTING_COMMUNITY = `policy-options {\n    community example-members {\n        members 64500:100;\n    }\n}`;
const INACTIVE_KEYWORD = radius('inactive: secret');
const INACTIVE_SYSTEM = `version 1.0;\ninactive: system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                ${K1};\n            }\n        }\n    }\n}`;

/** The secrets shown on the paths `paths`. */
const revealsOn = (text: string, secrets: readonly string[], paths: readonly CorePath[]): string[] =>
  revealsIn(coreOutputs('juniper-junos', text), secrets).filter((found) => paths.some((path) => found.startsWith(`${path}:`)));

const parse = (text: string): ConfigNode[] => new SchemaAwareParser({ vendor: junos }).parse(text);

/** A rule that reports every node it is given. */
const ECHO: IRule = {
  id: 'T-ECHO-WALK-FORMS',
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) => ({ passed: false, message: `${node.id} [${node.params.join('|')}]`, ruleId: 'T-ECHO-WALK-FORMS', nodeId: node.id, level: 'warning', loc: node.loc }),
};

const word = (text: string, start: number): { text: string; start: number; end: number; quoted: boolean } => ({ text, start, end: start + text.length, quoted: false });

/** A section node as the parser builds it in the brace layout. */
const section = (id: string, line: number, indent: number, blockDepth: number, children: ConfigNode[] = []): ConfigNode => ({
  id,
  type: 'section',
  rawText: `${' '.repeat(indent)}${id} {`,
  params: [id],
  words: [word(id, indent)],
  children,
  source: 'base',
  loc: { startLine: line, endLine: line },
  indent,
  blockDepth,
});

/** The tree of 0.19.1 for each deactivated shape: the statements outside the deactivated block. */
const TREES: readonly (readonly [string, ConfigNode[]])[] = [
  [INACTIVE_KEYWORD, [section('system', 0, 0, 0, [section('radius-server', 1, 4, 1, [section('192.0.2.1', 2, 8, 2)])])]],
  [
    INACTIVE_SYSTEM,
    [{ ...section('version 1.0', 0, 0, 0), rawText: 'version 1.0;', params: ['version', '1.0'], words: [word('version', 0), word('1.0', 8)] }],
  ],
];

/** The results of 0.19.1 for each deactivated shape: one per statement of its tree. */
const RESULTS: readonly RuleResult[][] = [
  [
    { passed: false, message: 'system [system]', ruleId: 'T-ECHO-WALK-FORMS', nodeId: 'system', level: 'warning', loc: { startLine: 0, endLine: 0 } },
    { passed: false, message: 'radius-server [radius-server]', ruleId: 'T-ECHO-WALK-FORMS', nodeId: 'radius-server', level: 'warning', loc: { startLine: 1, endLine: 1 } },
    { passed: false, message: '192.0.2.1 [192.0.2.1]', ruleId: 'T-ECHO-WALK-FORMS', nodeId: '192.0.2.1', level: 'warning', loc: { startLine: 2, endLine: 2 } },
  ],
  [{ passed: false, message: 'version 1.0 [version|1.0]', ruleId: 'T-ECHO-WALK-FORMS', nodeId: 'version 1.0', level: 'warning', loc: { startLine: 0, endLine: 0 } }],
];

describe('statements the secret walk reads by what stands around them', () => {
  test('a Junos community that holds a secret below it is an SNMP community wherever it stands', () => {
    expectHiddenEverywhere('juniper-junos', COMMUNITY, [K1, K2]);
    // inside routing policy the line paths hide it; the sanitiser's reading there is its own
    expect(revealsOn(POLICY_COMMUNITY, [K1, K2], ['T', 'W', 'S', 'L', 'M', 'N'])).toEqual([]);
    // an access statement below it says the same as a secret does
    for (const access of ['authorization read-only;', 'clients {\n        192.0.2.0/24;\n    }', 'view example-view;']) {
      expectHiddenEverywhere('juniper-junos', `community ${K2} {\n    ${access}\n}`, [K2]);
    }
    // a quoted name, a bare secret keyword over its value, and an annotation before the section
    expectHiddenEverywhere('juniper-junos', `community "${K2} ${K2}" {\n    authentication-key ${K1};\n}`, [K1, K2]);
    expectHiddenEverywhere('juniper-junos', `community ${K2} {\n    authentication-key {\n        ${K1};\n    }\n}`, [K1, K2]);
    expectHiddenEverywhere('juniper-junos', `protect: community ${K2} {\n    authentication-key ${K1};\n}`, [K1, K2]);
    expect(lineContextsOf(parsedDocument('juniper-junos', COMMUNITY)).get(0)).toEqual({ snmp: true, nested: false });
  });

  test('a detached access directive ends its first word at a space or the end of the ID', () => {
    const node = parsedDocument('juniper-junos', 'system { host-name example-leaf; }').firstStatement();
    if (!node) throw new Error('missing statement');
    for (const head of ['authorization', 'CLIENTS', 'view']) {
      for (const suffix of ['', ' example', '-other', '\tname', '\n', '\u00a0name', 's']) {
        const id = 'inactive: protect: ' + head + suffix;
        expect(isDetachedSnmpAccess({ ...node, id })).toBe(suffix === '' || suffix.startsWith(' '));
      }
    }
  });

  test('protected Junos secrets retain their source positions in either annotation order', () => {
    for (const mark of ['protect:', 'inactive: protect:', 'protect: inactive:']) {
      expectHiddenEverywhere('juniper-junos', `protect: snmp {\n    ${mark} community ${K2} { authorization read-only; }\n}`, [K2]);
    }
  });

  test('a first lookup by line indexes active and inactive statements once, in that order', () => {
    const doc = parsedDocument('juniper-junos', 'system {\n  inactive: domain-name example.net; host-name example-leaf;\n}');
    const index = SecretLines.of(doc);
    const onLine = index.nodesOn(1);
    expect(doc.inactive.map((node) => node.id)).toEqual(['inactive: domain-name example.net']);
    expect(onLine.map((node) => node.id)).toEqual(['host-name example-leaf', 'inactive: domain-name example.net']);
    expect(index.nodesOn(1)).toBe(onLine);
    expect(index.nodes).toEqual([...doc.statements(), ...doc.inactive]);
    expect(index.nodesOn(0)).toEqual(doc.statements().filter((node) => node.loc.startLine === 0));
    expect(index.nodesOn(2)).toEqual([]);
  });

  test('a standalone Junos community with only detached access children is read like its active twin', () => {
    for (const access of ['authorization read-only;', 'clients { 192.0.2.0/24; }', 'view example-view;']) {
      const active = `community ${K1} {\n    ${access}\n}`;
      const text = `community ${K1} {\n    inactive: ${access}\n}`;
      const doc = parsedDocument('juniper-junos', text);
      expect(doc.inactive).toHaveLength(1);
      const child = doc.inactive[0];
      const parent = doc.roots[0];
      if (!child || !parent) throw new Error('missing parsed community or detached access');
      expect(inactiveSectionOf(child)).toBe(parent);
      expect(doc.parentOf(child)).toBeUndefined();
      expect(parent.children).toEqual([]);
      const index = SecretIndex.of(doc);
      expect(index.lineContext(0)).toEqual({ snmp: true, nested: false });
      expect(index.lineContext(1)).toEqual({ snmp: true, nested: true });
      expect(index.lineSpans(0)).toEqual(SecretIndex.of(parsedDocument('juniper-junos', active)).lineSpans(0));
      expect(index.lineSpans(0)).toEqual([{ start: 10, end: 25, kind: 'community' }]);
      expect(index.maskedLine(0)).toBe('community **** {');
      expect(revealsIn(coreOutputs('juniper-junos', text), [K1])).toEqual([]);
      const results = scan(text, { vendor: junos, rules: new RuleSet([ECHO]), suppressions: false }).results;
      expect(results.map((result) => [result.nodeId, result.loc?.startLine])).toEqual([['community ****', 0]]);
    }
  });

  test('standalone communities retain detached evidence alongside active siblings', () => {
    for (const body of ['inactive: authorization read-only; description example;', 'inactive: authentication-key example;', '\n  protect: inactive: authorization read-only;\n  description example;\n']) {
      expectHiddenEverywhere('juniper-junos', `community ${K1} { ${body} }`, [K1]);
    }
  });

  test('detached evidence reaches the standalone root across nested and annotated blocks', () => {
    expectHiddenEverywhere('juniper-junos', `community ${K1} { routing-instance example { inactive: clients { 192.0.2.1; } } }`, [K1]);
    expectHiddenEverywhere('juniper-junos', `replace: community ${K1} { inactive: authorization read-only; }`, [K1]);
  });

  test('compact Junos values after opening braces and semicolons stay masked', () => {
    expectHiddenEverywhere('juniper-junos', `snmp { community-name ${K1}; }`, [K1]);
    expectHiddenEverywhere('juniper-junos', `snmp { location lab; community-name ${K1}; }`, [K1]);
    expectHiddenEverywhere('juniper-junos', `security { ike { ike-key ${K1} { pre-shared-key ascii-text ${K2}; } } }`, [K1, K2]);
  });

  test('compact protected Junos values are masked on the original line', () => {
    expectHiddenEverywhere('juniper-junos', `snmp { protect: community-name ${K1}; }`, [K1]);
    expectHiddenEverywhere('juniper-junos', `security { ike { protect: ike-key ${K1} { pre-shared-key ascii-text ${K2}; } } }`, [K1, K2]);
  });

  test('detached access keeps stock community spellings and actual routing-policy labels', () => {
    const stock = 'community public {\n    inactive: authorization read-only;\n}';
    const index = SecretIndex.of(parsedDocument('juniper-junos', stock));
    expect(index.lineContext(0)).toEqual({ snmp: true, nested: false });
    expect(index.maskedLine(0)).toBe('community public {');
    expect(index.lineSpans(0)).toEqual([]);
    const stockOutputs = coreOutputs('juniper-junos', stock);
    expect(stockOutputs.Z0).toBe(stock);
    expect(stockOutputs.Z1).toBe(stock);

    const policy = `policy-options {\n    community ${K1} {\n        inactive: authentication-key ${K2};\n        inactive: authorization read-only;\n        members 64500:100;\n    }\n}`;
    const doc = parsedDocument('juniper-junos', policy);
    const parent = doc.roots[0]?.children[0];
    expect(parent?.id).toBe(`community ${K1}`);
    expect(doc.inactive.map((node) => inactiveSectionOf(node))).toEqual([parent, parent]);
    expect(doc.inactive.map((node) => node.loc.startLine)).toEqual([2, 3]);
    const policyIndex = SecretIndex.of(doc);
    expect(policyIndex.lineContext(1)).toEqual({ nested: true });
    expect(policyIndex.lineContext(2)).toEqual({ nested: true });
    expect(policyIndex.lineSpans(2)).toEqual([{ start: 37, end: 53, kind: 'value' }]);
    expect(policyIndex.maskedLine(1)).toBe(`    community ${K1} {`);
    expect(policyIndex.maskedLine(4)).toBe('        members 64500:100;');
    const outputs = coreOutputs('juniper-junos', policy);
    expect(Object.values(outputs).every((out) => out.includes(K1))).toBe(true);
    expect(revealsIn(outputs, [K2])).toEqual([]);
  });

  test('a routing-policy community without a secret below it stays shown', () => {
    const outputs = coreOutputs('juniper-junos', ROUTING_COMMUNITY);
    for (const path of ['W', 'M', 'N', 'Z0'] as const) {
      for (const shown of ['example-members', '64500:100']) expect([path, shown, outputs[path].includes(shown)]).toEqual([path, shown, true]);
    }
    expect([...lineContextsOf(parsedDocument('juniper-junos', ROUTING_COMMUNITY)).values()].some((context) => context.snmp === true)).toBe(false);
  });

  test('an annotated bare keyword reads its value below it', () => {
    expectHiddenEverywhere('juniper-junos', radius('replace: secret'), [K1]);
    expectHiddenEverywhere('juniper-junos', radius('protect: secret'), [K1]);
    // the line of the value is all part of the keyword's value
    expect(lineContextsOf(parsedDocument('juniper-junos', radius('protect: secret'))).get(4)).toEqual({ nested: true, whole: true });
  });

  test('a value inside a deactivated block is masked', () => {
    for (const text of [INACTIVE_KEYWORD, INACTIVE_SYSTEM]) {
      expect(revealsOn(text, [K1], ['T', 'W', 'S', 'O', 'L', 'Z0', 'Z1'])).toEqual([]);
      expectHiddenEverywhere('juniper-junos', text, [K1]);
    }
    expect(lineContextsOf(parsedDocument('juniper-junos', INACTIVE_KEYWORD)).get(4)).toEqual({ nested: true, whole: true });
    expect(lineContextsOf(parsedDocument('juniper-junos', INACTIVE_SYSTEM)).get(5)).toEqual({ nested: true, whole: true });
    // a deactivated block inside a deactivated block, a value quoted over lines in one, and a community in one
    expectHiddenEverywhere('juniper-junos', `inactive: system {\n    inactive: radius-server {\n        192.0.2.1 {\n            secret {\n                ${K1};\n            }\n        }\n    }\n}`, [K1]);
    expectHiddenEverywhere('juniper-junos', `system {\n    inactive: radius-server {\n        192.0.2.1 {\n            secret "${K2}\n${K2}\n${K1}"; port 1812;\n        }\n    }\n}`, [K1, K2]);
    expectHiddenEverywhere('juniper-junos', `snmp {\n    inactive: community ${K2} {\n        authorization read-only;\n    }\n}`, [K2]);
  });

  test('a deactivated statement is read in the section it was written in', () => {
    // a community deactivated inside `snmp` is an SNMP community, with or without a block
    const snmp = `snmp {\n    location example-lab;\n    inactive: community ${K2};\n    inactive: trap-group example-group {\n        targets {\n            192.0.2.9;\n        }\n    }\n}`;
    expectHiddenEverywhere('juniper-junos', snmp, [K2]);
    expect(revealsOn(snmp, [K2], ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'])).toEqual([]);
    expect(lineContextsOf(parsedDocument('juniper-junos', snmp)).get(2)).toEqual({ snmp: true, nested: true });
    expectHiddenEverywhere('juniper-junos', `snmp {\n    v3 {\n        inactive: community ${K2} {\n            security-name example-name;\n        }\n    }\n}`, [K2]);
    // a key deactivated deep inside a section is nested there
    const ospf = `protocols {\n    ospf {\n        area 0.0.0.0 {\n            interface ge-0/0/0.0 {\n                inactive: authentication-key ${K1};\n                inactive: authentication {\n                    md5 1 key ${K2};\n                }\n            }\n        }\n    }\n}`;
    expectHiddenEverywhere('juniper-junos', ospf, [K1, K2], ['ge-0/0/0.0']);
    expect(revealsOn(ospf, [K1, K2], ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'])).toEqual([]);
    expect(lineContextsOf(parsedDocument('juniper-junos', ospf)).get(4)).toEqual({ nested: true });
    // below a section that is all part of a secret value, it is part of that value too
    const whole = `system {\n    secret {\n        example-section {\n            inactive: ${K1};\n        }\n    }\n}`;
    expectHiddenEverywhere('juniper-junos', whole, [K1]);
    expect(lineContextsOf(parsedDocument('juniper-junos', whole)).get(3)).toEqual({ nested: true, whole: true });
    // a value quoted over lines from a deactivated statement runs on as from an active one, closed or not:
    // the lines after it stand in the tree, and are masked to the value's close or the section's end
    for (const rest of [`${K2}";\n            port 1812;`, `${K2};\n            port 1812;`]) {
      const quoted = `system {\n    radius-server {\n        192.0.2.1 {\n            inactive: secret "${K1}\n            ${rest}\n        }\n    }\n}`;
      expectHiddenEverywhere('juniper-junos', quoted, [K1, K2]);
      expect(revealsOn(quoted, [K1, K2], ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'])).toEqual([]);
      expect(lineContextsOf(parsedDocument('juniper-junos', quoted)).get(4)).toEqual({ nested: true, whole: true });
    }
    // at the top level it is read from the top level
    expect(lineContextsOf(parsedDocument('juniper-junos', INACTIVE_SYSTEM)).get(1)).toEqual({ nested: false });
  });

  test('a detached lexical child receives the bare secret scope of its actual parent', () => {
    const braced = `system {\n    secret {\n        inactive: ${K1};\n    }\n    login { user example-account; }\n}`;
    const unbraced = `system {\n    secret\n    inactive: ${K1};\n}`;
    for (const [input, sectionId] of [[braced, 'secret'], [unbraced, 'system']] as const) {
      const doc = parsedDocument('juniper-junos', input);
      const child = doc.inactive[0];
      const parent = doc.statements().find(({ id }) => id === sectionId);
      if (!child || !parent) throw new Error('missing parsed source parent or detached child');
      expect(inactiveSectionOf(child)).toBe(parent);
      expect(doc.parentOf(child)).toBeUndefined();
      expect(parent.children).not.toContain(child);
      const index = SecretIndex.of(doc);
      const outputs = coreOutputs('juniper-junos', input);
      const paths: readonly CorePath[] = ['T', 'W', 'S', 'O', 'L'];
      if (input === unbraced) {
        expect(index.lineContext(2)).toEqual({ nested: true });
        expect(index.lineSpans(2)).toEqual([]);
        expect(paths.every((path) => outputs[path].includes(K1))).toBe(true);
      } else {
        expect(index.lineContext(1)).toEqual({ nested: true });
        expect(index.lineContext(2)).toEqual({ nested: true, whole: true });
        expect(SecretLines.of(doc).scopeOf(child)?.continued).toBe(true);
        expect(index.lineSpans(2)).toEqual([{ start: 18, end: 33, kind: 'value', whole: true }]);
        expect(index.maskedLine(2)).toBe('        inactive: ****;');
        expect(paths.every((path) => !outputs[path].includes(K1))).toBe(true);
        expect(paths.every((path) => outputs[path].includes('inactive:'))).toBe(true);
        const results = scan(input, { vendor: junos, rules: new RuleSet([ECHO]), suppressions: false }).results;
        expect(results.map((result) => [result.nodeId, result.loc?.startLine])).toEqual([
          ['system', 0], ['secret', 1], ['login', 4], ['user example-account', 4],
        ]);
      }
      expect(outputs.M).not.toContain(K1);
      expect(outputs.N).not.toContain(K1);
    }
    const active = braced.replace('inactive: ', '');
    expect(SecretIndex.of(parsedDocument('juniper-junos', active)).lineContext(2)).toEqual({ nested: true, whole: true });
    expectHiddenEverywhere('juniper-junos', active, [K1]);
  });

  test('only the parser-owned marker is readable when whole data repeats its spelling', () => {
    const raw = `        inactive: inactive: ${K1};`;
    const doc = parsedDocument('juniper-junos', `system {\n    secret {\n${raw}\n    }\n}`);
    const index = SecretIndex.of(doc);
    const context = index.lineContext(2);
    expect(context).toEqual({ nested: true, whole: true });
    expect(Reflect.ownKeys(context)).toEqual(['nested', 'whole']);
    expect(Object.isFrozen(context)).toBe(true);
    const spans = index.lineSpans(2);
    expect(spans).toEqual([
      { start: 18, end: 27, kind: 'value', whole: true },
      { start: 28, end: 43, kind: 'value', whole: true },
    ]);
    expect(Object.isFrozen(spans)).toBe(true);
    expect(spans.every(Object.isFrozen)).toBe(true);
    expect(secretValueOffset(raw, context)).toBe(18);
    expect(maskSecretText(raw, context)).toBe('        inactive: **** ****;');
    expect(maskSecretWords(raw, context)).toBe('        inactive: **** ****;');
    expect(index.maskedLine(2)).toBe('        inactive: **** ****;');
    expect(maskSecretWords(raw, { ...context })).toBe('        **** **** ****;');
    expect(maskSecretWords(raw.replace(K1, K2), context)).toBe('        **** **** ****;');
    const snmp = `snmp-server user u1 g1 v3 auth sha ${K2} priv des priv`;
    const [marked, privacy] = maskSecretWords(`${raw}\n${snmp}`, context).split('\n');
    expect(marked).toBe('        inactive: **** ****;');
    expect(privacy).toBe(maskSecretWords(snmp, { ...context }));
    expect(privacy?.match(/\bpriv\b/g)).toHaveLength(1);
    expect(privacy?.endsWith('****')).toBe(true);
  });

  test('an empty detached block keeps its parser marker without a credential span', () => {
    const raw = '        inactive: {}';
    const doc = parsedDocument('juniper-junos', `system {\n    secret {\n${raw}\n    }\n}`);
    const index = SecretIndex.of(doc);
    expect(doc.inactive).toHaveLength(1);
    expect(index.lineSpans(2)).toEqual([]);
    const context = index.lineContext(2);
    expect(context).toEqual({ nested: true, whole: true });
    expect(index.maskedLine(2)).toBe(raw);
    expect(maskSecretWordsIn(raw, [context, {}], [new Set(['inactive'])])).toBe(raw);
  });

  test('deactivation coordinates are relative to the original CRLF line at a nonzero start', () => {
    for (const marker of ['inactive:', 'INACTIVE:']) {
      const text = `system {\r\n    secret {\r\n        ${marker} ${K1};\r\n    }\r\n}\r\n`;
      const parser = new SchemaAwareParser({ vendor: junos, startLine: 80 });
      const doc = ConfigDocument.from({
        roots: parser.parse(text), text, vendor: junos, inputFormat: parser.getInputFormat(), inactive: parser.getInactive(), startLine: 80,
      });
      const index = SecretIndex.of(doc);
      expect(SecretLines.of(doc).deactivationMarker(82)).toEqual(marker === 'inactive:' ? [8, 17] : undefined);
      expect(index.maskedLine(82)).toBe(marker === 'inactive:' ? '        inactive: ****;' : '        **** ****;');
      expect(index.lineSpans(82).at(-1)).toEqual({ start: 18, end: 33, kind: 'value', whole: true });
    }
  });

  test('an uppercase literal in a detached whole block is still a value', () => {
    const text = `system {\n    secret {\n        inactive: example-block {\n            INACTIVE: ${K1};\n        }\n    }\n}`;
    const doc = parsedDocument('juniper-junos', text);
    const lines = SecretLines.of(doc);
    expect(lines.deactivationMarker(2)).toEqual([8, 17]);
    expect(lines.deactivationMarker(3)).toBeUndefined();
    expect(SecretIndex.of(doc).maskedLine(3)).toBe('            **** ****;');
  });

  test('a detached block keeps the bare parent scope through compact and multiline descendants', () => {
    for (const body of [`inactive: example-block { ${K1}; }`, `inactive: example-block {\n            ${K1};\n        }`]) {
      const text = `system {\n    secret {\n        ${body}\n    }\n}`;
      const doc = parsedDocument('juniper-junos', text);
      const block = doc.inactive[0];
      const leaf = block?.children[0];
      if (!block || !leaf) throw new Error('missing parsed detached block or child');
      expect(inactiveSectionOf(block)).toBe(doc.roots[0]?.children[0]);
      expect(doc.inactive).toEqual([block]);
      const lines = SecretLines.of(doc);
      expect(lines.scopeOf(block)).toMatchObject({ nested: true, whole: true, continued: true });
      expect(lines.scopeOf(leaf)).toMatchObject({ nested: true, whole: true, continued: true });
      const index = SecretIndex.of(doc);
      expect(index.maskedLine(leaf.loc.startLine)).not.toContain(K1);
      expect(index.maskedLine(block.loc.startLine)).toContain('inactive:');
    }
  });

  test('the parser keeps the deactivated statements beside the tree', () => {
    const parser = new SchemaAwareParser({ vendor: junos });
    parser.parse(INACTIVE_KEYWORD);
    expect(parser.getInactive().map((node) => [node.id, node.type, node.loc.startLine, node.children.map((child) => [child.id, child.loc.startLine])])).toEqual([
      ['inactive: secret', 'section', 3, [[K1, 4]]],
    ]);
    parser.parse(`system {\n    inactive: host-name r1;\n    services {\n        inactive: telnet;\n        ssh;\n    }\n}\ninactive: snmp {\n    {\n        location lab;\n    }\n}`);
    // in line order, each with the statements of its block, also below a brace that holds no statement
    expect(parser.getInactive().map((node) => [node.id, node.loc.startLine, node.children.map((child) => child.id)])).toEqual([
      ['inactive: host-name r1', 1, []],
      ['inactive: telnet', 3, []],
      ['inactive: snmp', 7, ['location lab']],
    ]);
    // each parse starts again, and a vendor without the mark has none
    parser.parse('system {\n    host-name r1;\n}');
    expect(parser.getInactive()).toEqual([]);
    const ios = new SchemaAwareParser({ vendor: getVendor('cisco-ios') });
    ios.parse('inactive: hostname r1\nhostname r2\n');
    expect(ios.getInactive()).toEqual([]);
    const none = ConfigDocument.of(parse('version 1.0;'));
    expect(none.inactive).toEqual([]);
    // one shared list, which no caller can change
    expect(none.inactive).toBe(ConfigDocument.of(parse('version 1.0;')).inactive);
    expect(Object.isFrozen(none.inactive)).toBe(true);
    const doc = parsedDocument('juniper-junos', INACTIVE_SYSTEM);
    expect(doc.inactive.map((node) => node.id)).toEqual(['inactive: system']);
    expect(doc.statements().map((node) => node.id)).toEqual(['version 1.0']);
  });

  test('the tree and the rules see no deactivated statement', () => {
    TREES.forEach(([text, tree], i) => {
      expect(parse(text)).toEqual(tree);
      expect(scan(text, { vendor: junos, rules: new RuleSet([ECHO]), suppressions: false }).results).toEqual(RESULTS[i] ?? []);
    });
  });

  test('a document built from nodes alone reads as at 0.19.1', () => {
    // no deactivated statements, so no context on their lines
    const index = SecretIndex.of(ConfigDocument.of(parse(INACTIVE_KEYWORD)));
    expect(INACTIVE_KEYWORD.split('\n').map((_, line) => index.lineContext(line))).toEqual([{ nested: false }, { nested: true }, { nested: true }, {}, {}, {}, {}, {}, {}]);
  });
});
