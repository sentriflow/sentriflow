import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SchemaAwareParser, SecretIndex, getVendor, scan, type IRule } from '../src';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const eos = 'arista-eos';
const vendor = getVendor(eos);
const marker = 'example-q92rm';
const key = 'ntp authentication-key 7 md5 ' + marker;
const profile = 'ntp serve ssl profile example-nts';
const settings = [
  'ntp authenticate',
  key,
  'ntp local',
  'ntp local stratum 4',
  'ntp local-interface vrf BLUE Vlan25',
  'NTP\tSERVER vrf BLUE 192.0.2.41 prefer key 7',
  'ntp trusted-key 7',
  'ntp serve all',
];

describe('Arista NTP settings', () => {
  test.each(settings)('%s ends an interface and has no body', (setting) => {
    for (const indent of ['', '   ']) {
      const text = ['interface Ethernet1', indent + 'shutdown', setting, 'hostname example-leaf'].join(indent ? '\r\n' : '\n');
      const doc = parsedDocument(eos, text);
      const [port, shutdown, header, host] = doc.statements();
      if (!port || !shutdown || !header || !host) throw new Error('missing statement');
      expect(doc.parentOf(shutdown)).toBe(port);
      expect(doc.topLevel()).toEqual([port, header, host]);
      expect(header).toMatchObject({ type: 'section', children: [], blockDepth: 0, loc: { startLine: 2, endLine: 2 } });
      expect(doc.lineTable()?.statementAt(2)).toBe(header);
      expect(doc.lineTable()?.statementAt(3)).toBe(host);
      expect(doc.parentOf(host)?.type).toBe('virtual_root');
      expect(host.placedBy).toBeUndefined();
      expect(doc.uncertainTopLevel(host)).toBe(false);
      expect(doc.hierarchy()).toBe(indent ? 'indentation' : 'schema');
    }
  });

  test.each(['ntp serve', profile])('%s stays under an indented interface', (command) => {
    const text = ['interface Vlan25', '  ' + command, '  shutdown', 'ntp serve all', 'hostname example-leaf'].join('\n');
    const doc = parsedDocument(eos, text);
    const [port, serve, shutdown, global, host] = doc.statements();
    if (!port || !serve || !shutdown || !global || !host) throw new Error('missing statement');
    expect(doc.topLevel()).toEqual([port, global, host]);
    expect(port.children).toEqual([serve, shutdown]);
    for (const child of port.children) {
      expect(child.type).toBe('command');
      expect(child.placedBy).toBeUndefined();
      expect(doc.parentOf(child)).toBe(port);
      expect(doc.lineTable()?.statementAt(child.loc.startLine)).toBe(child);
    }
  });

  test('an explicit boundary leaves the next statement at the root', () => {
    for (const end of ['!', 'exit']) {
      const doc = parsedDocument(eos, ['ntp serve all', end, 'hostname example-leaf'].join('\r\n'));
      const host = doc.topLevel().at(-1);
      if (!host) throw new Error('missing hostname');
      expect(host.id).toBe('hostname example-leaf');
      expect(doc.lineTable()?.statementAt(2)).toBe(host);
      expect(doc.uncertainTopLevel(host)).toBe(false);
    }
  });

  test('a flat serving fragment still masks quoted values in a finding on its header', () => {
    for (const command of ['ntp serve', profile]) {
      const doc = parsedDocument(eos, ['interface Vlan25', command, 'password ' + marker].join('\n'));
      const node = doc.byFirstWord('ntp')[0];
      if (!node) throw new Error('missing NTP statement');
      const result = SecretIndex.of(doc).maskResult({
        ruleId: 'T-SERVE', passed: false, level: 'warning', nodeId: node.id, loc: node.loc,
        message: 'Review "' + marker + '"', remediation: 'Replace "' + marker + '"',
      }, node);
      expect(JSON.stringify(result)).not.toContain(marker);
    }
  });

  test('only the documented positive forms change scope', () => {
    for (const other of ['serve all extra', 'serve ssl profile', 'serve unknown', 'server-group example', 'server', 'locality', 'authenticate extra']) {
      const doc = parsedDocument(eos, 'interface Ethernet1\nntp ' + other + '\nhostname example-leaf');
      expect(doc.topLevel().at(-1)?.children[0]?.id).toBe('hostname example-leaf');
    }
    const commands = ['no ntp serve', 'default ntp serve', 'no ntp serve all', 'shutdown'];
    const doc = parsedDocument(eos, ['interface Ethernet1', ...commands].join('\n'));
    expect(doc.firstStatement()?.children.map((node) => node.id)).toEqual(commands);
    const nested = parsedDocument(eos, 'interface Ethernet1\n  ntp server 192.0.2.44\n  shutdown');
    expect(nested.firstStatement()?.children.map((node) => node.type)).toEqual(['command', 'command']);
  });

  test('authentication keys, detached passwords and suppressions retain their scopes', () => {
    const text = ['interface Ethernet1', '  ntp serve', '  ' + profile, '  shutdown', ...settings, 'password AAA example-p9q2m',
      '! sentriflow-disable-next-line T-HOST', 'hostname example-leaf'].join('\n');
    const rule: IRule = {
      id: 'T-HOST',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => node.id.startsWith('hostname ') ? {
        passed: false, ruleId: 'T-HOST', level: 'warning', loc: node.loc, nodeId: node.id, message: 'Review host',
      } : [],
    };
    const { document, results, suppressed, directiveWarnings } = scan(text, { vendor, rules: { forVendor: () => [rule] } });
    expect(document?.topLevel().at(-1)?.id).toBe('hostname example-leaf');
    expect(results).toHaveLength(0);
    expect(suppressed).toHaveLength(1);
    expect(directiveWarnings).toEqual([]);
    expectHiddenEverywhere(eos, text, [marker, 'example-p9q2m']);
  });

  test('copied statements keep the lexical scope with and without the key header', () => {
    const lines = [key, 'hostname example-switch', 'description ' + marker, 'password AAA example-p9q2m'];
    const text = lines.join('\r\n');
    for (const origin of [0, 31]) {
      const roots = new SchemaAwareParser({ vendor, startLine: origin }).parse(text);
      for (const keepHeader of [true, false]) {
        const copy = roots.filter((node) => keepHeader || node.children.length);
        const first = copy[0]?.loc.startLine;
        if (first !== origin + (keepHeader ? 0 : 1)) throw new Error('unexpected excerpt');
        for (const source of [undefined, lines.slice(first - origin).join('\r\n')]) {
          const doc = ConfigDocument.from({ roots: structuredClone(copy), text: source, startLine: first });
          const host = doc.byFirstWord('hostname')[0];
          const password = doc.byFirstWord('password')[0];
          const parent = doc.roots.find((node) => node.children.length);
          if (!parent || !host || !password) throw new Error('missing excerpt statements');
          const index = SecretIndex.of(doc);
          expect(index.maskedId(password)).not.toContain('example-p9q2m');
          if (source) expect(index.maskedLine(origin + 3)).not.toContain('example-p9q2m');
          const result = index.maskResult({
            ruleId: 'T-CHILD', passed: false, level: 'warning', nodeId: host.id, loc: host.loc,
            message: 'Review ' + marker, remediation: 'Replace ' + marker,
          }, parent);
          expect(JSON.stringify(result)).not.toContain(marker);
        }
      }
    }
  });

  test('edits between global and per-interface forms match a full parse', () => {
    const port = ['interface Ethernet2', '  description example-port'];
    const lines = [...port, ...port, 'interface Vlan25', '  ntp serve', '  shutdown', key, 'password AAA example-p9q2m', ...port, ...port];
    for (const edit of [lines.with(5, '  ' + profile), lines.with(5, 'ntp serve all'), lines.with(7, 'ntp serve'), lines.toSpliced(5, 0, '!')]) {
      const parser = new IncrementalParser();
      parser.parseDocument(eos, lines.join('\n'), 1, vendor);
      const text = edit.join('\n');
      const updated = parser.parseDocument(eos, text, 2, vendor);
      const full = parsedDocument(eos, text);
      expect(updated.roots).toEqual(full.roots);
      const index = SecretIndex.of(updated);
      const expected = SecretIndex.of(full);
      for (const [i] of edit.entries()) expect(index.maskedLine(i)).toBe(expected.maskedLine(i));
    }
  });
});
