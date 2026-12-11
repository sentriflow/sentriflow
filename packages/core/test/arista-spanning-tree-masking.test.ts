import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SecretIndex, getVendor } from '../src';
import { parsedDocument } from './helpers/every-path';

const eos = 'arista-eos';
const mode = 'spanning-tree mode mstp';
const login = 'aaa authentication login default local';
const mac = 'ip virtual-router mac-address 02:00:00:00:00:01';
const marker = 'example-spanning-tree-value';

describe('Arista spanning-tree masking in copied configurations', () => {
  test.each([
    ['password AAA ' + marker, 'password **** ****'],
    ['password\n  ' + marker, '  ****'],
  ])('masks source lines in a copy that omits virtual roots (%j)', (body, expected) => {
    const text = [mode, body].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
    const copy = ConfigDocument.from({ roots, text, vendor: original.vendor });

    expect(SecretIndex.of(copy).maskedLine(text.split('\n').length - 1)).toBe(expected);
  });

  test('masks values quoted or listed in a finding on the retained header', () => {
    const command = 'ip ospf authentication-key ' + marker;
    const text = [mode, command].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor });
    const header = copy.firstStatement();
    if (!header) throw new Error('missing spanning-tree statement');

    const finding = SecretIndex.of(copy).maskResult({
      ruleId: 'T-SPANNING-TREE-HEADER', passed: false, level: 'warning', nodeId: header.id, loc: header.loc,
      message: 'Review "' + marker + '"', remediation: 'Replace ' + command,
    }, header);
    expect(JSON.stringify(finding)).not.toContain(marker);
    expect(finding.remediation).toContain('ip ospf authentication-key');
  });

  test('retains the uncertainty consulted by older rule helpers on a clipped source-less copy', () => {
    const text = ['interface Ethernet1', '  shutdown', mode, 'password all'].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.loc.startLine >= 2));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 2 });
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');

    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedId(password)).toBe('password ****');
  });
});

describe('Arista flat hostname boundaries', () => {
  test.each([login, 'AAA\tAUTHENTICATION login default LOCAL', mode, mac, 'ip virtual-router mac-address 0011.2233.4455', 'spanning-tree mode rstp', 'spanning-tree mode backup', 'SPANNING-TREE\tMODE rapid-pvst', 'spanning-tree mode none'])(
    '%s leaves a sole flat hostname at top level', (setting) => {
      const doc = parsedDocument(eos, [setting, 'hostname example-leaf', 'interface Ethernet1'].join('\r\n'));
      const [header, host, port] = doc.statements();
      if (!header || !host || !port) throw new Error('missing statement');
      expect(doc.topLevel()).toEqual([header, host, port]);
      expect(header.children).toEqual([]);
      expect(doc.parentOf(host)?.type).toBe('virtual_root');
      expect(doc.lineTable()?.statementAt(1)).toBe(host);
    },
  );

  test.each([
    [mode, '  hostname example-leaf'],
    [login, '  hostname example-leaf'],
    [login + ' group tacacs+', 'hostname example-leaf'],
    ['aaa authentication login console local', 'hostname example-leaf'],
    ['aaa authorization exec default local', 'hostname example-leaf'],
    [mode, 'hostname example-leaf', '  password ' + marker],
    [mode, 'hostname example-leaf', 'password ' + marker],
    ['ip virtual-router address 192.0.2.1', 'hostname example-leaf'],
    ['ip virtual-router mac-address 02:00:00:00:00', 'hostname example-leaf'],
    [mac, 'hostname example-leaf', 'password ' + marker],
    ['spanning-tree mst configuration', 'hostname example-leaf'],
    ['spanning-tree mode mstp extra', 'hostname example-leaf'],
  ])('retains ambiguous bodies after %s', (...lines) => {
    const doc = parsedDocument(eos, lines.join('\n'));
    expect(doc.firstStatement()?.children[0]?.id).toBe('hostname example-leaf');
  });

  test.each([mode, mac, login])('groups repeated flat hostnames after %s in source order', (setting) => {
    const lines = [setting, 'hostname leaf-1', 'HOSTNAME leaf-2', 'hostname leaf-3', 'interface Ethernet1'];
    const doc = parsedDocument(eos, lines.join('\n'));
    expect(doc.topLevel().map((node) => node.id)).toEqual(lines);
    expect(doc.roots[1]).toMatchObject({ type: 'virtual_root', loc: { startLine: 1, endLine: 3 } });
    expect(doc.roots[1]?.children).toEqual(doc.topLevel().slice(1, 4));
    expect(doc.firstStatement()?.children).toEqual([]);
  });

  test.each([
    [mode, 'password AAA '], [mode, '  password AAA '],
    [login, 'password AAA '], [login, '  password AAA '],
  ])('keeps a mixed body after %s containing %s on a copied header', (header, prefix) => {
    const text = [header, 'hostname leaf-1', 'hostname leaf-2', prefix + marker].join('\n');
    const original = parsedDocument(eos, text);
    const roots = structuredClone(original.roots.filter((node) => node.type !== 'virtual_root'));
    const copy = ConfigDocument.from({ roots, text, vendor: original.vendor });
    expect(copy.firstStatement()?.children[0]?.id).toBe('hostname leaf-1');
    expect(SecretIndex.of(copy).maskedLine(3)).not.toContain(marker);
  });

  test.each([mode, mac, login])('keeps masking context after %s and an explicit exit', (header) => {
    const lines = [header, 'hostname leaf-1', 'hostname leaf-2', 'exit', 'password AAA ' + marker];
    const original = parsedDocument(eos, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.children.length));
    const copy = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 1, text: lines.slice(1).join('\n') });
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');
    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedLine(4)).toBe('password **** ****');
  });

  test.each([mode, mac, login])('editing names after %s agrees with a full parse', (setting) => {
    const parser = new IncrementalParser({ vendor: getVendor(eos) });
    const lines = [setting, 'hostname example-leaf', 'interface Ethernet1', 'interface Ethernet2'];
    const edits = [
      lines, lines.toSpliced(2, 0, 'hostname leaf-2'), lines.toSpliced(2, 0, 'hostname leaf-2', 'password AAA ' + marker),
      lines.toSpliced(2, 0, 'hostname leaf-2'), lines, lines.toSpliced(2, 0, 'password AAA ' + marker), lines,
      lines.toSpliced(2, 0, '  password ' + marker), lines, lines.with(1, 'password all'), lines,
    ];
    for (const [index, edit] of edits.entries()) {
      const text = edit.join('\n');
      expect(parser.parseDocument('example', text, index + 1).roots).toEqual(parsedDocument(eos, text).roots);
    }
  });
});
