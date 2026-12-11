import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SecretIndex, getVendor } from '../src';
import { parsedDocument } from './helpers/every-path';

const eos = 'arista-eos';
const mode = 'spanning-tree mode mstp';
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

describe('Arista spanning-tree mode boundaries', () => {
  test.each([mode, 'spanning-tree mode rstp', 'spanning-tree mode backup', 'SPANNING-TREE\tMODE rapid-pvst', 'spanning-tree mode none'])(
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
    [mode, 'hostname example-leaf', '  password ' + marker],
    [mode, 'hostname example-leaf', 'password ' + marker],
    ['spanning-tree mst configuration', 'hostname example-leaf'],
    ['spanning-tree mode mstp extra', 'hostname example-leaf'],
  ])('retains ambiguous bodies after %s', (...lines) => {
    const doc = parsedDocument(eos, lines.join('\n'));
    expect(doc.firstStatement()?.children[0]?.id).toBe('hostname example-leaf');
  });

  test('editing the hostname or its descendants agrees with a full parse', () => {
    const parser = new IncrementalParser({ vendor: getVendor(eos) });
    const lines = [mode, 'hostname example-leaf', 'interface Ethernet1', 'interface Ethernet2'];
    const edits = [
      lines, lines.toSpliced(2, 0, 'password AAA ' + marker), lines,
      lines.toSpliced(2, 0, '  password ' + marker), lines, lines.with(1, 'password all'), lines,
    ];
    for (const [index, edit] of edits.entries()) {
      const text = edit.join('\n');
      expect(parser.parseDocument('example', text, index + 1).roots).toEqual(parsedDocument(eos, text).roots);
    }
  });
});
